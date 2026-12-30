"""Trusted independent machine: pinned SSH direct Gateway and durable receipts.

No new SSH trust, Kubernetes credential export or public listener. Each
loopback-only remote port-forward is bounded, targets one exact ready Pod,
and is checked against the pinned cluster/Pod UID before and after the TLS
read. Only the dedicated observer sees canary credentials. Receipt storage is
exclusive, private, fsynced and binds the previous exact retained digest.
"""
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shlex
import socket
import stat
import subprocess
import time

from scripts.vps import cnpg_nats_outside_probe as probe, cnpg_nats_real_cutover as c

m,j,private=c.m,c.j,c.private
require=probe.require
MAX_BYTES=private.MAX_BYTES
# The deployed Gateway requires PROXY v2 even for its trusted loopback
# probes. LOCAL carries no claimed source address; never let a caller supply
# an address or forward an arbitrary PROXY header. TLS follows the preface.
PROXY_V2_LOCAL=b'\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00'
KINDS={
    'real-source-intent':'combined-real-migration-commit-intent',
    'real-source-edge-start':'real-source-edge-start-attempt',
    'real-source-external-acceptance':'real-source-edge-external-acceptance',
    'real-source-cutover-candidate':'real-source-cutover-acceptance-candidate',
}


def _regular(path,*,private_file=False):
    path=Path(path);info=path.lstat()
    require(path.is_absolute() and path.resolve()==path and not any(x.isspace() for x in str(path)) and stat.S_ISREG(info.st_mode) and info.st_nlink==1 and
            info.st_uid==os.geteuid() and not stat.S_IMODE(info.st_mode)&(0o077 if private_file else 0o022),
            'unsafe independent SSH trust file')
    return path


@dataclass(frozen=True)
class PinnedSsh:
    host:str
    port:int
    user:str
    identity:Path
    known_hosts:Path

    def __post_init__(self):
        try:exact=str(ipaddress.ip_address(self.host))==self.host
        except (ValueError,TypeError):exact=False
        require(exact and type(self.port) is int and 1<=self.port<=65535 and
            type(self.user) is str and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}',self.user) is not None,
            'exact approved SSH management endpoint required')
        _regular(self.identity,private_file=True);_regular(self.known_hosts)

    def base(self):
        key=_regular(self.identity,private_file=True);hosts=_regular(self.known_hosts)
        return ['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                '-o','UserKnownHostsFile='+str(hosts),'-o','GlobalKnownHostsFile=/dev/null',
                '-o','UpdateHostKeys=no','-o','IdentitiesOnly=yes','-o','PasswordAuthentication=no',
                '-o','KbdInteractiveAuthentication=no','-o','ForwardAgent=no','-o','ConnectTimeout=8',
                '-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2','-p',str(self.port),'-i',str(key),'-l',self.user]

    def command(self,args):return [*self.base(),'--',self.host,shlex.join(args)]

    def forward(self,port):
        require(type(port) is int and 1<=port<=65535,'invalid reviewed loopback port')
        return [*self.base(),'-o','ExitOnForwardFailure=yes','-W',f'127.0.0.1:{port}','--',self.host]

    def read(self,args):
        process=None
        try:
            process=subprocess.Popen(self.command(args),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            end=time.monotonic()+12;out=bytearray()
            while True:
                remaining=end-time.monotonic();require(remaining>0,'pinned SSH observation timeout')
                seen,_,_=select.select([process.stdout],[],[],remaining);require(bool(seen),'pinned SSH observation timeout')
                block=os.read(process.stdout.fileno(),min(4097-len(out),4096))
                if not block:break
                out.extend(block);require(len(out)<=4096,'bounded SSH observation exceeded')
            require(process.wait(timeout=max(0.1,end-time.monotonic()))==0,'pinned SSH observation failed')
            return out.decode('utf-8','strict')
        except (OSError,ValueError,subprocess.SubprocessError):raise probe.ProbeError('pinned SSH observation failed') from None
        finally:_stop(process)


def _stop(proc):
    if proc is None:return
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=3)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)
    if proc.stdout is not None:proc.stdout.close()


class GatewayTunnel:
    def __init__(self,*,ssh,cluster_uid,pod):
        require(type(ssh) is PinnedSsh and m.identity.matches(j.UID,cluster_uid) and type(pod) is m.q.PodIdentity and
            m.identity.matches(j.UID,pod.uid) and m.identity.matches(j.VOLUME,pod.name) and pod.name.startswith('gateway-'),
            'exact cluster and Gateway Pod required for independent forwarding')
        self.ssh,self.cluster_uid,self.pod=ssh,cluster_uid,pod
        self.proc=None;self.port=None;self.streams=[];self.used=False

    def verify(self):
        uid=self.ssh.read(['k3s','kubectl','get','namespace','kube-system','-o','jsonpath={.metadata.uid}'])
        require(uid==self.cluster_uid,'remote cluster identity differs')
        # Only required identities and readiness; never dump Pod env or secrets.
        fmt='{.metadata.uid}{"\\n"}{.metadata.deletionTimestamp}{"\\n"}{.status.phase}{"\\n"}{.status.conditions[?(@.type=="Ready")].status}{"\\n"}{.metadata.labels.app}'
        actual=self.ssh.read(['k3s','kubectl','-n',m.q.NAMESPACE,'get','pod',self.pod.name,'-o','jsonpath='+fmt])
        require(actual.split('\n')==[self.pod.uid,'','Running','True','gateway'],'remote exact Gateway Pod not ready or replaced')
        if self.proc is not None:require(self.proc.poll() is None,'direct Gateway port-forward ended')

    def __enter__(self):
        require(not self.used and self.proc is None,'Gateway tunnel is one-shot');self.used=True;self.verify()
        cmd=self.ssh.command(['timeout','--signal=TERM','--kill-after=5s','120s','k3s','kubectl','-n',m.q.NAMESPACE,
             'port-forward','--address','127.0.0.1','pod/'+self.pod.name,':8080'])
        try:
            self.proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            end=time.monotonic()+15;out=b''
            while b'\n' not in out:
                remaining=end-time.monotonic();require(remaining>0 and self.proc.poll() is None,'direct Gateway tunnel startup failed')
                ready,_,_=select.select([self.proc.stdout],[],[],remaining)
                require(bool(ready),'direct Gateway tunnel startup timeout')
                block=os.read(self.proc.stdout.fileno(),512);require(bool(block),'direct Gateway tunnel closed')
                out+=block;require(len(out)<=4096,'direct Gateway tunnel output exceeded')
            first=out.split(b'\n',1)[0].decode('ascii','strict')
            match=re.fullmatch(r'Forwarding from 127\.0\.0\.1:([1-9][0-9]{0,4}) -> 8080',first)
            require(match is not None and 1<=int(match[1])<=65535,'unexpected loopback Gateway forwarding')
            self.port=int(match[1]);self.verify();return self
        except BaseException:
            self.close();raise

    def connect(self,pod):
        require(pod==self.pod and self.port is not None and self.proc is not None and self.proc.poll() is None,
                'direct Gateway transport identity changed')
        # No local TCP listener/race: tunnel stdio directly to an AF_UNIX
        # socketpair. The Probe performs TLS over that stream using original CA.
        self.streams=[p for p in self.streams if p.poll() is None]
        require(len(self.streams)<8,'too many direct Gateway connections')
        left,right=socket.socketpair();left.settimeout(probe.TIMEOUT)
        process=None
        try:
            process=subprocess.Popen(self.ssh.forward(self.port),stdin=right,stdout=right,stderr=subprocess.DEVNULL)
            right.close()
            left.sendall(PROXY_V2_LOCAL)
            self.streams.append(process);return left
        except BaseException:
            left.close();_stop(process);raise
        finally:right.close()

    def close(self):
        for p in self.streams:_stop(p)
        self.streams.clear();_stop(self.proc);self.proc=None;self.port=None

    def __exit__(self,typ,value,trace):self.close()


def read_gateway(*,ssh,cluster_uid,observer,pod):
    require(type(observer) is probe.Probe,'trusted independent canary observer required')
    with GatewayTunnel(ssh=ssh,cluster_uid=cluster_uid,pod=pod) as tunnel:
        value=observer.read_gateway(pod,tunnel.connect)
        tunnel.verify()
        return value


class EvidenceStore:
    """Independent observer-owned private directory; exclusive, no overwrite."""
    def __init__(self,directory,*,cluster_uid,probe_id,challenge_sha256,source_pins=None,retained_candidate_sha256=None):
        self.directory=Path(directory);self.cluster_uid=cluster_uid;self.probe_id=probe_id;self.challenge_sha256=challenge_sha256
        require(m.identity.matches(j.UID,cluster_uid) and all(m.identity.matches(j.SHA,x) for x in (probe_id,challenge_sha256)),
                'independently pinned source and canary challenge required')
        require(source_pins is None or (type(source_pins) is dict and
                set(source_pins)=={'runtime_identity_sha256','paired_sha256','journal_sha256','edge_identity_sha256'} and
                all(m.identity.matches(j.SHA,x) for x in source_pins.values())),
                'independently retained real source evidence pins required')
        self.source_pins=None if source_pins is None else dict(source_pins)
        self.sealed=retained_candidate_sha256 is not None
        self.digests={};self.runtime_sha=None
        fd=self._open_dir()
        try:
            st=os.fstat(fd);self.identity=(st.st_dev,st.st_ino)
            if not self.sealed:
                require(not os.listdir(fd),'independent evidence directory must be new and empty')
            else:
                require(m.identity.matches(j.SHA,retained_candidate_sha256) and self.source_pins is not None and
                        set(os.listdir(fd))=={k+'.json' for k in KINDS},'exact retained candidate pin and directory required')
                # Authenticate the terminal independently retained digest before
                # using any earlier bytes to populate the chain. The candidate
                # binds the exact intent, start and external receipt hashes.
                require(j.digest(self._read(fd,'real-source-cutover-candidate.json'))==retained_candidate_sha256,
                        'retained terminal candidate differs from trusted pin')
                for kind in KINDS:
                    raw=self._read(fd,kind+'.json');doc=self._validate(kind,raw);self.digests[kind]=j.digest(raw)
                    if kind=='real-source-intent':self.runtime_sha=doc['runtime_identity_sha256']
                require(self.digests['real-source-cutover-candidate']==retained_candidate_sha256,
                        'retained terminal candidate changed while reopening')
        finally:os.close(fd)
        if self.sealed:require(self.verify_complete()==retained_candidate_sha256,'retained candidate chain changed')

    def _open_dir(self):
        require(self.directory.is_absolute() and self.directory.resolve()==self.directory,'unsafe independent evidence directory')
        fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        st=os.fstat(fd)
        try:
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700 and
                    (not hasattr(self,'identity') or self.identity==(st.st_dev,st.st_ino)), 'independent evidence directory identity changed')
            return fd
        except BaseException:os.close(fd);raise

    def _read(self,fd,name):
        item=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        try:
            st=os.fstat(item);require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and
                    st.st_nlink==1 and 0<st.st_size<=MAX_BYTES,'unsafe retained receipt')
            with os.fdopen(item,'rb',closefd=False) as handle: raw=handle.read(MAX_BYTES+1)
            require(len(raw)==st.st_size,'retained receipt changed')
            return raw
        finally:os.close(item)

    def _validate(self,kind,raw):
        require(type(raw) is bytes and 0<len(raw)<=MAX_BYTES and kind in KINDS,'invalid independent receipt')
        try:doc=json.loads(raw,object_pairs_hook=m.identity._pairs)
        except (ValueError,TypeError):raise probe.ProbeError('invalid independent receipt JSON') from None
        keys={'real-source-intent':m.KEYS,'real-source-edge-start':c.e.KEYS,
              'real-source-external-acceptance':c.EXTERNAL_KEYS,
              'real-source-cutover-candidate':{'version','kind','scope','cluster_uid','runtime_identity_sha256',
                'intent_sha256','start_sha256','external_sha256','challenge_sha256','gateway_reads','activation','restore_verified','backup_verified'}}
        require(type(doc) is dict and set(doc)==keys[kind] and private._canonical(doc)==raw and type(doc.get('version')) is int and doc['version']==1 and
                doc.get('kind')==KINDS[kind] and doc.get('scope')==m.SCOPE and doc.get('cluster_uid')==self.cluster_uid and
                doc.get('activation') is False,'independent receipt scope or source differs')
        if kind=='real-source-intent':
            require(doc.get('edge_probe_id')==self.probe_id and m.identity.matches(j.SHA,doc.get('runtime_identity_sha256')),
                    'independent source intent differs')
            require(self.source_pins is None or all(doc.get(k)==v for k,v in self.source_pins.items()),
                    'source intent differs from independently retained input pins')
        else:
            require(doc.get('intent_sha256')==self.digests['real-source-intent'],'independent intent digest differs')
        if kind=='real-source-edge-start':
            require(doc.get('probe_id')==self.probe_id and doc.get('challenge_sha256')==self.challenge_sha256,
                    'independent start challenge differs')
        elif kind=='real-source-external-acceptance':
            require(doc.get('attempt_sha256')==self.digests['real-source-edge-start'] and type(doc.get('proof')) is dict and
                    set(doc['proof'])=={'probe_id','observed_at','tls_validated','ready_http','old_message_sha256','attachment_sha256','new_message_sha256'} and
                    doc['proof'].get('probe_id')==self.probe_id,'independent external proof differs')
        elif kind=='real-source-cutover-candidate':
            require(doc.get('start_sha256')==self.digests['real-source-edge-start'] and
                    doc.get('external_sha256')==self.digests['real-source-external-acceptance'] and
                    doc.get('runtime_identity_sha256')==self.runtime_sha and doc.get('challenge_sha256')==self.challenge_sha256 and
                    type(doc.get('gateway_reads')) is list and all(type(x) is dict and set(x)=={'pod_uid','observed_at','ready_http',
                    'restored_message_sha256','restored_attachment_sha256','new_message_sha256'} for x in doc['gateway_reads']),
                    'independent cutover candidate chain differs')
        return doc

    def retain(self,kind,raw):
        require(not self.sealed and len(self.digests)<len(KINDS) and kind==tuple(KINDS)[len(self.digests)],'unexpected or repeated independent retention')
        doc=self._validate(kind,raw);fd=self._open_dir();name=kind+'.json'
        try:
            for k,digest in self.digests.items():require(j.digest(self._read(fd,k+'.json'))==digest,'previous retained receipt changed')
            item=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                with os.fdopen(item,'wb',closefd=False) as handle:handle.write(raw);handle.flush();os.fsync(item)
            finally:os.close(item)
            os.fsync(fd);require(self._read(fd,name)==raw,'independently retained bytes differ')
            digest=j.digest(raw);self.digests[kind]=digest
            if kind=='real-source-intent':self.runtime_sha=doc['runtime_identity_sha256']
            return digest
        finally:os.close(fd)

    def verify_complete(self):
        require(tuple(self.digests)==tuple(KINDS),'independent cutover receipt chain incomplete')
        fd=self._open_dir()
        try:
            require(set(os.listdir(fd))=={k+'.json' for k in KINDS},'independent receipt directory differs')
            for kind,digest in self.digests.items():
                require(j.digest(self._read(fd,kind+'.json'))==digest,'retained candidate chain changed')
            return self.digests['real-source-cutover-candidate']
        finally:os.close(fd)

    def read_complete(self,kind):
        require(kind in KINDS,'unknown retained receipt kind')
        self.verify_complete();fd=self._open_dir()
        try:
            raw=self._read(fd,kind+'.json')
            require(j.digest(raw)==self.digests[kind],'retained receipt changed')
            return raw
        finally:os.close(fd)
