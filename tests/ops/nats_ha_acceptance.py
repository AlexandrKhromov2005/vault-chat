#!/usr/bin/env python3
"""Disposable #364 three-broker kind test; no production cluster or credentials.

Uses the same ownership guard and spread-DNS helper as the Patroni test.
Only the explicit local isolated VM is accepted in this runner. The three
logical nodes share one physical host; kindnet does not enforce NetworkPolicy.
The NATS and probe images must already be staged and verified by the operator.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time

if __package__:
    from .patroni_ha_acceptance import Lab, ROOT, expect, wait, CommandError
else:
    from patroni_ha_acceptance import Lab, ROOT, expect, wait, CommandError

NS = 'vault-nats-ha-lab'
BROKERS = {'nats-a-0','nats-b-0','nats-c-0'}
REF = 'docker.io/library/nats:2.15.3-alpine'
DIGEST = 'sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a'
PIN = 'docker.io/library/nats@' + DIGEST
PROBE = 'vault-chat/nats-ha-probe:course-lab'


def exec_transport_failure(stderr):
    """Classify transport-only failures, never application exit status."""
    lowered=stderr.lower()
    if 'nats fixture failed:' in lowered or 'command terminated with exit code' in lowered:
        return None
    for category in ('connection refused','connection reset','unexpected eof','error dialing backend',
                     'unable to upgrade connection','tls handshake timeout','i/o timeout',
                     'server is currently unable to handle the request','the connection to the server'):
        if category in lowered:return category
    return None


def openssl(directory, args):
    p = subprocess.run(['openssl', *args], cwd=directory, text=True, capture_output=True, timeout=30)
    expect(p.returncode == 0, 'synthetic TLS certificate generation failed')


def certificate_material(directory):
    """Two independent ephemeral CAs; only the leaves get mounted in Pods."""
    def ca(name):
        openssl(directory, ['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
                            '-keyout',name+'.key','-out',name+'.pem','-days','1','-subj','/CN='+name,
                            '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'])
    def leaf(name, issuer, san):
        path = directory / name; path.mkdir(mode=0o700)
        openssl(path, ['req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout','tls.key','-out','leaf.csr','-subj','/CN='+name])
        ext = path/'ext';ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName='+san+'\n')
        openssl(path, ['x509','-req','-in','leaf.csr','-CA',str(directory/(issuer+'.pem')),'-CAkey',str(directory/(issuer+'.key')),
                        '-CAcreateserial','-out','tls.crt','-days','1','-sha256','-extfile','ext'])
        values={n:(path/n).read_text() for n in ('tls.crt','tls.key')};values['ca.pem']=(directory/(issuer+'.pem')).read_text();return values
    ca('nats-client-fixture');ca('nats-route-fixture')
    result={'rpc-'+service:leaf(service,'nats-client-fixture',f'DNS:{service}.vault.internal,URI:spiffe://vault-chat/service/{service}') for service in ('nats','auth','chat','media')}
    for broker in sorted(BROKERS):
        name=broker[:-2];result['route-'+name]=leaf('route-'+name,'nats-route-fixture',f'DNS:{broker}.nats-peer.{NS}.svc.cluster.local')
    return result


class NatsLab(Lab):
    def __init__(self, archive, archive_sha):
        super().__init__('unix:///var/run/docker.sock',True,False,True)
        self.archive=Path(archive).resolve();self.archive_sha=archive_sha
        # Avoid ambiguity with Patroni clusters; ownership still uses kind labels.
        self.result={}

    def create_cluster(self):
        self.create_attempted=True
        print('creating isolated NATS cluster',self.cluster,flush=True)
        self.kind('create','cluster','--name',self.cluster,'--config',self.kind_config,'--kubeconfig',str(self.kubeconfig),'--wait','10m',timeout=900)
        self.kubeconfig.chmod(0o600);self.verify_ownership(initial=True)
        self.spread_dns()
        self.kind('load','docker-image',PROBE,'--name',self.cluster,timeout=900)
        with self.archive.open('rb') as stream: expect(hashlib.file_digest(stream,'sha256').hexdigest()==self.archive_sha,'NATS OCI archive checksum mismatch')
        for node in self.node_ids:
            cid=self.owned_node_id(node)
            with self.archive.open('rb') as stream:
                p=subprocess.run(['docker','--host',self.docker_host,'exec','-i',cid,'ctr','-n','k8s.io','images','import','--platform','linux/amd64','-'],stdin=stream,capture_output=True,timeout=180)
                expect(p.returncode==0,'NATS OCI import failed')
            lines=self.docker('exec',cid,'ctr','-n','k8s.io','images','ls',timeout=60).stdout.splitlines()[1:]
            targets={f[0]:f[2] for line in lines if len(f:=line.split())>=3}
            if PIN not in targets:
                expect(targets.get(REF)==DIGEST,'imported tag does not reference exact official NATS index')
                self.docker('exec',cid,'ctr','-n','k8s.io','images','tag',REF,PIN,timeout=30)
            else:expect(targets[PIN]==DIGEST,'unexpected NATS digest alias')
            def verified():
                document=json.loads(self.docker('exec',cid,'crictl','inspecti',PIN,timeout=20).stdout)
                return PIN in document['status']['repoDigests']
            self.wait_for('exact NATS pin in CRI',30,verified)
        print('Three owned control planes, spread DNS and exact NATS image verified',flush=True)

    def deploy(self):
        self.kubectl('create','namespace',NS,timeout=60)
        for name,values in certificate_material(self.directory).items():
            doc={'apiVersion':'v1','kind':'Secret','metadata':{'name':name,'namespace':NS},'type':'Opaque','stringData':values}
            self.kubectl('create','-f','-',input_text=json.dumps(doc),timeout=30)
        # The checked-in lab config includes the adjacent reviewed nats.conf.
        rendered=self.kubectl('kustomize',str(ROOT/'deployments/k8s/ha-lab/nats'),'--load-restrictor=LoadRestrictionsNone',timeout=60).stdout
        self.kubectl('apply','-f','-',input_text=rendered,timeout=90)
        for name in sorted(BROKERS):
            self.kubectl('-n',NS,'rollout','status','statefulset/'+name[:-2],'--timeout=240s',timeout=270)
        return self.wait_for('three brokers and PVCs',120,self.topology)

    def topology(self):
        doc=json.loads(self.kubectl('-n',NS,'get','pods','-l','app=nats-ha','-o','json',timeout=30).stdout)
        pods={p['metadata']['name']:p['spec']['nodeName'] for p in doc['items'] if any(c['type']=='Ready' and c['status']=='True' for c in p.get('status',{}).get('conditions',[]))}
        wait(set(pods)==BROKERS and set(pods.values())==set(self.node_ids),'brokers not spread and ready')
        claims=json.loads(self.kubectl('-n',NS,'get','pvc','-o','json',timeout=30).stdout)['items']
        volumes={p['spec'].get('volumeName') for p in claims if p['status']['phase']=='Bound'}
        wait(len(claims)==3 and len(volumes)==3 and None not in volumes,'three independent bound volumes required')
        return pods

    def probe_pod(self,name,identity,node):
        self.owned_node_id(node)
        doc={'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':NS,'labels':{'app':'chat' if identity=='chat' else 'auth'}},'spec':{'nodeSelector':{'kubernetes.io/hostname':node},'tolerations':[{'key':'node-role.kubernetes.io/control-plane','operator':'Exists','effect':'NoSchedule'}],'restartPolicy':'Never','automountServiceAccountToken':False,'enableServiceLinks':False,'securityContext':{'runAsNonRoot':True,'runAsUser':65532,'runAsGroup':65532,'fsGroup':65532,'seccompProfile':{'type':'RuntimeDefault'}},'containers':[{'name':'probe','image':PROBE,'imagePullPolicy':'Never','command':['/probe','idle'],'env':[{'name':'RPC_TLS_MODE','value':'mtls'},{'name':'RPC_TLS_DIR','value':'/run/secrets/rpc'}],'volumeMounts':[{'name':'rpc','mountPath':'/run/secrets/rpc','readOnly':True}],'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},'resources':{'requests':{'cpu':'10m','memory':'16Mi'},'limits':{'memory':'64Mi'}}}],'volumes':[{'name':'rpc','secret':{'secretName':'rpc-'+identity,'defaultMode':0o440}}]}}
        self.kubectl('create','-f','-',input_text=json.dumps(doc),timeout=30)
        self.kubectl('-n',NS,'wait','--for=condition=Ready','pod/'+name,'--timeout=90s',timeout=110)

    def probe(self,pod,*args, timeout=100):
        # Probe prints only fixed synthetic state, never certificate material.
        cmd=['kubectl','--kubeconfig',str(self.kubeconfig),'--context','kind-'+self.cluster,
             '-n',NS,'exec',pod,'--','/probe',*args]
        # A logical control-plane crash can briefly break kubectl exec itself.
        # Only replay explicitly idempotent commands with known transport errors;
        # a real fixture error or uncertain consume/ACK is never masked.
        deadline=time.monotonic()+timeout
        while True:
            process=subprocess.run(cmd,cwd=ROOT,env=self.env,text=True,capture_output=True,timeout=max(1,deadline-time.monotonic()))
            if not process.returncode:return process.stdout.strip()
            fixed=next((line for line in process.stderr.splitlines() if 'NATS fixture failed:' in line),None)
            if fixed:
                print(f'probe {pod} {args[1]}: {fixed[:200]}',file=sys.stderr,flush=True)
                raise CommandError('fixture probe failed')
            category=exec_transport_failure(process.stderr)
            print(f'probe {pod} {args[1]}: kubectl exec failure ({category or "unclassified"})',file=sys.stderr,flush=True)
            if args[1] not in ('publish','state') or not category or time.monotonic()+2>=deadline:
                raise CommandError('fixture exec failed')
            time.sleep(2)

    def status(self,expected,require_current=False):
        data=json.loads(self.probe('auth-probe','auth','state'))
        wait(data['messages']==expected,'unexpected stored signal count')
        if require_current:wait(data['current'],'Raft peers not all current')
        expect(data['leader'] in BROKERS and data['consumer_leader'] in BROKERS,'unexpected broker identity')
        return data

    def run_acceptance(self):
        topology=self.deploy()
        self.probe_pod('auth-probe','auth',sorted(self.node_ids)[0]);state=json.loads(self.probe('auth-probe','auth','prepare',timeout=220));leader=state['leader']
        expect(leader in topology and state['current'],'no fully current initial quorum')
        # Keep test clients on a surviving logical node during the exact leader-node crash.
        crashed_node=topology[leader]; survivor=next(n for n in sorted(self.node_ids) if n!=crashed_node)
        self.kubectl('-n',NS,'delete','pod','auth-probe','--wait=true',timeout=120)
        self.probe_pod('auth-probe','auth',survivor);self.probe_pod('chat-probe','chat',survivor);self.probe_pod('denied-probe','media',survivor)
        expect(self.probe('denied-probe','media','deny')=='UNAUTHORIZED_IDENTITY_DENIED','unrelated mTLS identity was not denied')
        for _ in range(2):expect(self.probe('chat-probe','chat','publish','before')=='PUBACK_VERIFIED','missing PubAck')
        self.wait_for('deduplicated stored pre-failure signal',30,lambda:self.status(1,True))
        # Ensure the stream leader did not change spontaneously before fault injection.
        expect(self.status(1,True)['leader']==leader,'stream leader changed before planned drill')
        cmd=['kubectl','--kubeconfig',str(self.kubeconfig),'--context','kind-'+self.cluster,'-n',NS,'exec','auth-probe','--','/probe','auth','failover',leader]
        process=subprocess.Popen(cmd,cwd=ROOT,env=self.env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
        try:
            ready=selector.select(timeout=85);expect(bool(ready),'continuous client did not report readiness')
            expect(process.stdout.readline().strip()=='FAILOVER_READY '+leader,'client is not connected to the exact leader')
        except Exception:
            if process.poll() is None:process.kill()
            process.communicate(timeout=20)
            raise
        finally:selector.close()
        cid=self.owned_node_id(crashed_node);start=time.monotonic();crashed=False
        try:
            self.docker('kill',cid,timeout=60);crashed=True
            out,err=process.communicate(timeout=180)
            expect(process.returncode==0 and out.startswith('FAILOVER_PASS '),'continuous client did not reconnect and consume preserved signal')
            print(out.strip(),flush=True)
            for _ in range(2):expect(self.probe('chat-probe','chat','publish','after')=='PUBACK_VERIFIED','new signal not acknowledged by survivors')
            state=self.wait_for('deduplicated post-failure signal',50,lambda:self.status(1))
            expect(state['leader']!=leader and state['consumer_leader']!=leader,'surviving Raft leaders not elected')
            expect(self.probe('auth-probe','auth','consume','after')=='PAYLOAD_ACK_VERIFIED','surviving quorum did not acknowledge second payload')
            self.wait_for('second signal removed after acknowledgment',30,lambda:self.status(0))
            elapsed=round(time.monotonic()-start,3)
        except Exception:
            self.failover_diagnostics(NS);raise
        finally:
            if process.poll() is None:process.kill();process.communicate(timeout=20)
            if crashed:self.docker('start',cid,timeout=120)
        expect(self.owned_node_id(crashed_node)==cid,'former node identity changed')
        self.wait_for('former broker and volumes rejoined',240,self.topology)
        self.wait_for('both Raft groups current after rejoin',240,lambda:self.status(0,True))
        expect(self.probe('chat-probe','chat','publish','recovered')=='PUBACK_VERIFIED','post-recovery write failed')
        expect(self.probe('auth-probe','auth','consume','recovered')=='PAYLOAD_ACK_VERIFIED','post-recovery read failed')
        self.wait_for('recovered quorum current and empty',50,lambda:self.status(0,True))
        self.result={'nodes':3,'distinct_pvcs':3,'stream_replicas':3,'consumer_replicas':3,'observed_rpo_messages_lost':0,'rto_seconds':elapsed,'duplicate_messages':0,'unrelated_identity_denied':True,'client_reconnected':True,'rejoined':True,'post_recovery_write':True}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--archive',required=True);parser.add_argument('--archive-sha',required=True);args=parser.parse_args()
    result={'ok':False};lab=None
    try:
        lab=NatsLab(args.archive,args.archive_sha);result['cluster']=lab.cluster;lab.preflight();lab.create_cluster();lab.run_acceptance();result.update(lab.result);result['ok']=True
    except Exception as error:
        result['error']=f'{type(error).__name__}: {error}'
        if lab is not None:lab.failover_diagnostics(NS)
    finally:
        if lab is not None:
            cleanup,diagnostics=lab.cleanup(failed=not result['ok'],keep_failed=True);result['cleanup']=cleanup
            if diagnostics:result['diagnostics_dir']=diagnostics
    print(json.dumps(result,sort_keys=True,separators=(',',':')),flush=True)
    return 0 if result['ok'] and result.get('cleanup')=='deleted' else 1

if __name__=='__main__':sys.exit(main())
