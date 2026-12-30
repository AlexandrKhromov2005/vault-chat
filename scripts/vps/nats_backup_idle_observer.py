"""Independent no-send old-data TLS observer for routine idle maintenance.

This never uses the migration acceptance method or creates a new chat event.
A fresh dedicated login occurs through the first pinned direct Gateway while
public HTTPS remains fenced. Its token remains in observer memory only.
"""
from dataclasses import dataclass
from datetime import datetime
import copy,socket
from scripts.vps import cnpg_nats_outside_probe as probe,cnpg_nats_observer_transport as transport

require=probe.require

@dataclass(frozen=True)
class Read:
    probe_id:str
    observed_at:datetime
    pod_uid:str|None
    ready_http:int
    tls_validated:bool
    old_message_sha256:str
    attachment_sha256:str
    new_message_sent:bool=False


class IdleProbe:
    def __init__(self,*,endpoint,ca_pem,nonce,room,challenge):
        self._probe=probe.Probe(endpoint=endpoint,ca_pem=ca_pem,nonce=nonce,room=room,challenge=challenge)
        self._token=None;self._first=None;self._direct=set();self._closed=False

    @property
    def probe_id(self):return self._probe.probe_id

    def _guard(self):
        p=self._probe;p._guard();require(not self._closed and type(p) is probe.Probe and not p._attempted and p._accepted_message_id is None and p._accepted_token is None,
            'idle observer cannot use a migration send or session')
        return p

    def prepare(self,credentials):
        require(self._token is None and not self._direct,'idle observer already used');return self._guard().prepare(credentials)

    def observe_fence(self):return self._guard().observe_fence()

    def _read(self,p,token,pod_uid):
        p._request('GET','/ready');rows=p._history(token);p._old(rows,token)
        require(not p._new_rows(rows),'idle canary unexpectedly exists; no send allowed')
        p._request('GET','/ready')
        return Read(p.probe_id,p._now(),pod_uid,200,True,p.challenge.old_message_sha256,p.challenge.attachment_sha256)

    def _direct_reader(self,p,pod,connect):
        require(p._prepared and p._fenced and type(pod) is probe.m.q.PodIdentity and probe.m.identity.matches(probe.m.j.UID,pod.uid) and
            probe.m.identity.matches(probe.m.j.VOLUME,pod.name) and pod.name.startswith('gateway-') and callable(connect),'exact pinned idle Gateway required')
        reader=copy.copy(p)
        def direct():
            sock=connect(pod);require(isinstance(sock,socket.socket),'verified direct Gateway socket required');return sock
        reader._tcp=direct;return reader

    def login_gateway(self,pod,connect,credentials):
        p=self._guard();require(self._token is None and self._first is None and not self._direct,'only one dedicated idle direct login allowed')
        reader=self._direct_reader(p,pod,connect)
        reader._request('GET','/ready');token=reader._login(credentials);result=self._read(reader,token,pod.uid)
        self._token=token;self._first=pod.uid;self._direct.add(pod.uid);return result

    def read_gateway(self,pod,connect):
        p=self._guard();require(type(self._token) is str and bool(self._token) and self._first is not None,'fresh direct idle session required')
        reader=self._direct_reader(p,pod,connect);result=self._read(reader,self._token,pod.uid);self._direct.add(pod.uid);return result

    def confirm_external(self,expected_pod_uids):
        p=self._guard();require(type(expected_pod_uids) is tuple and 2<=len(expected_pod_uids)<=probe.m.j.MAX_REPLICAS and
            len(set(expected_pod_uids))==len(expected_pod_uids) and self._direct==set(expected_pod_uids) and type(self._token) is str and bool(self._token) and p._prepared and p._fenced,
            'all exact independent direct Gateway reads required before idle external verification')
        return self._read(p,self._token,None)

    def close(self):self._token=None;self._first=None;self._direct.clear();self._closed=True


def read_gateway(*,ssh,cluster_uid,observer,pod,credentials=None):
    require(type(ssh) is transport.PinnedSsh and ssh.user=='root' and type(observer) is IdleProbe,'exact independent pinned idle SSH observer required')
    try:
        with transport.GatewayTunnel(ssh=ssh,cluster_uid=cluster_uid,pod=pod) as tunnel:
            result=(observer.login_gateway(pod,tunnel.connect,credentials) if credentials is not None else observer.read_gateway(pod,tunnel.connect))
            tunnel.verify();return result
    except Exception:
        observer.close();raise
