"""One fixed bounded RPC session for explicit real idle abort recovery.

The independent observer owns the original history, phase pin and credentials.
There is no baseline reset, send, off-host transfer, ordinary backup completion
or unrestricted remote command. Actual edge versions are independently read.
"""
from dataclasses import asdict
import base64
from scripts.vps import (cnpg_nats_observer_channel as rpc,nats_backup_idle_abort_store as store,
    nats_backup_idle_abort_reopen as reopen,nats_backup_idle_channel as idle_channel,nats_backup_idle_observer as observer,
    nats_backup_idle_edge as edge,nats_quiesce as q,nats_quiesce_k3s as k)

require=store.require
j,private=store.j,store.private
METHODS={'fence','retain','gateway','outside','finish'}
MAX_NEGATIVES=160
MAX_OUTSIDE=16


def _result(value):
    require(type(value) is dict and set(value)==set(reopen.Reopened.__dataclass_fields__) and value['backup_authenticated'] is False and value['edge_reopened'] is True and
        all(store._sha(value[n]) for n in ('proof_sha256','recovery_sha256','original_phase_sha256')),'exact unauthenticated abort terminal result required')


class Client(idle_channel.Client):
    METHODS=METHODS
    def call(self,method,payload):return rpc.Client.call(self,method,payload)
    def baseline(self):require(False,'abort cannot replace original positive baseline')
    def offhost_authenticate(self,*args,**kw):require(False,'abort cannot authenticate a backup')
    def finish(self,result):
        require(type(result) is reopen.Reopened,'exact abort reopened result required');value=asdict(result);_result(value)
        require(self.call('finish',value)=={'proof_sha256':result.proof_sha256},'independent abort terminal differs')


class Server(rpc.Server):
    METHODS=METHODS
    def __init__(self,channel,*,session,pin,probe,credentials,evidence,ssh,initial_negative):
        require(type(channel) is rpc.Channel and store._sha(session) and type(pin) is store.AbortPin and type(evidence) is store.Store and evidence.abort_pin==pin and
            type(probe) is observer.IdleProbe and type(credentials) is observer.probe.Credentials and type(ssh) is observer.transport.PinnedSsh and ssh.user=='root' and
            probe.probe_id==evidence.pin.probe_id and asdict(probe._probe.challenge)==evidence.pin.challenge and probe._probe._prepared and probe._probe._fenced and
            session!=evidence.pin.session,'new exact independently armed abort session required')
        self.channel,self.session,self.pin,self.observer,self.credentials,self.store,self.ssh=channel,session,pin,probe,credentials,evidence,ssh
        self.seq=0;self.negative=initial_negative;self.last_negative=initial_negative;self.direct=[];self.outside=None;self.outside_identity=None;self.reopened_ack=None;self.negatives=0;self.outsides=0;self.finished=False;self.terminal=None
        self._negative(initial_negative)

    def _negative(self,result):
        require(type(result) is edge.real.m.OutsideFence and result.probe_id==self.store.pin.probe_id and result.reachable is False,'actual independently observed abort negative required')
        q._require_fresh(result.observed_at,private._now(),'independent abort negative',code='invalid_idle_backup_journal');return result

    def _fence(self):
        require(self.negatives<MAX_NEGATIVES,'abort negative limit exceeded');self.negatives+=1;self.negative=self.observer.observe_fence()
        return self.negative

    def _cluster(self):
        require(self.ssh.read(['k3s','kubectl','get','namespace','kube-system','-o','jsonpath={.metadata.uid}'])==self.store.intent.cluster_uid,'abort remote cluster identity differs')

    def _edge_object(self,obj,replicas):
        i=self.store.intent;baseline,_=store.history._history(self.pin.original,self.store.original_docs)
        uid,rv=edge.edge._reference(obj,'apps/v1','Deployment',edge.edge.EDGE,'haproxy')
        spec=dict(baseline.spec(),replicas=replicas);status=obj.get('status');gen=obj.get('metadata',{}).get('generation')
        require(uid==i.edge_uid and obj.get('spec')==spec and type(gen) is int and gen>0 and type(status) is dict and status.get('observedGeneration')==gen and
            all(type(status.get(key,0)) is int and status.get(key,0)==replicas for key in ('replicas','readyReplicas','availableReplicas','updatedReplicas')) and status.get('terminatingReplicas',0)==0,
            'abort remote original edge not at expected exact state')
        return uid,rv,spec

    def _edge(self,replicas):
        self._cluster();obj=k.strict_json(self.ssh.read(['k3s','kubectl','-n',edge.edge.EDGE,'get','deployment','haproxy','-o','json']))
        result=self._edge_object(obj,replicas);self._cluster();return result

    def _public_edge(self):
        # A status-only resourceVersion change need not invalidate a positive
        # observation. A desired-generation change (even if reverted) or a
        # replacement/now-unready actual HAProxy Pod does. Read the bounded
        # complete deployment/pod inventory through the same pinned SSH.
        self._cluster();args=['k3s','kubectl','-n',edge.edge.EDGE,'get','deployments,pods','-o','json']
        items=edge.edge._items(k.strict_json(k.bounded_output(self.ssh.command(args),timeout=12,limit=2*1024*1024)),('List',))
        deployment=None;pods=[];seen=set();names=set()
        for item in items:
            require(type(item) is dict and type(item.get('metadata')) is dict,'invalid public edge inventory')
            meta=item['metadata'];name=meta.get('name');kind=item.get('kind')
            require(type(name) is str and j.VOLUME.fullmatch(name) and kind in ('Deployment','Pod') and (kind,name) not in names,'duplicate or invalid public edge resource')
            uid,_=edge.edge._reference(item,'apps/v1' if kind=='Deployment' else 'v1',kind,edge.edge.EDGE,name)
            require(uid not in seen,'duplicate public edge resource UID');seen.add(uid);names.add((kind,name))
            if kind=='Deployment' and name=='haproxy':deployment=item
            elif kind=='Pod' and meta.get('labels',{}).get('app')=='haproxy':pods.append(item)
        require(deployment is not None and len(pods)==1,'exact public HAProxy deployment/Pod required')
        result=self._edge_object(deployment,1);pod=pods[0];status=pod.get('status',{})
        require(type(status) is dict and status.get('phase')=='Running' and type(status.get('conditions')) is list and
            any(type(x) is dict and x.get('type')=='Ready' and x.get('status')=='True' for x in status['conditions']),'actual public HAProxy Pod not ready')
        self._cluster();return result,(result[0],deployment['metadata']['generation'],pod['metadata']['name'],pod['metadata']['uid'])

    def _containment_edge(self):
        """Independent exact desired-spec read for the retained stop CAS only.

        The ordinary _edge() convergence gate remains mandatory for exposure
        and confirmation of the subsequent negative fence. A partially ready
        HAProxy is still the exact Deployment we are trying to stop.
        """
        i=self.store.intent;baseline,_=store.history._history(self.pin.original,self.store.original_docs);spec=baseline.spec()
        end=k.deadline(60)
        def get(kind,*names,namespace=None):
            args=['k3s','kubectl',*(['-n',namespace] if namespace else []),'get',kind,*names,'-o','json']
            # PinnedSsh.read is limited to 4 KiB; the complete Service list can
            # be larger. Use the same strict pinned SSH command and an explicit
            # bounded observation, not a remote-supplied digest or partial list.
            return k.strict_json(k.bounded_output(self.ssh.command(args),timeout=min(12,k.remaining(end)),limit=2*1024*1024))
        def same_cluster():
            uid,_=edge.edge._reference(get('namespace','kube-system'),'v1','Namespace',None,'kube-system')
            require(uid==i.cluster_uid,'abort containment remote cluster differs')
        for retry in range(3):
            try:
                same_cluster();obj=get('deployment','haproxy',namespace=edge.edge.EDGE);uid,rv=edge.edge._reference(obj,'apps/v1','Deployment',edge.edge.EDGE,'haproxy')
                require(uid==i.edge_uid and obj.get('spec')==spec,'abort containment remote original edge identity/spec differs')
                require(edge.edge.service_digest(get('services','-A'))==baseline.services_sha256,'abort containment remote Service topology differs')
                same_cluster();return uid,rv,spec
            except q.QuiesceError as exc:
                if exc.code!='transport_failed' or retry==2:raise

    def _dispatch(self,method,data):
        require(type(data) is dict,'invalid abort observer payload');d=self.store.digests
        if method=='fence':
            require(data=={} and not self.store.failed,'unexpected abort fence request');self.last_negative=self._fence();return asdict(self.last_negative)
        if method=='retain':
            require(set(data)=={'raw'} and type(data['raw']) is str,'invalid abort retained raw payload');raw=base64.b64decode(data['raw'],validate=True)
            require(base64.b64encode(raw).decode('ascii')==data['raw'] and len(raw)<=private.MAX_BYTES,'noncanonical or oversized abort retained payload');doc=k.strict_json(raw);kind=doc.get('kind')
            if kind==store.EDGE_ATTEMPT:
                before=self._edge(0);require(doc['request']==asdict(edge.real._request(*before,1)),'independent live abort edge open CAS differs');self._negative(self._fence());require(self._edge(0)==before,'live abort edge changed around independent fence')
                sha=self.store.retain(raw,negative=self.negative,direct_reads=self.direct)
            elif kind==store.EDGE_REOPENED:
                (uid,rv,_),identity=self._public_edge();require(self.outside_identity==identity and (doc['edge_uid'],doc['edge_rv'])==(uid,rv),'independent live abort reopened edge differs from public observation');sha=self.store.retain(raw,outside=self.outside)
                require(self._public_edge()[1]==identity,'independent live abort public identity changed during receipt retention')
                baseline,_=store.history._history(self.pin.original,self.store.original_docs);challenge=edge.real.Challenge(**self.store.pin.challenge)
                store.normal._read(self.outside,baseline=baseline,challenge=challenge,pod_uid=None)
                self.reopened_ack=sha # only after the durable receipt and all post-retention checks
            elif kind==store.CONTAIN_ATTEMPT:
                require(doc['request']==asdict(edge.real._request(*self._containment_edge(),0)),'independent live abort containment CAS differs');sha=self.store.retain(raw);self.last_negative=None
            elif kind==store.CONTAINED:
                before=self._edge(0);self._negative(self._fence());require(self._edge(0)==before,'live abort contained edge changed around negative')
                # Store must compare the exact supplied independent observation,
                # not silently replace the source receipt timestamp with a new one.
                supplied=doc.get('outside');require(type(supplied) is dict and self.last_negative is not None,'abort containment source negative missing')
                sha=self.store.retain(raw,negative=self.last_negative)
            else:
                require(kind in (store.ATTEMPT,store.MEDIA,store.APP,store.RECOVERED),'unexpected pre-exposure abort receipt');before=self._edge(0)
                expected=self.store.media_requirement(raw)
                # Observe the actual runtime task through pinned read-only SSH,
                # not the source's claimed status or merely Pod Running. Observe
                # before the fresh outside fence so neither freshness gate is
                # silently extended by a long remote inventory read.
                media_observation=store.abort_media.observe(ssh=self.ssh,expected=expected) if expected is not None else None
                self._negative(self._fence());require(self._edge(0)==before,'live abort edge changed during independent observation')
                sha=self.store.retain(raw,negative=self.negative,media_observation=media_observation)
                self.store.require_media(raw,media_observation) # also after any durable cursor append, before ACK
            return {'sha256':sha}
        if method=='gateway':
            pods=self.store.gateway_pods();require(set(data)=={'name','uid'} and store.EDGE_ATTEMPT not in d and len(self.direct)<len(pods) and (data['name'],data['uid'])==pods[len(self.direct)],
                'unexpected exact recovered abort Gateway identity/order');pod=q.PodIdentity(**data)
            self._negative(self._fence());result=observer.read_gateway(ssh=self.ssh,cluster_uid=self.store.intent.cluster_uid,observer=self.observer,pod=pod,credentials=self.credentials if not self.direct else None)
            self.direct.append(result);return asdict(result)
        if method=='outside':
            pods=self.store.gateway_pods();require(set(data)=={'pod_uids'} and store.EDGE_ATTEMPT in d and store.EDGE_REOPENED not in d and store.CONTAIN_ATTEMPT not in d and self.outsides<MAX_OUTSIDE and
                data['pod_uids']==[uid for _,uid in pods] and len(self.direct)==len(pods),'unexpected independent abort public TLS request')
            self.outsides+=1;self.outside=self.outside_identity=None;before=self._public_edge();observed=self.observer.confirm_external(tuple(data['pod_uids']))
            require(self._public_edge()==before,'live abort reopened edge changed around outside TLS')
            baseline,_=store.history._history(self.pin.original,self.store.original_docs);challenge=edge.real.Challenge(**self.store.pin.challenge)
            store.normal._read(observed,baseline=baseline,challenge=challenge,pod_uid=None)
            self.outside,self.outside_identity=observed,before[1];return asdict(observed)
        require(method=='finish','unknown abort observer method');_result(data);require(self.reopened_ack==data['proof_sha256'] and self.store.verify_reopened()==data['proof_sha256'] and d[store.RECOVERED]==data['recovery_sha256'] and
            self.pin.phase_sha256==data['original_phase_sha256'] and self.outside is not None,'independent abort terminal proof differs')
        (uid,rv,_),identity=self._public_edge();proof=self.store.docs[store.EDGE_REOPENED];require(self.outside_identity==identity and (uid,rv)==(proof['edge_uid'],proof['edge_rv']),'live abort terminal edge differs from public observation')
        self.finished=True;self.terminal=data;return {'proof_sha256':data['proof_sha256']}
