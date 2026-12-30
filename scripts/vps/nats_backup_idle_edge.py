"""One exact HAProxy-only fence for an idle backup of the committed profile.

The independently observed positive and negative TLS checks are bound to a
private attempt before mutation. An ambiguous outcome remains pending; no
retry, reopening, or backup authorization is performed here.
"""
from dataclasses import asdict,dataclass
from datetime import datetime
import json,os,subprocess
from pathlib import Path
from scripts.vps import (nats_backup_idle_journal as ledger,nats_backup_idle_media as media,
    cnpg_nats_real_edge as real,nats_combined_fresh_restore as fresh,nats_quiesce as q)

edge=real.edge
j,private=ledger.j,ledger.private
require=ledger.require


@dataclass(frozen=True)
class Baseline:
    intent_sha256:str
    spec_raw:bytes
    services_sha256:str
    probe_id:str
    observed_at:datetime

    def spec(self):
        from scripts.vps import nats_quiesce_k3s as k
        obj=k.strict_json(self.spec_raw)
        require(type(obj) is dict and private._canonical(obj)==self.spec_raw and type(obj.get('replicas')) is int and obj['replicas']==1,'exact canonical original edge spec required')
        template=obj.get('template',{});pod=template.get('spec',{});containers=pod.get('containers',[])
        require(obj.get('selector')=={'matchLabels':{'app':'haproxy'}} and template.get('metadata',{}).get('labels',{}).get('app')=='haproxy' and
                pod.get('hostNetwork') is True and type(containers) is list and len(containers)==1 and containers[0].get('name')=='haproxy' and
                any(type(x) is dict and x.get('containerPort')==443 for x in containers[0].get('ports',[])), 'unexpected idle ingress spec')
        return obj

    def encode(self):
        return private._canonical({'version':1,'kind':'real-idle-edge-baseline','intent_sha256':self.intent_sha256,
            'spec':self.spec(),'services_sha256':self.services_sha256,'probe_id':self.probe_id,'observed_at':self.observed_at,'activation':False})


def _bound(intent,baseline):
    require(type(intent) is ledger.Intent and type(baseline) is Baseline and baseline.intent_sha256==j.digest(intent.encode()) and
        j.digest(baseline.spec_raw)==intent.edge_spec_sha256 and all(type(x) is str and j.SHA.fullmatch(x) for x in (baseline.services_sha256,baseline.probe_id)),
        'idle edge baseline does not bind durable intent')
    require(isinstance(baseline.observed_at,datetime) and baseline.observed_at.tzinfo is not None and
            0<=(intent.created_at-baseline.observed_at).total_seconds()<=120,'positive TLS baseline outside idle intent window')
    return baseline.spec()


def _snapshot(cluster,intent,baseline,replicas):
    require(Path(cluster.ROOT)==ledger.ROOT and fresh._uid(cluster)==intent.cluster_uid,'idle edge belongs to another cluster')
    spec=_bound(intent,baseline);spec['replicas']=replicas
    obj=fresh._get(cluster,'deployment','haproxy',namespace=edge.EDGE);uid,rv=edge._reference(obj,'apps/v1','Deployment',edge.EDGE,'haproxy')
    gen=obj['metadata'].get('generation');status=obj.get('status')
    require(uid==intent.edge_uid and obj.get('spec')==spec and type(gen) is int and gen>0 and type(status) is dict and
        status.get('observedGeneration')==gen and all(type(status.get(k,0)) is int and status.get(k,0)==replicas for k in
        ('replicas','readyReplicas','availableReplicas','updatedReplicas')) and status.get('terminatingReplicas',0)==0,'idle edge not at exact converged original spec')
    require(edge.service_digest(fresh._get(cluster,'services','-A',namespace=None))==baseline.services_sha256,'idle edge Service topology changed')
    pods=edge._items(fresh._get(cluster,'pods',namespace=edge.EDGE),('List','PodList'));seen=set();haproxy=[]
    for pod in pods:
        meta=pod.get('metadata',{});puid,_=edge._reference(pod,'v1','Pod',edge.EDGE,meta.get('name'))
        require(type(meta.get('name')) is str and j.VOLUME.fullmatch(meta['name']) and puid not in seen,'duplicate or invalid idle edge Pod');seen.add(puid)
        if meta.get('labels',{}).get('app')=='haproxy':haproxy.append(pod)
    require(len(haproxy)==replicas,'unexpected idle HAProxy Pod count')
    if replicas:
        require(haproxy[0].get('status',{}).get('phase')=='Running' and any(v.get('type')=='Ready' and v.get('status')=='True' for v in haproxy[0]['status'].get('conditions',[])),
                'idle baseline HAProxy Pod not ready')
    listener=cluster.run(['ss','-H','-ltn','sport = :443'],capture=True,timeout=10)
    require(type(listener) is str and bool(listener.strip())==bool(replicas),'idle HTTPS listener differs')
    require(fresh._uid(cluster)==intent.cluster_uid,'idle cluster changed during edge read')
    return uid,rv,spec



# A one-shot emergency fence must not wait for the edge it is stopping to
# converge. This reader is deliberately separate from the strict exposure /
# negative-fence snapshot: it authorizes only an exact desired-spec CAS to 0.
# Retrying transport reads is bounded; invalid pins/specs are never retried.
CONTAINMENT_UNCONFIRMED='idle_edge_containment_unconfirmed'
CONTAINMENT_READ_ATTEMPTS=3


def _containment_snapshot(cluster,intent,baseline):
    def get(kind,*names,namespace='vault-chat'):
        return json.loads(cluster.kubectl('get',kind,*names,'-o','json',namespace=namespace,capture=True,timeout=20))
    def same_cluster():
        obj=get('namespace','kube-system',namespace=None)
        uid,_=edge._reference(obj,'v1','Namespace',None,'kube-system')
        require(uid==intent.cluster_uid,'idle containment cluster identity changed')
    require(Path(cluster.ROOT)==ledger.ROOT,'idle containment root differs')
    spec=_bound(intent,baseline)  # strictly original canonical one-replica spec
    for retry in range(CONTAINMENT_READ_ATTEMPTS):
        try:
            same_cluster()
            obj=get('deployment','haproxy',namespace=edge.EDGE);uid,rv=edge._reference(obj,'apps/v1','Deployment',edge.EDGE,'haproxy')
            require(uid==intent.edge_uid and obj.get('spec')==spec,'idle containment original deployment identity/spec changed')
            require(edge.service_digest(get('services','-A',namespace=None))==baseline.services_sha256,'idle containment Service topology changed')
            same_cluster()
            return uid,rv,spec
        except q.QuiesceError:raise
        except (OSError,RuntimeError,subprocess.SubprocessError):
            if retry+1==CONTAINMENT_READ_ATTEMPTS:raise


def _positive(baseline,positive):
    require(type(positive) is real.m.OutsideFence and positive.probe_id==baseline.probe_id and positive.reachable is True and
            positive.observed_at==baseline.observed_at,'independent exact positive TLS control required')
    q._require_fresh(positive.observed_at,private._now(),'idle positive TLS baseline',code='invalid_idle_backup_journal')


def fence(*,cluster,intent,baseline,positive,outside_observer,retain,expected_previous_sha256):
    ledger._guard(intent,pending=True);_bound(intent,baseline);_positive(baseline,positive)
    require(callable(outside_observer) and callable(retain),'independent idle observer and durable retention required')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    count,previous,_,_=ledger.read_chain(intent)
    require(count==0 and previous==expected_previous_sha256 and not any(os.path.lexists(stage/n) for n in ('edge-baseline.json','edge-fence-attempt.json','edge-fenced.json')),
            'prior idle edge attempt requires reconciliation')
    uid,rv,spec=_snapshot(cluster,intent,baseline,1);require(rv==intent.edge_resource_version,'edge changed after idle intent')
    request=real._request(uid,rv,spec,0);base=baseline.encode()
    private._write(stage,'edge-baseline.json',base)
    attempt=private._canonical({'version':1,'kind':'real-idle-edge-fence-attempt','intent_sha256':j.digest(intent.encode()),
        'baseline_sha256':j.digest(base),'request':asdict(request),'activation':False})
    private._write(stage,'edge-fence-attempt.json',attempt)
    require(retain(base)==j.digest(base) and retain(attempt)==j.digest(attempt),'independent idle edge attempt retention differs')
    require(ledger.read_chain(intent)[:2]==(count,previous) and private._read(stage,'edge-baseline.json')==base and
        private._read(stage,'edge-fence-attempt.json')==attempt and _snapshot(cluster,intent,baseline,1)==(uid,rv,spec),'idle edge changed before sole CAS')
    _positive(baseline,positive);ledger._guard(intent,pending=True)
    real._patch(cluster,request,0)
    cluster.kubectl('rollout','status','deployment/haproxy','--timeout=90s',namespace=edge.EDGE,capture=True,timeout=100)
    before=_snapshot(cluster,intent,baseline,0);outside=outside_observer()
    require(type(outside) is real.m.OutsideFence and outside.probe_id==baseline.probe_id and outside.reachable is False and
        outside.observed_at>positive.observed_at,'fresh independent same-endpoint negative TLS control required')
    q._require_fresh(outside.observed_at,private._now(),'idle negative TLS fence',code='invalid_idle_backup_journal')
    require(_snapshot(cluster,intent,baseline,0)==before and ledger.read_chain(intent)[:2]==(count,previous) and
        private._read(stage,'edge-fence-attempt.json')==attempt,'idle fence changed during outside observation')
    proof=private._canonical({'version':1,'kind':'real-idle-edge-fenced','intent_sha256':j.digest(intent.encode()),
        'attempt_sha256':j.digest(attempt),'edge_uid':before[0],'edge_rv':before[1],'outside':asdict(outside),'activation':False})
    private._write(stage,'edge-fenced.json',proof);require(retain(proof)==j.digest(proof),'independent idle fence proof retention differs')
    require(private._read(stage,'edge-fenced.json')==proof and _snapshot(cluster,intent,baseline,0)==before,'idle fence changed before receipt')
    return ledger.advance(intent,phase='edge_fenced',expected_previous_sha256=previous,proof_sha256=j.digest(proof),observed_at=private._now())


@dataclass(frozen=True)
class Observation:
    edge_uid:str
    edge_rv:str
    proof_sha256:str
    outside:real.m.OutsideFence
    backup_authorized:bool=False


def observe_fenced(*,cluster,intent,baseline,outside_observer,proof_sha256):
    """Re-read actual fence and independent TLS during the stopped interval."""
    from scripts.vps import nats_quiesce_k3s as k
    ledger._guard(intent,pending=True);spec=_bound(intent,baseline);stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    count,previous,_,_=ledger.read_chain(intent)
    require(1<=count<=6 and callable(outside_observer) and j.SHA.fullmatch(proof_sha256),'idle fence phase unavailable')
    base=baseline.encode();req=real._request(intent.edge_uid,intent.edge_resource_version,spec,0)
    attempt=private._canonical({'version':1,'kind':'real-idle-edge-fence-attempt','intent_sha256':j.digest(intent.encode()),
        'baseline_sha256':j.digest(base),'request':asdict(req),'activation':False})
    raw=private._read(stage,'edge-fenced.json');proof=k.strict_json(raw)
    row=k.strict_json(private._read(ledger._path(intent),ledger._phase_name(0)))
    require(private._read(stage,'edge-baseline.json')==base and private._read(stage,'edge-fence-attempt.json')==attempt and
        j.digest(raw)==proof_sha256==row.get('proof_sha256') and private._canonical(proof)==raw and
        set(proof)=={'version','kind','intent_sha256','attempt_sha256','edge_uid','edge_rv','outside','activation'} and
        type(proof['version']) is int and proof['version']==1 and proof['kind']=='real-idle-edge-fenced' and proof['intent_sha256']==j.digest(intent.encode()) and
        proof['attempt_sha256']==j.digest(attempt) and proof['edge_uid']==intent.edge_uid and proof['activation'] is False,
        'idle retained fence proof differs')
    before=_snapshot(cluster,intent,baseline,0);require(before[1]==proof['edge_rv'],'idle fenced edge resource version changed')
    observed=outside_observer();require(type(observed) is real.m.OutsideFence and observed.probe_id==baseline.probe_id and observed.reachable is False and
        observed.observed_at>baseline.observed_at,'fresh independent same-endpoint negative TLS control required')
    q._require_fresh(observed.observed_at,private._now(),'idle continued TLS fence',code='invalid_idle_backup_journal')
    require(_snapshot(cluster,intent,baseline,0)==before and ledger.read_chain(intent)[:2]==(count,previous) and
        private._read(stage,'edge-fenced.json')==raw,'idle fence changed during continued observation')
    return Observation(before[0],before[1],proof_sha256,observed)
