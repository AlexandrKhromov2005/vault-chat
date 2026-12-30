"""Read-only, lock-bound plan for starting the exact staged fresh edge.

The externally retained stage receipt is mandatory. An independent outside
probe and a durable one-shot executor are still required before any patch.
This module does not mutate the API or mark either profile active.
"""
import copy,json
from pathlib import Path
from scripts.vps import (
    cnpg_nats_fresh_edge as edge, cnpg_nats_combined_intent as combined,
    cnpg_nats_combined_runtime as runtime, nats_cutover_edge_fence as fence,
    nats_cutover_journal as j, nats_cutover_operations as op,
    nats_combined_fresh_restore as fresh,
)


def _observe(*, cluster, zero, expected_ids, service_sha):
    require=edge.require
    require(cluster.host_ports_free() and cluster.private_edge_ports_free(),
            'edge ports not fenced')
    for kind in ('pods','statefulsets'):
        require(not fence._items(fresh._get(cluster,kind,namespace=edge.EDGE),
                                ('List','PodList' if kind=='pods' else 'StatefulSetList')),
                'unexpected live edge workload')
    require(fence.service_digest(fresh._get(cluster,'services','-A',namespace=None))==service_sha,
            'external Service inventory changed')
    observed={}
    for item in zero:
        kind,name=item['kind'],item['metadata']['name']
        obj=edge._get(cluster,kind,name)
        uid=edge._check(obj,item)
        require(uid==expected_ids[name],'staged edge UID changed')
        actual_uid,rv=fence._reference(obj,item['apiVersion'],kind,edge.EDGE,name)
        require(actual_uid==uid,'edge resource identity differs')
        # A subset match is not sufficient: an extra sidecar, environment
        # key or workload security field must not become the trusted CAS spec.
        # Kubernetes derives defaults via a dry-run replacement of the exact
        # reviewed zero-render, at the same UID and resourceVersion.
        replacement=copy.deepcopy(item)
        replacement['metadata'].update(uid=uid,resourceVersion=rv)
        returned=edge.plan._objects(cluster.kubectl('replace','--dry-run=server','-f','-','-o','json',
                    namespace=None,stdin=json.dumps(replacement),capture=True))
        require(len(returned)==1,'ambiguous edge default observation')
        defaulted=next(iter(returned.values()))
        require(edge._check(defaulted,item)==uid and
                all(obj.get(k)==defaulted.get(k) for k in ('spec','data','binaryData','immutable')),
                'staged edge differs from reviewed exact server defaults')
        if kind=='Deployment':
            generation=obj['metadata'].get('generation')
            state=obj.get('status')
            require(type(generation) is int and generation>0 and type(state) is dict and
                    state.get('observedGeneration')==generation and
                    all(type(state.get(k,0)) is int and state.get(k,0)==0 for k in
                        ('replicas','readyReplicas','availableReplicas','updatedReplicas','terminatingReplicas')),
                    'edge has not converged at zero')
        observed[name]=(uid,rv,copy.deepcopy(obj.get('spec')),copy.deepcopy(obj.get('data')))
    return observed


def prepare(*,cluster,edge_render,edge_sha256,stage_sha256,expected_ids,
            expected_plan_sha256,expected_intent_sha256,record,journal,marker_raw,
            source,ha,scope,paired_raw,paired_sha256):
    """Return two exact UID/RV/spec CAS requests; never execute them."""
    require=edge.require;root=Path(cluster.ROOT)
    require(scope==record.scope and record.origin=='fresh-recovery',
            'separately accepted fresh-recovery scope required')
    zero=edge.reviewed_zero(edge_render,edge_sha256)
    require(type(expected_ids) is dict and set(expected_ids)=={x['metadata']['name'] for x in zero} and
            len(set(expected_ids.values()))==4 and
            all(edge.identity.matches(j.UID,x) for x in expected_ids.values()),
            'externally retained exact four edge identities required')
    bound=dict(root=root,expected_sha256=expected_intent_sha256,record=record,journal=journal,
               marker_raw=marker_raw,scope=scope,paired_raw=paired_raw,paired_sha256=paired_sha256)
    live=dict(root=root,record=record,journal=journal,marker_raw=marker_raw,source=source,ha=ha,
              kubectl=cluster.kubectl,scope=scope,paired_raw=paired_raw,paired_sha256=paired_sha256)
    first=combined.require_bound(**bound)
    service_sha=fence.service_digest(fresh._get(cluster,'services','-A',namespace=None))
    expected=edge.private._canonical({'version':1,'kind':'combined-fresh-edge-stage',
        'scope':scope,'cluster_uid':record.cluster_uid,'plan_sha256':expected_plan_sha256,
        'intent_sha256':expected_intent_sha256,'edge_sha256':edge_sha256,
        'zero_sha256':j.digest(edge.private._canonical(zero)),'services_sha256':service_sha,'activation':False})
    require(edge.identity.matches(j.SHA,stage_sha256) and j.digest(expected)==stage_sha256 and
            edge.private._read(root,edge.INTENT)==expected,'durable staged edge receipt differs')
    before=_observe(cluster=cluster,zero=zero,expected_ids=expected_ids,service_sha=service_sha)
    result=runtime.verify_paired_runtime(**live)
    require(result['scope']==scope and result['activation'] is False,
            'paired live runtime not verified')
    after=_observe(cluster=cluster,zero=zero,expected_ids=expected_ids,service_sha=service_sha)
    require(before==after and first==combined.require_bound(**bound) and
            edge.private._read(root,edge.INTENT)==expected,'edge or durable operation changed')
    # coturn first, HTTPS ingress last. A later one-shot executor must perform
    # a real external negative control and persist its attempt before either CAS.
    requests=[]
    for name in ('coturn','haproxy'):
        uid,rv,spec,_=after[name]
        requests.append(op.Request('PATCH','/apis/apps/v1/namespaces/'+edge.EDGE+'/deployments/'+name,[
            {'op':'test','path':'/metadata/uid','value':uid},
            {'op':'test','path':'/metadata/resourceVersion','value':rv},
            {'op':'test','path':'/spec','value':spec},
            {'op':'replace','path':'/spec/replicas','value':1}]))
    return tuple(requests)


def execute_synthetic(*,cluster,negative_probe_raw,negative_probe_sha256,**args):
    """One-shot scale in the disposable recovery fixture only.

    The isolated host harness supplies the separately captured negative TLS
    observation bound to this stage. Real migration/activation cannot use
    this test executor. Partial/ambiguous outcomes are deliberately fenced
    by the existing recovery and this new attempt marker.
    """
    import os,socket,subprocess
    from datetime import datetime,timezone
    from dataclasses import asdict
    from scripts.vps import cnpg_activation_entry as entry
    require=edge.require;root=Path(cluster.ROOT);record=args['record']
    require(record.scope==args['scope']=='synthetic-fixture' and record.origin=='fresh-recovery' and
            os.geteuid()==0 and socket.gethostname()=='vault-k3s-restore-test' and
            Path('/run/vault-siem-disposable').is_file() and
            subprocess.check_output(['systemd-detect-virt'],text=True,timeout=10).strip()=='kvm',
            'edge executor is strictly isolated-fixture-only')
    marker=j.COMBINED_EDGE_START_ATTEMPT_NAME
    require(not os.path.lexists(root/marker),'existing edge start attempt requires reconciliation')
    def negative():
        try:
            proof=json.loads(negative_probe_raw)
            stamp=datetime.fromisoformat(proof['observed_at'])
        except (ValueError,TypeError,KeyError) as exc:
            raise edge.q.QuiesceError('invalid independent TLS probe',code='invalid_combined_fresh_edge') from exc
        require(type(proof) is dict and edge.private._canonical(proof)==negative_probe_raw and
                edge.identity.matches(j.SHA,negative_probe_sha256) and j.digest(negative_probe_raw)==negative_probe_sha256 and
                set(proof)=={'version','scope','cluster_uid','stage_sha256','observed_at','endpoint','tls_reachable','probe_id'} and
                type(proof['version']) is int and proof['version']==1 and proof['scope']==record.scope and
                proof['cluster_uid']==record.cluster_uid and proof['stage_sha256']==args['stage_sha256'] and
                proof['tls_reachable'] is False and proof['endpoint']=='synthetic-loopback:24443' and
                edge.identity.matches(j.SHA,proof['probe_id']),'negative probe scope or identity differs')
        edge.q._require_fresh(stamp,datetime.now(timezone.utc),'isolated outside TLS negative control',
                              code='invalid_combined_fresh_edge')
    negative()
    requests=prepare(cluster=cluster,**args)
    negative();entry.require_lock(root)
    require(not os.path.lexists(root/marker),'edge start attempt appeared during preflight')
    require(j.digest(edge.private._read(root,edge.INTENT))==args['stage_sha256'],'staged edge changed')
    attempt=edge.private._canonical({'version':1,'kind':'combined-fresh-edge-start-attempt','scope':record.scope,
        'stage_sha256':args['stage_sha256'],'probe_sha256':negative_probe_sha256,
        'requests':[asdict(x) for x in requests],'activation':False})
    edge.private._write(root,marker,attempt)
    require(edge.private._read(root,marker)==attempt,'durable edge start attempt changed')
    started={}
    for req,name in zip(requests,('coturn','haproxy'),strict=True):
        entry.require_lock(root)
        require(edge.private._read(root,marker)==attempt,'durable attempt changed during start')
        out=cluster.kubectl('patch','deployment',name,'--type=json','--patch-file=/dev/stdin','-o','json',
                            namespace=edge.EDGE,stdin=json.dumps(req.body),capture=True,timeout=30)
        objects=edge.plan._objects(out);require(len(objects)==1,'ambiguous edge patch response')
        obj=next(iter(objects.values()));spec=copy.deepcopy(req.body[2]['value']);spec['replicas']=1
        require(obj.get('metadata',{}).get('uid')==req.body[0]['value'] and obj.get('spec')==spec,
                'edge patch response differs from exact requested result')
        cluster.kubectl('rollout','status','deployment/'+name,'--timeout=90s',namespace=edge.EDGE,capture=True,timeout=100)
        live=edge._get(cluster,'Deployment',name)
        require(live.get('metadata',{}).get('uid')==req.body[0]['value'] and live.get('spec')==spec,
                'edge identity or spec changed after start')
        status=live.get('status',{});generation=live['metadata'].get('generation')
        require(type(generation) is int and generation>0 and status.get('observedGeneration')==generation and
                all(type(status.get(k)) is int and status[k]==1 for k in ('replicas','readyReplicas','availableReplicas','updatedReplicas')) and
                status.get('terminatingReplicas',0)==0,'edge did not converge to one ready replica')
        started[name]=req.body[0]['value']
    require(edge.private._read(root,marker)==attempt,'durable attempt changed after start')
    return {'status':'synthetic-edge-started','scope':record.scope,'activation':False,
            'attempt_sha256':j.digest(attempt),'ids':started}
