"""Create the exact reviewed fresh-recovery edge, fenced at zero replicas.

This is the actual recovery coordinator step, not an ordinary install or
external exposure. Creation is exclusive, with a durable one-shot intent;
partial/ambiguous results remain fenced and require explicit reconciliation.
The migration path must use the existing edge CAS protocol instead.
"""
import copy,json,os,re
from pathlib import Path
from scripts.vps import (cnpg_nats_combined_plan as plan,cnpg_nats_combined_runtime as runtime,
    cnpg_nats_runtime_identity as identity,nats_combined_fresh_restore as fresh,
    nats_cutover_journal as j,nats_cutover_provider_intent as private,
    nats_cutover_operations as op,nats_cutover_edge_fence as fence,nats_quiesce as q)

EDGE='vault-chat-edge'
INTENT=j.COMBINED_EDGE_STAGE_NAME
DEPLOYMENTS={'haproxy','coturn'}


def require(ok,message):
    if not ok:raise q.QuiesceError(message,code='invalid_combined_fresh_edge')


def reviewed_zero(edge,expected_sha256):
    require(type(edge) is list and len(edge)==4,'exact reviewed four edge resources required')
    items={};config={};deploy={}
    for item in edge:
        require(type(item) is dict and type(item.get('metadata')) is dict,'malformed edge resource')
        meta=item['metadata'];name=meta.get('name');kind=item.get('kind')
        require(meta.get('namespace')==EDGE and type(name) is str and 'status' not in item and
                not set(meta)&{'uid','resourceVersion','managedFields','deletionTimestamp'},'not a reviewed edge render')
        key=kind,name;require(key not in items,'duplicate edge object');items[key]=copy.deepcopy(item)
        if kind=='ConfigMap':
            match=re.fullmatch(r'(haproxy|coturn)-[a-z0-9]{10}',name)
            require(item.get('apiVersion')=='v1' and match is not None and match[1] not in config,'unexpected edge ConfigMap')
            config[match[1]]=name
        else:
            require(kind=='Deployment' and item.get('apiVersion')=='apps/v1' and name in DEPLOYMENTS,'unexpected edge workload')
            spec=item.get('spec',{});pod=spec.get('template',{}).get('spec',{});containers=pod.get('containers',[])
            require(type(spec.get('replicas')) is int and spec['replicas']==1 and pod.get('hostNetwork') is True and
                    pod.get('automountServiceAccountToken') is False and spec.get('selector')=={'matchLabels':{'app':name}} and
                    type(containers) is list and len(containers)==1 and containers[0].get('name')==name and
                    re.fullmatch(r'(haproxy|coturn/coturn):[^@]+@sha256:[0-9a-f]{64}',containers[0].get('image','')) is not None,
                    'unexpected public edge workload definition')
            deploy[name]=item
    require(set(config)==set(deploy)==DEPLOYMENTS,'incomplete reviewed edge')
    ordered=[items[k] for k in sorted(items)]
    require(identity.matches(j.SHA,expected_sha256) and j.digest(private._canonical(ordered))==expected_sha256,'independent edge render digest differs')
    for name in DEPLOYMENTS:
        spec=items['Deployment',name]['spec'];volumes=spec['template']['spec']['volumes']
        require(any(v.get('configMap',{}).get('name')==config[name] for v in volumes),'edge does not mount reviewed ConfigMap')
        spec['replicas']=0
    return ordered


def _get(cluster,kind,name):
    value=cluster.kubectl('get',kind,name,'--ignore-not-found','-o','json',namespace=EDGE,capture=True)
    if not value.strip():return None
    rows=plan._objects(value);require(len(rows)==1,'ambiguous edge observation');return next(iter(rows.values()))


def _check(obj,wanted):
    require(type(obj) is dict and op._declared_fields_equal(wanted,obj),'created edge object differs from reviewed zero-replica render')
    meta=obj['metadata'];uid=meta.get('uid')
    require(identity.matches(j.UID,uid) and meta.get('deletionTimestamp') is None,'invalid created edge UID')
    return uid


def stage(*,cluster,edge,edge_sha256,expected_plan_sha256,expected_checked,**args):
    """Real zero-replica creation under the already authenticated recovery lock."""
    root=Path(cluster.ROOT);record=args['record'];require(record.origin=='fresh-recovery','existing migration edge requires CAS')
    require(not os.path.lexists(root/INTENT),'fresh edge creation already attempted; reconcile instead')
    zero=reviewed_zero(edge,edge_sha256)
    checked=plan.preflight_existing(cluster=cluster,expected_plan_sha256=expected_plan_sha256,**args)
    require(checked['checked']==expected_checked and checked['activation'] is False,'accepted Kubernetes preflight differs')
    fresh._edge_and_apps_zero(cluster,staged=False)
    # The complete live Service inventory must have no alternate external ingress.
    service=fence.service_digest(fresh._get(cluster,'services','-A',namespace=None))
    # Dry-run every creation before any real write. A prior ConfigMap or
    # Deployment is an unexpected recovery state, not permission to overwrite.
    for item in zero:
        kind,name=item['kind'],item['metadata']['name'];require(_get(cluster,kind,name) is None,'edge resource already exists: '+name)
        out=cluster.kubectl('create','--dry-run=server','-f','-','-o','json',namespace=None,stdin=json.dumps(item),capture=True)
        values=plan._objects(out);require(len(values)==1 and op._declared_fields_equal(item,next(iter(values.values()))),'edge server dry-run changed fields: '+name)
    fresh._edge_and_apps_zero(cluster,staged=False)
    require(service==fence.service_digest(fresh._get(cluster,'services','-A',namespace=None)),'public Service inventory changed')
    raw=private._canonical({'version':1,'kind':'combined-fresh-edge-stage','scope':record.scope,'cluster_uid':record.cluster_uid,
        'plan_sha256':expected_plan_sha256,'intent_sha256':args['expected_intent_sha256'],'edge_sha256':edge_sha256,
        'zero_sha256':j.digest(private._canonical(zero)),'services_sha256':service,'activation':False})
    private._write(root,INTENT,raw);require(private._read(root,INTENT)==raw,'edge intent not durably recorded')
    ids={}
    for item in zero: # ConfigMaps precede Deployments, both Deployments are zero.
        kind,name=item['kind'],item['metadata']['name'];require(_get(cluster,kind,name) is None,'edge object appeared before exclusive creation')
        result=cluster.kubectl('create','-f','-','-o','json',namespace=None,stdin=json.dumps(item),capture=True)
        values=plan._objects(result);require(len(values)==1,'ambiguous create result')
        ids[name]=_check(next(iter(values.values())),item)
        require(_check(_get(cluster,kind,name),item)==ids[name],'created edge identity changed')
    def fenced():
        require(cluster.host_ports_free() and cluster.private_edge_ports_free(),'edge listener appeared during zero-replica creation')
        require(not fresh._get(cluster,'pods',namespace=EDGE)['items'] and not fresh._get(cluster,'statefulsets',namespace=EDGE)['items'],'unexpected edge Pod or StatefulSet')
        require(service==fence.service_digest(fresh._get(cluster,'services','-A',namespace=None)),'edge Service inventory changed')
        for item in zero:
            actual=_get(cluster,item['kind'],item['metadata']['name']);require(_check(actual,item)==ids[item['metadata']['name']],'edge identity changed after creation')
            if item['kind']=='Deployment':
                status=actual.get('status',{});require(all(status.get(k,0)==0 for k in ('replicas','readyReplicas','availableReplicas','updatedReplicas')),'nonzero edge workload')
    fenced()
    runtime.verify_paired_runtime(root=root,record=record,journal=args['journal'],marker_raw=args['marker_raw'],source=args['source'],ha=args['ha'],kubectl=cluster.kubectl,scope=args['scope'],paired_raw=args['paired_raw'],paired_sha256=args['paired_sha256'])
    fenced();require(private._read(root,INTENT)==raw,'edge intent changed')
    return {'status':'fresh-edge-created-fenced','intent_sha256':j.digest(raw),'scope':record.scope,'ids':ids,'activation':False,'edge_fenced':True}
