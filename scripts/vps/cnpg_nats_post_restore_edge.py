"""One-shot zero-edge stage and synthetic exposure of the NEW restored runtime.

Neither step writes active markers, removes pending journals, or permits ordinary
operations. External observations must be independently retained by the isolated
host. Ambiguous writes require explicit reconciliation; no automatic retry.
"""
import copy,json,os,socket,subprocess
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from scripts.vps import (cnpg_activation_entry as entry,cnpg_nats_post_restore_guard as guard,
    cnpg_nats_fresh_edge as edge,cnpg_nats_fresh_edge_start as start,cnpg_nats_runtime_identity as identity,
    nats_combined_fresh_restore as fresh,nats_combined_paired_receipt as paired,nats_cutover_journal as j,
    nats_cutover_edge_fence as fence,nats_cutover_operations as op,nats_cutover_provider_intent as private,
    nats_quiesce as q)

require=edge.require
PAIR_KEYS={'version','kind','scope','source_cluster_uid','target_cluster_uid','source_runtime_sha256',
    'checkpoint_sha256','stage_sha256','replay_sha256','app_sha256','pending_sha256','active_stores','live_apps_sha256',
    'ready_gateway_uids','previous_gateway_evidence_sha256','live_gateway_evidence_sha256','edge_fenced','activation','restore_verified'}
STAGE_KEYS={'version','kind','scope','cluster_uid','paired_sha256','edge_sha256','zero_sha256','services_sha256','activation'}
PROBE_KEYS={'version','scope','cluster_uid','stage_sha256','observed_at','endpoint','tls_reachable','probe_id'}


def _fixture(root,record):
    entry.require_lock(root)
    require(root==Path('/opt/vault-chat') and record.scope=='synthetic-fixture' and os.geteuid()==0 and
        socket.gethostname()=='vault-k3s-restore-test' and Path('/run/vault-siem-disposable').is_file() and
        subprocess.check_output(['systemd-detect-virt'],text=True,timeout=10).strip()=='kvm', 'isolated synthetic fixture only')
    require(not any(os.path.lexists(root/name) for name in (j.COMBINED_EDGE_START_ATTEMPT_NAME,j.COMBINED_EDGE_STOP_ATTEMPT_NAME)),
        'prior edge attempt exists; reconcile instead')


def _same_pair(raw,sha,live):
    old=paired._document(raw,sha,PAIR_KEYS);current=paired._document(live,j.digest(live),PAIR_KEYS)
    require(type(old['version']) is int and old['version']==1 and old['kind']=='post-containment-recovery-paired-read-only' and
        old['scope']=='synthetic-fixture' and old['edge_fenced'] is True and old['activation'] is old['restore_verified'] is False and
        all(identity.matches(j.SHA,x['live_gateway_evidence_sha256']) for x in (old,current)) and
        all(old[k]==current[k] for k in PAIR_KEYS-{'live_gateway_evidence_sha256'}),
        'new live paired evidence changed beyond fresh TLS observation')
    return old


def _negative(raw,sha,*,uid,stage_sha):
    p=paired._document(raw,sha,PROBE_KEYS)
    try: stamp=datetime.fromisoformat(p['observed_at'])
    except (ValueError,TypeError) as exc:raise q.QuiesceError('invalid outside probe time',code='invalid_combined_fresh_edge') from exc
    require(type(p['version']) is int and p['version']==1 and p['scope']=='synthetic-fixture' and p['cluster_uid']==uid and
        p['stage_sha256']==stage_sha and p['endpoint']=='synthetic-loopback:24443' and p['tls_reachable'] is False and
        identity.matches(j.SHA,p['probe_id']),'independent outside TLS negative control differs')
    q._require_fresh(stamp,private._now(),'new outside TLS negative control',code='invalid_combined_fresh_edge')


def stage(*,cluster,edge_render,edge_sha256,paired_raw,paired_sha256,guard_args):
    root=Path(cluster.ROOT);record=guard_args['source_record'];_fixture(root,record)
    require(not os.path.lexists(root/j.COMBINED_EDGE_STAGE_NAME),'edge stage already attempted')
    zero=edge.reviewed_zero(edge_render,edge_sha256)
    live=guard.inspect(cluster=cluster,**guard_args);doc=_same_pair(paired_raw,paired_sha256,live)
    services=fence.service_digest(fresh._get(cluster,'services','-A',namespace=None))
    for item in zero:
        kind,name=item['kind'],item['metadata']['name'];require(edge._get(cluster,kind,name) is None,'edge already exists')
        result=edge.plan._objects(cluster.kubectl('create','--dry-run=server','-f','-','-o','json',namespace=None,stdin=json.dumps(item),capture=True))
        require(len(result)==1 and op._declared_fields_equal(item,next(iter(result.values()))),'edge dry-run changed fields')
    fresh._edge_and_apps_zero(cluster,staged=False)
    require(services==fence.service_digest(fresh._get(cluster,'services','-A',namespace=None)),'public Service inventory changed')
    raw=private._canonical({'version':1,'kind':'new-post-restore-edge-stage','scope':record.scope,'cluster_uid':doc['target_cluster_uid'],
        'paired_sha256':paired_sha256,'edge_sha256':edge_sha256,'zero_sha256':j.digest(private._canonical(zero)),
        'services_sha256':services,'activation':False})
    _fixture(root,record);private._write(root,j.COMBINED_EDGE_STAGE_NAME,raw)
    ids={}
    for item in zero:
        require(private._read(root,j.COMBINED_EDGE_STAGE_NAME)==raw,'edge stage intent changed')
        kind,name=item['kind'],item['metadata']['name'];require(edge._get(cluster,kind,name) is None,'edge appeared prior to creation')
        result=edge.plan._objects(cluster.kubectl('create','-f','-','-o','json',namespace=None,stdin=json.dumps(item),capture=True))
        require(len(result)==1,'ambiguous edge create');ids[name]=edge._check(next(iter(result.values())),item)
        require(edge._check(edge._get(cluster,kind,name),item)==ids[name],'created edge identity changed')
    for name in ('coturn','haproxy'):
        cluster.kubectl('rollout','status','deployment/'+name,'--timeout=90s',namespace=edge.EDGE,capture=True,timeout=100)
    start._observe(cluster=cluster,zero=zero,expected_ids=ids,service_sha=services)
    require(private._read(root,j.COMBINED_EDGE_STAGE_NAME)==raw,'edge stage intent changed')
    return {'stage_sha256':j.digest(raw),'ids':ids,'activation':False}


def execute(*,cluster,edge_render,edge_sha256,paired_raw,paired_sha256,stage_sha256,expected_ids,
            negative_raw,negative_sha256,guard_args):
    root=Path(cluster.ROOT);record=guard_args['source_record'];_fixture(root,record)
    zero=edge.reviewed_zero(edge_render,edge_sha256)
    require(type(expected_ids) is dict and set(expected_ids)=={x['metadata']['name'] for x in zero} and
        len(set(expected_ids.values()))==4 and all(identity.matches(j.UID,x) for x in expected_ids.values()),'external staged identity required')
    raw=private._read(root,j.COMBINED_EDGE_STAGE_NAME);doc=paired._document(raw,stage_sha256,STAGE_KEYS)
    require(type(doc['version']) is int and doc['version']==1 and doc['scope']==record.scope and doc['kind']=='new-post-restore-edge-stage' and
        doc['cluster_uid']==fresh._uid(cluster) and doc['paired_sha256']==paired_sha256 and doc['edge_sha256']==edge_sha256 and
        doc['zero_sha256']==j.digest(private._canonical(zero)) and doc['activation'] is False,'staged edge intent differs')
    def observe():return start._observe(cluster=cluster,zero=zero,expected_ids=expected_ids,service_sha=doc['services_sha256'])
    def negative():_negative(negative_raw,negative_sha256,uid=doc['cluster_uid'],stage_sha=stage_sha256)
    negative();before=observe();live=guard._inspect(cluster=cluster,edge_observer=observe,**guard_args)
    _same_pair(paired_raw,paired_sha256,live);after=observe();require(before==after,'staged edge changed')
    requests=[]
    for name in ('coturn','haproxy'):
        uid,rv,spec,_=after[name];requests.append(op.Request('PATCH','/apis/apps/v1/namespaces/'+edge.EDGE+'/deployments/'+name,[
            {'op':'test','path':'/metadata/uid','value':uid},{'op':'test','path':'/metadata/resourceVersion','value':rv},
            {'op':'test','path':'/spec','value':spec},{'op':'replace','path':'/spec/replicas','value':1}]))
    negative();_fixture(root,record);require(private._read(root,j.COMBINED_EDGE_STAGE_NAME)==raw,'stage intent changed')
    attempt=private._canonical({'version':1,'kind':'new-post-restore-edge-start-attempt','scope':record.scope,
        'stage_sha256':stage_sha256,'paired_sha256':paired_sha256,'negative_sha256':negative_sha256,
        'requests':[asdict(x) for x in requests],'activation':False})
    private._write(root,j.COMBINED_EDGE_START_ATTEMPT_NAME,attempt)
    for req,name in zip(requests,('coturn','haproxy'),strict=True):
        entry.require_lock(root);require(private._read(root,j.COMBINED_EDGE_START_ATTEMPT_NAME)==attempt,'start attempt changed')
        result=edge.plan._objects(cluster.kubectl('patch','deployment',name,'--type=json','--patch-file=/dev/stdin','-o','json',
            namespace=edge.EDGE,stdin=json.dumps(req.body),capture=True,timeout=30));require(len(result)==1,'ambiguous edge CAS')
        spec=copy.deepcopy(req.body[2]['value']);spec['replicas']=1;obj=next(iter(result.values()))
        require(obj.get('metadata',{}).get('uid')==req.body[0]['value'] and obj.get('spec')==spec,'edge CAS differs')
        cluster.kubectl('rollout','status','deployment/'+name,'--timeout=90s',namespace=edge.EDGE,capture=True,timeout=100)
        obj=edge._get(cluster,'Deployment',name);status=obj['status']
        require(obj['metadata']['uid']==req.body[0]['value'] and obj['spec']==spec and
            status.get('observedGeneration')==obj['metadata']['generation'] and
            all(type(status.get(k)) is int and status[k]==1 for k in ('replicas','readyReplicas','availableReplicas','updatedReplicas')) and
            status.get('terminatingReplicas',0)==0,'edge did not converge')
    require(private._read(root,j.COMBINED_EDGE_START_ATTEMPT_NAME)==attempt and private._read(root,j.COMBINED_EDGE_STAGE_NAME)==raw,
        'edge stage/start intent changed')
    return {'attempt_sha256':j.digest(attempt),'activation':False}
