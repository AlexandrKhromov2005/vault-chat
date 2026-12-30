"""Source-only stage plan for exact reviewed standalone and HA renders.
No IO, secret rendering, activation, apply, backup or runtime guard changes.
The reviewed target digest must come from an independently trusted accepted
source render, never from arbitrary caller input at runtime. SIEM does not
enter this helper and its separate validated profile remains independent.
"""
import copy,hashlib,json,re
from scripts.vps import cnpg_operational_profile as op

NS='vault-chat'
AUTH=('Deployment','auth',NS)
NATS=('Service','nats',NS)
REMOVE={('Service','nats-metrics',NS),('StatefulSet','nats',NS),('NetworkPolicy','nats-metrics',NS)}
ADD={('Service','nats-ha-metrics',NS),('Service','nats-ha-peer',NS), *{('StatefulSet','nats-ha-'+letter,NS) for letter in 'abc'}, *{('NetworkPolicy','nats-ha-'+name,NS) for name in ('metrics','route-egress','route-ingress')}}
HASH=re.compile(r'[0-9a-f]{64}\Z')
# Exact broker sub-render digests from both accepted push/preview overlays.
# Changes require independent manifest review and new component acceptance.
SOURCE_BROKER_SHA256='d20dbdb0b882cee614694cd45cd71b184479c38a8461d193b229ccdf6ff86714'
TARGET_BROKER_SHA256='45a46739be2875398d4144baf11776fa0f260e852cd4b7374d114fb0e7e05a22'
PIN='nats:2.15.4-alpine@sha256:fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523'
class RenderError(ValueError):pass

def require(ok,message):
    if not ok:raise RenderError(message)

def objects(raw):
    require(type(raw) is list and 1<=len(raw)<=op.MAX_OBJECTS,'invalid bounded render')
    result={}
    for item in raw:
        require(type(item) is dict and type(item.get('metadata')) is dict,'invalid resource')
        kind=item.get('kind');meta=item['metadata'];name=meta.get('name');namespace=meta.get('namespace')
        require(type(kind) is str and type(name) is str and namespace==NS and kind not in ('Secret','List'),'invalid resource identity')
        require('status' not in item and not (set(meta)&{'uid','resourceVersion','managedFields'}),'live state not a reviewed render')
        key=(kind,name,namespace);require(key not in result,'duplicate resource identity');result[key]=copy.deepcopy(item)
    return result

def digest(raw):
    items=objects(raw)
    return hashlib.sha256(json.dumps([items[k] for k in sorted(items)],sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()).hexdigest()

def cm_key(items,pattern):
    found=[k for k in items if k[0]=='ConfigMap' and re.fullmatch(pattern,k[1])]
    require(len(found)==1,'missing or ambiguous NATS ConfigMap');return found[0]

def env(item):
    try:
        containers=item['spec']['template']['spec']['containers'];matches=[c for c in containers if c['name']=='auth'];require(len(matches)==1,'invalid Auth container identity');e=matches[0]['env'];require(type(e) is list and len({v['name'] for v in e})==len(e),'duplicate Auth environment');return e
    except (KeyError,TypeError):raise RenderError('invalid Auth environment') from None

def compose(profile,data,source,target,jobs,*,source_reviewed,target_reviewed):
    require(getattr(profile,'stage_only',False) is True and getattr(profile,'active_marker',True) is False,'explicit stage-only profile required')
    require(type(source_reviewed) is str and HASH.fullmatch(source_reviewed) and source_reviewed==digest(source),'source digest mismatch')
    require(type(target_reviewed) is str and HASH.fullmatch(target_reviewed) and target_reviewed==digest(target),'target digest mismatch')
    a,b=objects(source),objects(target)
    old=cm_key(a,r'nats-[a-z0-9]{10}');new=cm_key(b,r'nats-ha-config-[a-z0-9]{10}')
    remove=REMOVE|{old};add=ADD|{new}
    require(a.keys()-b.keys()==remove and b.keys()-a.keys()==add,'unexpected resource additions or removals')
    require(digest([a[k] for k in remove|{NATS}])==SOURCE_BROKER_SHA256,'standalone broker resources differ from reviewed set')
    require(digest([b[k] for k in add|{NATS}])==TARGET_BROKER_SHA256,'HA broker resources differ from reviewed set')
    changed={k for k in a.keys()&b.keys() if a[k]!=b[k]}
    require(changed=={AUTH,NATS},'unexpected common resource changes')
    candidate=copy.deepcopy(a[AUTH]);e=env(candidate)
    require([v for v in e if v['name']=='AUTH_PUSH_NATS_URL']==[{'name':'AUTH_PUSH_NATS_URL','value':'tls://nats:4222'}],'Auth must retain TLS NATS URL')
    require(not any(v['name']=='AUTH_PUSH_NATS_REPLICAS' for v in e),'unexpected source replication setting')
    e.append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
    require(candidate==b[AUTH],'unexpected changes to Auth beyond replication')
    svc=copy.deepcopy(a[NATS]);require(svc['spec']['selector']=={'app':'nats'},'source Service selector mismatch');svc['spec']['selector']['broker']='nats-ha';require(svc['spec']['ports']==[{'port':4222}],'source NATS Service ports mismatch');svc['spec']['ports']=[{'name':'client','port':4222,'protocol':'TCP','targetPort':'client'}];svc['spec']['type']='ClusterIP'
    require(svc==b[NATS],'unexpected NATS Service change')
    for letter in 'abc':
        ss=b[('StatefulSet','nats-ha-'+letter,NS)];spec=ss['spec'];containers=spec['template']['spec']['containers'];require(type(spec['replicas']) is int and spec['replicas']==1 and [c['image'] for c in containers if c['name']=='nats']==[PIN],'unexpected broker version or replica count')
    # Existing validator is deliberately called with the complete standalone
    # render and retains all four DB transformations. Never pass HA resources
    # through its forbidden-runtime guard or loosen that guard globally.
    plan=op.build_operational_plan(profile,data,source,jobs)
    require(plan['stage_only'] is True and plan['activation'] is False,'unexpected CNPG plan state')
    items=objects(plan['app']['items'])
    require(all(items[k]==a[k] for k in remove|{NATS}), 'existing CNPG plan changed broker resources')
    for k in remove:del items[k]
    require(not (items.keys()&add),'colliding target resources')
    for k in add|{NATS}:items[k]=b[k]
    e=env(items[AUTH]);require(not any(v['name']=='AUTH_PUSH_NATS_REPLICAS' for v in e),'unexpected adapted Auth replication setting')
    e.append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
    # Output intentionally labeled as non-operational draft; original CNPG
    # marker's nats_profile stays standalone, no new active marker is emitted.
    return {'status':'combined-stage-render-draft','activation':False,'stage_only':True,'source_sha256':source_reviewed,'target_sha256':target_reviewed,'cnpg':plan['cnpg'],'data':plan['data'],'jobs':plan['jobs'],'app':{'apiVersion':'v1','kind':'List','items':[items[k] for k in sorted(items)]}}
