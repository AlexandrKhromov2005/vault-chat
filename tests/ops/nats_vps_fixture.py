#!/usr/bin/env python3
import json,os,subprocess,sys,time,base64,selectors
from pathlib import Path
assert os.geteuid()==0 and subprocess.check_output(['hostname'],text=True).strip()=='vault-k3s-restore-test'
assert subprocess.check_output(['systemd-detect-virt'],text=True).strip()=='kvm' and Path('/run/vault-siem-disposable').is_file()
assert 'dev lo' in subprocess.check_output(['ip','route','get','168.113.171.56'],text=True)
assert Path('/opt/vault-chat/DEPLOYED_COMMIT').read_text().strip()=='07d624c3f92d032f162adb6b23708ec440960e92'
work=Path('/root/vault-nats-capacity');sys.path.insert(0,str(work));import nats_route_certs as route
ns='vault-chat'; names=['nats-ha-a','nats-ha-b','nats-ha-c']; kbase=['k3s','kubectl','-n',ns]

def k(*args,data=None,timeout=60):
 p=subprocess.run([*kbase,*args],input=data,text=True,capture_output=True,timeout=timeout)
 if p.returncode:print('kubectl failed',args[:3],p.returncode,flush=True);raise RuntimeError('kubectl failed')
 return p.stdout

def wait(f,seconds):
 deadline=time.monotonic()+seconds
 while time.monotonic()<deadline:
  try:
   v=f()
   if v:return v
  except (RuntimeError,OSError,ValueError,subprocess.TimeoutExpired):pass
  time.sleep(3)
 raise RuntimeError('bounded wait timed out')

def secret(name,values):
 d={'apiVersion':'v1','kind':'Secret','metadata':{'name':name,'namespace':ns},'type':'Opaque','data':{key:base64.b64encode(val if isinstance(val,bytes) else val.encode()).decode() for key,val in values.items()}};k('create','-f','-',data=json.dumps(d))

def probe(pod,*args,timeout=120):
 p=subprocess.run([*kbase,'exec',pod,'--','/probe',*args],capture_output=True,text=True,timeout=timeout)
 if p.returncode:
  # The fixture probe emits only synthetic error categories. Never print raw logs or secrets.
  err=next((x for x in p.stderr.splitlines() if x.startswith('NATS fixture failed:')),None);print('PROBE_FAIL',pod,args[1],(err or 'exec transport')[:160],flush=True);raise RuntimeError('probe failed')
 return p.stdout.strip()

def state(expected,all_current=False):
 result=json.loads(probe('nats-vps-auth-fixture','auth','state'))
 if result['messages']>1:raise AssertionError('duplicate fixture signal')
 if result['messages']!=expected:return None
 if all_current and not result['current']:return None
 assert result['leader'] in [n+'-0' for n in names] and result['consumer_leader'] in [n+'-0' for n in names]
 return result

def pod(name,identity,label):
 d={'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':ns,'labels':{'app':label,'fixture':'nats-vps-capacity'}},'spec':{'restartPolicy':'Never','automountServiceAccountToken':False,'enableServiceLinks':False,'securityContext':{'runAsNonRoot':True,'runAsUser':65532,'runAsGroup':65532,'fsGroup':65532,'seccompProfile':{'type':'RuntimeDefault'}},'containers':[{'name':'probe','image':'vault-chat/nats-ha-probe:vps-course-lab','imagePullPolicy':'Never','command':['/probe','idle'],'env':[{'name':'VAULT_NATS_FIXTURE_PROFILE','value':'vps'},{'name':'RPC_TLS_MODE','value':'mtls'},{'name':'RPC_TLS_DIR','value':'/run/secrets/rpc'}],'readinessProbe':{'exec':{'command':['/probe','not-ready-fixture']},'periodSeconds':10},'volumeMounts':[{'name':'rpc','mountPath':'/run/secrets/rpc','readOnly':True}],'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},'resources':{'requests':{'cpu':'5m','memory':'8Mi'},'limits':{'memory':'64Mi'}}}],'volumes':[{'name':'rpc','secret':{'secretName':'nats-vps-fixture-'+identity,'defaultMode':0o440}}]}}
 # Deliberately never Ready, so no real Auth/Chat service selector can route to probes.
 k('create','-f','-',data=json.dumps(d));wait(lambda:k('get','pod',name,'-o','jsonpath={.status.phase}').strip()=='Running',90)

def mem():return {l.split(':')[0]:int(l.split()[1])//1024 for l in Path('/proc/meminfo').read_text().splitlines() if l.split(':')[0] in ('MemTotal','MemAvailable')}
def base_ready():return subprocess.run(['curl','--noproxy','*','-fsS','--max-time','8','https://168.113.171.56/ready'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
assert os.cpu_count()==2 and 3500<=mem()['MemTotal']<=4096
assert wait(base_ready,240)
assert not any(x.startswith('statefulset.apps/nats') for x in k('get','statefulset','-o','name').splitlines())
assert 'service/nats' not in k('get','svc','-o','name').splitlines()
assert 'secret/rpc-nats' not in k('get','secret','-o','name').splitlines()
print('BASE_READY memory',mem(),flush=True)
# Fresh synthetic CA and leaves; existing app secrets are untouched.
rpc=work/'fixture-rpc'; subprocess.run([sys.executable,str(work/'gen-rpc-certs.py'),str(rpc)],stdout=subprocess.DEVNULL,check=True,timeout=60)
for identity in ('nats','auth','chat','media'):
 leaf=rpc/'rpc'/identity;secret('rpc-nats' if identity=='nats' else 'nats-vps-fixture-'+identity,{n:(leaf/n).read_bytes() for n in ('ca.pem','tls.crt','tls.key')})
for name,values in route.ensure(work/'route-material').items():secret(name,values)
k('apply','-f',str(work/'nats-profile.json'))
for name in names:k('rollout','status','statefulset/'+name,'--timeout=180s',timeout=200)
pvcs=json.loads(k('get','pvc','-o','json'))['items'];p=[x for x in pvcs if x['metadata']['name'].startswith('data-nats-ha-')];assert len(p)==3 and len({x['spec']['volumeName'] for x in p})==3 and all(x['status']['phase']=='Bound' for x in p)
assert len(json.loads(k('get','endpoints','nats-ha-metrics','-o','json'))['subsets'][0]['addresses'])==3
pod('nats-vps-auth-fixture','auth','auth');pod('nats-vps-chat-fixture','chat','chat');pod('nats-vps-deny-fixture','media','auth')
assert probe('nats-vps-deny-fixture','media','deny')=='UNAUTHORIZED_IDENTITY_DENIED'
initial=json.loads(probe('nats-vps-auth-fixture','auth','prepare',timeout=220));leader=initial['leader'];assert initial['current'] and initial['messages']==0
for _ in range(2):assert probe('nats-vps-chat-fixture','chat','publish','before')=='PUBACK_VERIFIED'
assert wait(lambda:state(1,True),50)['leader']==leader
p=subprocess.Popen([*kbase,'exec','nats-vps-auth-fixture','--','/probe','auth','failover',leader],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);sel=selectors.DefaultSelector();sel.register(p.stdout,selectors.EVENT_READ)
try:
 assert sel.select(timeout=85) and p.stdout.readline().strip()=='FAILOVER_READY '+leader
 started=time.monotonic();k('scale','statefulset/'+leader[:-2],'--replicas=0'); k('wait','--for=delete','pod/'+leader,'--timeout=120s',timeout=130)
 out,err=p.communicate(timeout=180);assert p.returncode==0 and out.startswith('FAILOVER_PASS ');print(out.strip(),flush=True)
 for _ in range(2):assert probe('nats-vps-chat-fixture','chat','publish','after')=='PUBACK_VERIFIED'
 assert wait(lambda:state(1),50)['leader']!=leader
 assert probe('nats-vps-auth-fixture','auth','consume','after')=='PAYLOAD_ACK_VERIFIED';wait(lambda:state(0),50)
 print('COMPONENT_FAILOVER_RTO',round(time.monotonic()-started,3),flush=True)
finally:
 sel.close()
 if p.poll() is None:p.kill();p.communicate(timeout=20)
 k('scale','statefulset/'+leader[:-2],'--replicas=1')
k('rollout','status','statefulset/'+leader[:-2],'--timeout=180s',timeout=200);wait(lambda:state(0,True),180)
assert probe('nats-vps-chat-fixture','chat','publish','recovered')=='PUBACK_VERIFIED';assert probe('nats-vps-auth-fixture','auth','consume','recovered')=='PAYLOAD_ACK_VERIFIED';wait(lambda:state(0,True),50)
assert base_ready();print('NATS_VPS_LIVE_PASS',json.dumps({'three_pvc':True,'three_metrics_endpoints':True,'rejoined':True,'no_duplicates':True,'RPO':0,'available_mib':mem()['MemAvailable'],'not_active_app_migration':True}),flush=True)
for name in ('nats-vps-auth-fixture','nats-vps-chat-fixture','nats-vps-deny-fixture'):k('delete','pod',name,'--wait=false')
