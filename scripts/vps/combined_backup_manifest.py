"""Source-only format-3 manifest for a quiesced combined-profile backup.

Only schema and artifact identity validation. No file IO, credentials, age
invocation, remote upload, signature, restore, activation, or COMPLETE marker.
A real executor must construct from an independently verified live checkpoint
and capture every component under the same exclusive transition operation.
Off-host verification must fully age-authenticate every ciphertext, validate
artifact formats and SIEM snapshot receipt, and compare the verified plaintext
hashes before any restore; this draft cannot grant that verification.
"""
from datetime import datetime,timezone
import hashlib,json,re

VERSION=3
KIND='vault-chat-combined-clean-backup'
FILES=('auth.dump.age','calls.dump.age','chat.dump.age','config.tar.gz.age','media-objects.tar.gz.age','media.dump.age','images.txt','siem-manifest.json.age','siem-repository.tar.gz.age')
PIN='nats:2.15.4-alpine@sha256:fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523'
MAX_BYTES=16384
MAX_FILE_BYTES=64*1024**3
MAX_TOTAL_BYTES=128*1024**3
SHA=re.compile(r'[0-9a-f]{64}\Z')
COMMIT=re.compile(r'[0-9a-f]{40}\Z')
UID=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
STAMP=re.compile(r'[0-9]{8}T[0-9]{6}Z\Z')
TIMES=('checkpoint_before','backup_started','backup_finished','checkpoint_after')
KEYS={'version','kind','backup_id','source_commit','cluster_uid','nats','checkpoint','artifacts','siem_receipt_sha256','auth_marks_fingerprint'}
CHECKPOINT={'checkpoint_before','backup_started','backup_finished','checkpoint_after','inventory_sha256','quiesce_sha256','watermark_sha256'}
NATS={'topology','image','stream','consumer','duplicate_horizon_seconds','stream_messages','pending','ack_pending','redelivered','waiting','last_seq','ack_floor_stream'}

class ManifestError(ValueError):pass

def require(ok,message):
    if not ok:raise ManifestError(message)

def match(pattern,value):return type(value) is str and pattern.fullmatch(value) is not None

def count(value):return type(value) is int and 0<=value<2**64

def pairs(items):
    out={}
    for key,value in items:
        require(key not in out,'duplicate manifest key');out[key]=value
    return out

def constant(_):raise ManifestError('nonfinite number')

def canonical(data):
    try:out=json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
    except (TypeError,ValueError,RecursionError):raise ManifestError('invalid canonical manifest') from None
    require(len(out.encode())<=MAX_BYTES,'manifest exceeds bounds');return out

def timestamp(value):
    require(match(STAMP,value),'invalid backup identity')
    try:return int(datetime.strptime(value,'%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp())
    except ValueError:raise ManifestError('invalid backup identity timestamp') from None

def verify_artifacts(artifacts,actual):
    require(type(artifacts) is dict and set(artifacts)==set(FILES),'incomplete combined artifact inventory')
    total=0
    for k,data in artifacts.items():
        require(type(data) is dict and set(data)=={'bytes','sha256','plaintext_sha256'},'invalid artifact record')
        require(type(data['bytes']) is int and 0<data['bytes']<=MAX_FILE_BYTES and match(SHA,data['sha256']) and match(SHA,data['plaintext_sha256']),'invalid artifact size or digest')
        if k=='images.txt':require(data['sha256']==data['plaintext_sha256'],'unencrypted image inventory digest mismatch')
        total+=data['bytes']
    require(total<=MAX_TOTAL_BYTES,'artifact total exceeds bound')
    if actual is not None:
        # Actual hashes must come from an independent read and full age
        # authentication, never extracted from the candidate manifest itself.
        require(type(actual) is dict and actual==artifacts,'artifact bytes or authenticated plaintext digest mismatch')


def validate(text,*,actual_artifacts=None,now=None):
    require(type(text) is str and 0<len(text.encode())<=MAX_BYTES,'invalid manifest length')
    try:obj=json.loads(text,object_pairs_hook=pairs,parse_constant=constant)
    except (ValueError,TypeError,RecursionError):raise ManifestError('invalid manifest JSON') from None
    require(type(obj) is dict and set(obj)==KEYS and canonical(obj)==text,'unexpected/noncanonical manifest')
    require(type(obj['version']) is int and obj['version']==VERSION and obj['kind']==KIND,'unrecognized combined backup format')
    begun=timestamp(obj['backup_id']);require(match(COMMIT,obj['source_commit']) and match(UID,obj['cluster_uid']),'invalid deployed source identity')
    require(match(SHA,obj['siem_receipt_sha256']) and match(SHA,obj['auth_marks_fingerprint']),'missing SIEM or Auth-mark proof digest')
    n=obj['nats'];require(type(n) is dict and set(n)==NATS,'invalid NATS proof shape')
    require(n['topology']=='ha' and n['image']==PIN and n['stream']=='PUSH_SIGNALS' and n['consumer']=='auth-push','wrong NATS profile or image')
    require(type(n['duplicate_horizon_seconds']) is int and n['duplicate_horizon_seconds']==120,'wrong dedup horizon')
    require(all(count(n[x]) and n[x]==0 for x in ('stream_messages','pending','ack_pending','redelivered','waiting')),'NATS queue not clean')
    require(count(n['last_seq']) and count(n['ack_floor_stream']) and n['ack_floor_stream']<=n['last_seq'],'invalid empty queue watermark')
    cp=obj['checkpoint'];require(type(cp) is dict and set(cp)==CHECKPOINT,'invalid checkpoint shape')
    require(all(match(SHA,cp[x]) for x in ('inventory_sha256','quiesce_sha256','watermark_sha256')),'missing checkpoint evidence digests')
    require(all(type(cp[x]) is int and 946684800<=cp[x]<=4102444800 for x in TIMES),'invalid checkpoint timestamps')
    a,b,c,d=(cp[x] for x in TIMES);require(a+120<=b<=c<=d and d-a<=3600 and begun==b,'inconsistent backup bracket/horizon')
    if now is not None:require(type(now) is int and d<=now+120,'backup checkpoint is in the future')
    verify_artifacts(obj['artifacts'],actual_artifacts)
    return obj


def digest(text):
    validate(text)
    return hashlib.sha256(text.encode()).hexdigest()
