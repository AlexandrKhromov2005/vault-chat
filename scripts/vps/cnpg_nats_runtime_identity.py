"""Private combined-runtime identity record, no activation or marker writer.

A trusted coordinator must independently authenticate the paired backup and
recovery receipts and retain the digest of this record. A valid document alone
is not that evidence, is not permission to open ingress, and does not change
the existing standalone-only normal-operation guard. The record pins storage,
not replaceable Pod/container identities, so normal Kubernetes recovery can
be checked without treating a different database or broker disk as a restart.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from scripts.vps import (
    cnpg_active_profile as active, cnpg_nats_stage_render as render,
    nats_cutover_journal as j, nats_cutover_storage as storage,
    nats_quiesce as q,
)

MAX_BYTES=12*1024
KIND='cnpg-nats-runtime-identity'
SCOPES=('synthetic-fixture','approved-real-provider')
ORIGINS=('migration','fresh-recovery')
KEYS={'version','kind','scope','origin','cluster_uid','deployed_commit',
      'cnpg_marker_sha256','standalone_render_sha256','ha_render_sha256',
      'checkpoint_sha256','recovery_receipt_sha256','active_stores','retained_original'}


def require(ok,message):
    if not ok:
        raise q.QuiesceError(message,code='invalid_combined_runtime_identity')


def matches(pattern,value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _store(value):
    require(type(value) is storage.RetainedClaim and matches(j.VOLUME,value.pvc)
            and matches(j.UID,value.uid) and matches(j.VOLUME,value.volume)
            and matches(j.UID,value.volume_uid),'invalid retained store identity')
    return value


def _stores(values,old,origin):
    require(type(values) is tuple and len(values)==3,'exact three HA stores required')
    rows=tuple(_store(v) for v in values)
    require(tuple(v.pvc for v in rows)==tuple(sorted(q.expected_topology('ha').pvcs)),
            'unexpected HA claim names or order')
    if origin=='migration':
        require(_store(old).pvc==storage.OLD,'exact retained standalone store required')
    else:
        require(old is None,'fresh recovery must not retain an old standalone store')
    all_rows=rows+((old,) if old is not None else ())
    require(len({x.uid for x in all_rows})==len(all_rows)
            and len({x.volume for x in all_rows})==len(all_rows)
            and len({x.volume_uid for x in all_rows})==len(all_rows)
            and not ({x.uid for x in all_rows}&{x.volume_uid for x in all_rows}),
            'overlapping retained store identities')


@dataclass(frozen=True)
class RuntimeIdentity:
    version:int
    kind:str
    scope:str
    origin:str
    cluster_uid:str
    deployed_commit:str
    cnpg_marker_sha256:str
    standalone_render_sha256:str
    ha_render_sha256:str
    checkpoint_sha256:str
    recovery_receipt_sha256:str
    active_stores:tuple[storage.RetainedClaim,...]
    retained_original:storage.RetainedClaim|None

    def __post_init__(self):
        require(type(self.version) is int and self.version==1 and self.kind==KIND
                and self.scope in SCOPES and self.origin in ORIGINS,
                'invalid combined runtime record version/scope/origin')
        require(matches(j.UID,self.cluster_uid) and matches(j.COMMIT,self.deployed_commit)
                and all(matches(j.SHA,getattr(self,key)) for key in
                        ('cnpg_marker_sha256','standalone_render_sha256','ha_render_sha256',
                         'checkpoint_sha256','recovery_receipt_sha256'))
                and self.standalone_render_sha256!=self.ha_render_sha256
                and self.checkpoint_sha256!=self.recovery_receipt_sha256,
                'invalid runtime record digest or identity')
        _stores(self.active_stores,self.retained_original,self.origin)

    def encode(self):
        raw=json.dumps(asdict(self),sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
        require(len(raw)<=MAX_BYTES,'runtime identity exceeds bound')
        return raw


def _pairs(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,'duplicate runtime identity field')
        out[k]=v
    return out


def _decode_store(row):
    require(type(row) is dict and set(row)=={'pvc','uid','volume','volume_uid'},
            'invalid runtime store schema')
    return _store(storage.RetainedClaim(**row))


def decode(raw,*,expected_sha256):
    """Parse only canonical bytes matching a separately trusted digest."""
    require(type(raw) is bytes and 0<len(raw)<=MAX_BYTES
            and matches(j.SHA,expected_sha256) and j.digest(raw)==expected_sha256,
            'runtime identity digest or size mismatch')
    try:
        obj=json.loads(raw,object_pairs_hook=_pairs)
        require(type(obj) is dict and set(obj)==KEYS and type(obj['active_stores']) is list,
                'invalid runtime identity schema')
        obj['active_stores']=tuple(_decode_store(x) for x in obj['active_stores'])
        if obj['retained_original'] is not None:
            obj['retained_original']=_decode_store(obj['retained_original'])
        result=RuntimeIdentity(**obj)
        require(result.encode()==raw,'noncanonical runtime identity bytes')
        return result
    except (ValueError,TypeError,KeyError,UnicodeDecodeError) as exc:
        raise q.QuiesceError('malformed runtime identity',code='invalid_combined_runtime_identity') from exc


def _evidence(observation,origin):
    if origin=='migration':
        require(type(observation) is storage.StorageEvidence,'migration storage evidence required')
        old=observation.original
    else:
        require(type(observation) is storage.FreshStorageEvidence,'fresh storage evidence required')
        old=None
    require(observation.topology.topology==q.expected_topology('ha')
            and len(observation.topology.brokers)==3,'wrong HA topology evidence')
    stores=tuple(sorted(observation.active,key=lambda x:x.pvc))
    _stores(stores,old,origin)
    require({(x.pvc,x.uid,x.volume) for x in stores}==
            {(x.pvc,x.pvc_uid,x.volume) for x in observation.topology.brokers},
            'broker and retained store observation differ')
    return stores,old


def bind(*,journal,scope,origin,cluster_uid,checkpoint_sha256,recovery_receipt_sha256,observation):
    """Build identity *after* trusted live evidence; does not authenticate receipts."""
    require(type(journal) is j.Journal and journal.phase in ('ha_clients_staged','ha_verified')
            and origin in ORIGINS and scope in SCOPES,'wrong provisional runtime phase')
    source=journal.identity
    stores,old=_evidence(observation,origin)
    if origin=='migration':
        require(cluster_uid==source.cluster_uid and old==storage.RetainedClaim(
            storage.OLD,source.standalone_pvc_uid,source.standalone_volume,source.standalone_volume_uid),
            'migration original cluster or retained store changed')
    else:
        require(cluster_uid!=source.cluster_uid and all(
            {v.uid,v.volume_uid}.isdisjoint({source.standalone_pvc_uid,source.standalone_volume_uid})
            and v.volume!=source.standalone_volume for v in stores),
            'fresh runtime reused source cluster or standalone identity')
    return RuntimeIdentity(1,KIND,scope,origin,cluster_uid,source.deployed_commit,
        source.cnpg_marker_sha256,source.standalone_render_sha256,source.ha_render_sha256,
        checkpoint_sha256,recovery_receipt_sha256,stores,old)


def verify_live(record,*,scope,cluster_uid,deployed_commit,marker_raw,source,ha,observation):
    """Check current identity against authenticated record; allow Pod replacement."""
    require(type(record) is RuntimeIdentity and scope==record.scope
            and cluster_uid==record.cluster_uid and deployed_commit==record.deployed_commit,
            'runtime scope, cluster or revision changed')
    require(type(marker_raw) is bytes and j.digest(marker_raw)==record.cnpg_marker_sha256,
            'runtime CNPG marker changed')
    active.parse_active_profile(marker_raw)
    require(render.digest(source)==record.standalone_render_sha256
            and render.digest(ha)==record.ha_render_sha256,'runtime source render changed')
    require(_evidence(observation,record.origin)==(record.active_stores,record.retained_original),
            'runtime storage identity changed')
    return record
