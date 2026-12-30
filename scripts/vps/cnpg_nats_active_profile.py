"""Private combined operational profile reader; never writes/activates it.

The existing CNPG database marker remains byte-for-byte unchanged. The
combined marker is a separately authenticated commitment to the actual
runtime identity, retained storage, and post-transition acceptance. No
normal runtime caller may infer activation solely from the NATS opt-in.
"""
from dataclasses import dataclass
import json
from pathlib import Path
from scripts.vps import (
    cnpg_active_profile as active, cnpg_nats_runtime_identity as identity,
    nats_cutover_journal as j, nats_cutover_provider_intent as private,
    nats_profile,
)

NAME='.env.cnpg-nats-active'
MAX_BYTES=24*1024
KIND='cnpg-nats-operational-profile'
KEYS={'version','kind','scope','runtime_identity','runtime_identity_sha256',
      'post_transition_backup_sha256','verified_restore_sha256',
      'external_acceptance_sha256','replicas','data_render_sha256','jobs_render_sha256'}


@dataclass(frozen=True)
class CombinedProfile:
    runtime:identity.RuntimeIdentity
    post_transition_backup_sha256:str
    verified_restore_sha256:str
    external_acceptance_sha256:str
    replicas:tuple[tuple[str,int],...]
    data_render_sha256:str
    jobs_render_sha256:str

    def __post_init__(self):
        identity.require(type(self.runtime) is identity.RuntimeIdentity and
            all(identity.matches(j.SHA,x) for x in (self.post_transition_backup_sha256,
                self.verified_restore_sha256,self.external_acceptance_sha256)) and
            len({self.runtime.checkpoint_sha256,self.runtime.recovery_receipt_sha256,
                 self.post_transition_backup_sha256,self.verified_restore_sha256,
                 self.external_acceptance_sha256})==5,
            'combined activation requires distinct backup, restore and live acceptance evidence')
        identity.require(all(identity.matches(j.SHA,x) for x in (self.data_render_sha256,self.jobs_render_sha256)) and
            len({self.data_render_sha256,self.jobs_render_sha256,self.runtime.standalone_render_sha256,
                 self.runtime.ha_render_sha256})==4,'exact independent data and Job renders required')
        identity.require(type(self.replicas) is tuple and len(self.replicas)==len(j.DEPLOYMENTS) and
            all(type(row) is tuple and len(row)==2 and type(row[0]) is str and
                type(row[1]) is int and 1<=row[1]<=j.MAX_REPLICAS for row in self.replicas) and
            tuple(row[0] for row in self.replicas)==tuple(sorted(j.DEPLOYMENTS)),
            'combined profile requires exact five application replica counts')

    def encode(self):
        raw=private._canonical({'version':1,'kind':KIND,'scope':self.runtime.scope,
            'runtime_identity':json.loads(self.runtime.encode()),
            'runtime_identity_sha256':j.digest(self.runtime.encode()),
            'post_transition_backup_sha256':self.post_transition_backup_sha256,
            'verified_restore_sha256':self.verified_restore_sha256,
            'external_acceptance_sha256':self.external_acceptance_sha256,'replicas':self.replicas,
            'data_render_sha256':self.data_render_sha256,'jobs_render_sha256':self.jobs_render_sha256})
        identity.require(len(raw)<=MAX_BYTES,'combined operational marker exceeds bound')
        return raw


def decode(raw,*,scope='approved-real-provider'):
    """Strict canonical marker; explicit synthetic scope never upgrades to real."""
    identity.require(type(raw) is bytes and 0<len(raw)<=MAX_BYTES and scope in identity.SCOPES,
                     'invalid marker size or scope')
    try:
        doc=json.loads(raw,object_pairs_hook=identity._pairs)
        identity.require(type(doc) is dict and set(doc)==KEYS and
            type(doc['version']) is int and doc['version']==1 and doc['kind']==KIND and doc['scope']==scope,
            'combined operational marker scope or schema differs')
        encoded=private._canonical(doc['runtime_identity'])
        runtime=identity.decode(encoded,expected_sha256=doc['runtime_identity_sha256'])
        identity.require(runtime.scope==scope,'nested runtime scope differs')
        value=CombinedProfile(runtime,doc['post_transition_backup_sha256'],
              doc['verified_restore_sha256'],doc['external_acceptance_sha256'],tuple(tuple(x) for x in doc['replicas']),doc['data_render_sha256'],doc['jobs_render_sha256'])
        identity.require(value.encode()==raw,'noncanonical combined operational marker')
        return value
    except (ValueError,TypeError,KeyError,UnicodeDecodeError) as exc:
        raise identity.q.QuiesceError('invalid combined operational marker',code='invalid_combined_runtime_identity') from exc


def read(root,*,scope='approved-real-provider'):
    """Return no combined profile only if marker really absent.

    A present partial/symlink/unsafe marker cannot fall back to standalone.
    Both pre-existing profile files and the journal-free state must agree.
    The separate live guard must still verify the actual accepted runtime.
    """
    root=Path(root);path=root/NAME
    try:path.lstat()
    except FileNotFoundError:return None
    raw=private._read(root,NAME,MAX_BYTES)
    value=decode(raw,scope=scope)
    j.require_no_pending(root)
    try:(root/'.env.cnpg-transition').lstat()
    except FileNotFoundError:pass
    else:identity.require(False,'CNPG transition still pending')
    marker=private._read(root,active.MARKER_NAME,active.MAX_MARKER_BYTES)
    active.parse_active_profile(marker)
    identity.require(j.digest(marker)==value.runtime.cnpg_marker_sha256 and nats_profile.marker_enabled(root),
                     'combined marker disagrees with CNPG or HA opt-in')
    identity.require(private._read(root,NAME,MAX_BYTES)==raw and
                     private._read(root,active.MARKER_NAME,active.MAX_MARKER_BYTES)==marker,
                     'combined or CNPG marker changed across observation')
    return value


def guard(*,root,kubectl,source,ha,scope='approved-real-provider',timeout=120):
    """Read-only normal-runtime validation after a separately reviewed commit.

    There is no dependency on a pending transition or original Pod IDs.
    Every ready application must retain its accepted replica count; broker
    claims/volumes and the cluster remain the exact committed identities.
    """
    from scripts.vps import (
        cnpg_activation_entry as entry, cnpg_runtime as db,
        cnpg_nats_combined_runtime as combined, nats_cutover_locked_source as locked,
        nats_cutover_locked_target as target,nats_cutover_storage as storage,
        nats_quiesce as q,nats_quiesce_k3s as k,nats_quiesce_read as observe,
    )
    root=Path(root);entry.require_lock(root)
    value=read(root,scope=scope)
    identity.require(type(value) is CombinedProfile,'combined active marker absent')
    record=value.runtime
    marker=private._read(root,active.MARKER_NAME,active.MAX_MARKER_BYTES)
    profile=active.parse_active_profile(marker)
    revision=entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()
    uid=db._kubectl_get_json(kubectl,('namespace','kube-system'),namespace=None,label='combined active cluster identity')['metadata']['uid']
    identity.require(uid==record.cluster_uid and revision==record.deployed_commit,
                     'combined active marker belongs to another cluster or revision')
    first_db=db._guard_database_runtime(profile,kubectl=kubectl)
    combined.require_only_reviewed_nats_and_no_siem(kubectl,ha)
    tr=target.TargetTransport(uid);end=k.deadline(timeout)
    def apps():
        value_obs=observe.collect_inventory(tr,timeout=min(30,k.remaining(end)))
        states=value_obs.snapshot.states
        by_name={x.name:x for x in states if type(x) is q.DeploymentState}
        identity.require(len(states)==len(by_name)==len(j.DEPLOYMENTS) and set(by_name)==set(j.DEPLOYMENTS),
                         'combined active application inventory incomplete')
        unique=set()
        for name,count in value.replicas:
            state=q._validate_deployment_state(by_name[name],name)
            ids={state.uid,*[x.uid for x in state.pods]}
            identity.require(state.replicas==count and len(ids)==count+1 and not ids&unique,
                             'application replica count or identity changed')
            unique.update(ids)
        return value_obs
    def stores():
        raw={name:tr.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))) for name,kind in locked.KINDS.items()}
        pvs=tr.volumes(timeout=min(30,k.remaining(end)))
        if record.origin=='migration':
            return storage.verify('ha',original=record.retained_original,pvs=pvs,**raw)
        return storage.verify_fresh_ha(pvs=pvs,**raw)
    def validate(obs):
        return identity.verify_live(record,scope=scope,cluster_uid=uid,deployed_commit=revision,
                                    marker_raw=marker,source=source,ha=ha,observation=obs)
    before=apps();first=stores();validate(first)
    material=target._tls_material(root);secret_ids=target._secret_receipt(tr,material,end)
    after=apps();second=stores();validate(second)
    identity.require(before==after and first==second and
        target._tls_material(root)==material and target._secret_receipt(tr,material,end)==secret_ids,
        'combined active workload, storage or TLS changed during observation')
    combined.require_only_reviewed_nats_and_no_siem(kubectl,ha)
    identity.require(db._guard_database_runtime(profile,kubectl=kubectl)==first_db and
        read(root,scope=scope)==value and entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==revision and
        db._kubectl_get_json(kubectl,('namespace','kube-system'),namespace=None,label='combined active cluster identity')['metadata']['uid']==uid,
        'database or durable active runtime changed while being checked')
    entry.require_lock(root)
    return {'status':'combined-operational-read-only-guard','scope':scope,
        'activation_performed':False,'marker_sha256':j.digest(value.encode()),
        'database_guard':first_db,'broker_count':len(first.active),'replicas':dict(value.replicas)}
