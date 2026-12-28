"""Read-only normal combined reconciliation candidate, not an activation path.

The independently committed active marker pins every render, including data
and migration Jobs. Reuse the exact stage composer without loosening the
legacy standalone guard. Only data and app reconciliation streams are exposed;
CNPG operator/CR, Jobs, CA and Secrets are never applied here.
"""
from scripts.vps import (
    cnpg_active_profile as active,cnpg_nats_active_profile as profile,
    cnpg_nats_stage_render as render,cnpg_nats_runtime_identity as identity,
    cnpg_runtime as db,cnpg_nats_combined_plan as combined,
    nats_cutover_journal as j,
)


def build(*,value,marker_raw,data,source,ha,jobs):
    """Deterministic same-revision candidate for an already active profile."""
    identity.require(type(value) is profile.CombinedProfile,'validated operational profile required')
    record=value.runtime
    identity.require(type(marker_raw) is bytes and j.digest(marker_raw)==record.cnpg_marker_sha256,
                     'CNPG marker differs from combined active profile')
    identity.require(render.digest(data)==value.data_render_sha256 and render.digest(jobs)==value.jobs_render_sha256,
                     'data or Job render differs from committed active profile')
    marker=active.parse_active_profile(marker_raw)
    stage=active.parse_stage_only_profile(postgres_image=marker.postgres_image,operator_image=marker.operator_image,
        storage_profile=marker.storage_profile,nats_profile=marker.nats_profile)
    composed=render.compose(stage,data,source,ha,jobs,source_reviewed=record.standalone_render_sha256,
                            target_reviewed=record.ha_render_sha256)
    identity.require(composed['activation'] is False and composed['stage_only'] is True,'unexpected composition state')
    omitted,_=db._filter_plan_ca_and_secrets(composed,verified_ca_configmaps=None)
    counts=dict(value.replicas);seen=set()
    for item in composed['app']['items']:
        name=item['metadata']['name']
        if item['kind']=='Deployment' and name in counts:
            identity.require(name not in seen,'duplicate active deployment')
            item['spec']['replicas']=counts[name];seen.add(name)
    identity.require(seen==set(counts),'missing committed application deployment')
    all_streams=db.render_apply_streams(composed)
    streams={k:all_streams[k] for k in ('data','app')}
    return {'status':'combined-operational-reconciliation-candidate','scope':record.scope,
            'activation_performed':False,'marker_sha256':j.digest(value.encode()),
            'omitted_public_ca_configmaps':omitted,'layer_sha256':{k:j.digest(v.encode()) for k,v in streams.items()},
            'apply':streams}


def prepare(*,cluster,data,source,ha,jobs,scope='approved-real-provider'):
    """Bind both observations to the exact marker and read-only live guard."""
    args=dict(root=cluster.ROOT,kubectl=cluster.kubectl,source=source,ha=ha,scope=scope)
    before=profile.guard(**args)
    value=profile.read(cluster.ROOT,scope=scope)
    marker_raw=profile.private._read(cluster.ROOT,active.MARKER_NAME,active.MAX_MARKER_BYTES)
    candidate=build(value=value,marker_raw=marker_raw,data=data,source=source,ha=ha,jobs=jobs)
    identity.require(before['marker_sha256']==candidate['marker_sha256'] and profile.guard(**args)==before and
                     profile.read(cluster.ROOT,scope=scope)==value,
                     'active runtime changed across rendering')
    return candidate


def preflight_existing(*,cluster,**args):
    """Only exact live objects, same field manager, no forced conflict or apply.

    This permits observing normal reconciliation after a separate activation;
    it does not install an operational profile, create missing resources, or
    grant permission to apply changes or start the external edge.
    """
    candidate=prepare(cluster=cluster,**args)
    checked={}
    for layer,stream in candidate['apply'].items():
        digest=candidate['layer_sha256'][layer]
        identity.require(j.digest(stream.encode())==digest,'candidate stream digest differs')
        checked[layer],unchanged=combined.preflight_stream(cluster,layer,stream)
        identity.require(unchanged==stream and checked[layer]['stream_sha256']==digest,
                         'API preflight stream differs from active candidate')
    identity.require(prepare(cluster=cluster,**args)==candidate,'operational candidate changed during API preflight')
    return {'status':'combined-operational-existing-preflight','activation_performed':False,
            'marker_sha256':candidate['marker_sha256'],'checked':checked}
