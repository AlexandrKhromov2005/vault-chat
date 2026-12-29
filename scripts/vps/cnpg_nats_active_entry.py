"""Ordinary boot for an already committed real combined profile, exact read-only.

Kubernetes controllers, not this command, recover existing objects after
reboot. It waits for their actual readiness then performs existing-only
server dry-runs with no force, creation, reconciliation mutation or legacy
fallback. A missing object, changed revision or failed quorum needs explicit
recovery. Backup, version update and restart remain separately guarded until
their real operational acceptance paths are implemented.
"""
import fcntl
import os
from pathlib import Path
import sys
import stat
import time

from scripts.vps import (cnpg_nats_active_profile as active,cnpg_nats_operational_plan as plan,
    cnpg_nats_runtime_identity as identity,cnpg_runtime as db,cnpg_activation_entry as entry,
    nats_cutover_journal as j,nats_quiesce as q)

require=identity.require
ROOT=Path('/opt/vault-chat')


def _wait_existing(cluster,value):
    end=time.monotonic()+360
    def timeout(maximum):
        remaining=int(end-time.monotonic());require(remaining>0,'combined existing readiness deadline exceeded');return min(remaining,maximum)
    for domain in ('auth','chat','media','calls'):
        seconds=timeout(180)
        cluster.kubectl('wait','--for=condition=Ready','clusters.postgresql.cnpg.io','--all',
                        f'--timeout={seconds}s',namespace='vault-cnpg-'+domain,capture=True,timeout=seconds+5)
    # Only existing objects can become Ready. Never recreate/restart a broker,
    # run migration Jobs, overwrite TLS/Secrets, or scale a Deployment here.
    for name in (*q.expected_topology('ha').statefulsets,'minio'):
        seconds=timeout(90)
        cluster.kubectl('rollout','status','statefulset/'+name,f'--timeout={seconds}s',namespace=q.NAMESPACE,capture=True,timeout=seconds+5)
    for name in (*[k for k,_ in value.replicas],'redis','profile-cache'):
        seconds=timeout(90)
        cluster.kubectl('rollout','status','deployment/'+name,f'--timeout={seconds}s',namespace=q.NAMESPACE,capture=True,timeout=seconds+5)
    for name in ('haproxy','coturn'):
        seconds=timeout(90)
        cluster.kubectl('rollout','status','deployment/'+name,f'--timeout={seconds}s',namespace=cluster.EDGE,capture=True,timeout=seconds+5)


def verify_existing(cluster):
    root=Path(cluster.ROOT);entry.require_lock(root)
    require(root==ROOT and cluster.compose_project()=='vault-chat' and cluster.marker_present(),
            'fixed existing real cluster root required')
    value=active.read(root,scope='approved-real-provider')
    require(type(value) is active.CombinedProfile and value.runtime.scope=='approved-real-provider',
            'exact independently committed real combined marker required')
    require(not os.environ.get('VAULT_CLUSTER_APP') and not os.environ.get('VAULT_EDGE_ADDRESS') and cluster.push_enabled(),
            'combined runtime requires exact reviewed push and public edge, no overrides')
    cluster.wait_system();require(cluster.configured_preview() is None,'combined preview separately gated')
    values=cluster.environment(root/'.env.vps');entry.verify_image_revisions(cluster,values['VAULT_IMAGE_TAG'],value.runtime.deployed_commit)
    _wait_existing(cluster,value)
    layers={name:db._render_layer(name,render=cluster.render,values=values,manifests=dirs,kubectl=cluster.kubectl)
            for name,dirs in (('data',{'data':cluster.MANIFESTS/'data'}),('jobs',{'jobs':cluster.MANIFESTS/'jobs'}),
                              ('source',{'source':cluster.MANIFESTS/'push'}),('ha',{'ha':cluster.MANIFESTS/'push-ha'}))}
    # The operational preflight checks all exact object UIDs, server-side
    # dry-run and stable live fields; it never uses cluster.apply (force).
    checked=plan.preflight_existing(cluster=cluster,scope='approved-real-provider',**layers)
    require(checked['activation_performed'] is False and checked['marker_sha256']==j.digest(value.encode()) and
            active.read(root,scope='approved-real-provider')==value,'committed operational marker changed')
    cluster.ready(values)
    require(active.read(root,scope='approved-real-provider')==value,'combined marker changed after HTTPS readiness')
    # A final snapshot rechecks live quorum/storage/TLS/controller identities.
    final=active.guard(root=root,kubectl=cluster.kubectl,source=layers['source'],ha=layers['ha'],scope='approved-real-provider')
    require(final['marker_sha256']==checked['marker_sha256'] and final['broker_count']==3 and final['activation_performed'] is False,
            'combined runtime changed after read-only boot preflight')
    entry.require_lock(root);return checked


def main(argv=None):
    fd=None
    try:
        require(not (sys.argv[1:] if argv is None else argv) and os.geteuid()==0 and Path.cwd()==ROOT,'fixed root read-only combined command required')
        from scripts.vps import cluster
        require(Path(cluster.ROOT)==ROOT,'unexpected runtime root')
        info=ROOT.lstat();require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and info.st_gid==0 and not info.st_mode&0o022 and ROOT.resolve()==ROOT,
                                 'unsafe combined operation root')
        fd=os.open(ROOT/'.vps.lock',os.O_RDWR|os.O_NOFOLLOW);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if fd!=8:os.dup2(fd,8,inheritable=False);os.close(fd);fd=8
        os.environ['VAULT_LOCK_HELD']='1';result=verify_existing(cluster)
        print('Combined real runtime is healthy; exact existing-only dry-run passed')
        return 0
    except Exception:
        print('Combined real read-only boot verification failed; explicit recovery required',file=sys.stderr);return 1
    finally:
        if fd is not None:os.close(fd)


if __name__=='__main__':sys.exit(main())
