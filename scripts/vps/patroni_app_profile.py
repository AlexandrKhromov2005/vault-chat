"""Reviewed application cutover manifest adapter; no cluster calls or secrets.

Accept only exact rendered VPS application/migration objects, transform the
four database endpoints and opt-in migration role mode, never apply them.
The executor must first prove freeze, data consistency, roles, backup and
rollback eligibility; existing standalone resources are not removed here.
"""
from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from typing import Any

from scripts.vps import patroni_four_profile as profiles


class PatroniAppProfileError(ValueError):
    pass


def _lookup(items: Any, kind: str, name: str) -> dict:
    if isinstance(items,(str,bytes,bytearray)) or not isinstance(items,Sequence) or len(items)>128:
        raise PatroniAppProfileError('bounded reviewed manifest sequence required')
    if any(not isinstance(item,dict) for item in items):
        raise PatroniAppProfileError('invalid manifest object')
    matches=[item for item in items if item.get('kind')==kind and item.get('metadata',{}).get('name')==name]
    if len(matches)!=1:
        raise PatroniAppProfileError(f'expected exactly one {kind}/{name}')
    obj=matches[0]
    version='apps/v1' if kind=='Deployment' else 'batch/v1'
    if obj.get('apiVersion')!=version or obj['metadata'].get('namespace')!=profiles.APP_NAMESPACE:
        raise PatroniAppProfileError('workload kind or namespace mismatch')
    return obj


def _container(item: dict, expected: str) -> dict:
    try:
        template=item['spec']['template']
        spec=template['spec']
        container,=spec['containers']
        if (template['metadata']['labels']['app']!=expected or container['name']!=expected
                or spec.get('automountServiceAccountToken') is not False
                or container.get('envFrom') or spec.get('initContainers')):
            raise ValueError
        env=container['env']
        if not isinstance(env,list) or len(env)>128 or any(not isinstance(x,dict) or not isinstance(x.get('name'),str) for x in env):
            raise ValueError
        if len({x['name'] for x in env})!=len(env):
            raise ValueError
    except (TypeError,KeyError,ValueError):
        raise PatroniAppProfileError('unexpected workload template identity or environment') from None
    return container


def _env(container: dict, name: str) -> dict:
    matches=[x for x in container['env'] if x['name']==name]
    if len(matches)!=1:
        raise PatroniAppProfileError('missing or duplicate expected environment variable')
    return matches[0]


def _secret_ref(container: dict, name: str, domain: str, key: str) -> None:
    if _env(container,name)!={'name':name,'valueFrom':{'secretKeyRef':{'name':domain+'-db','key':key}}}:
        raise PatroniAppProfileError('database secret reference differs from reviewed source')


def _url(container: dict, name: str, p: profiles.DomainProfile, *, owner: bool) -> str:
    role=p.owner if owner else p.runtime
    variable='OWNER_PASSWORD' if owner else 'RUNTIME_DB_PASSWORD'
    suffix=f':5432/{p.database}?sslmode=disable'
    old=f'postgres://{role}:$({variable})@{p.domain}-postgres'+suffix
    if _env(container,name)!={'name':name,'value':old}:
        raise PatroniAppProfileError('database URL is not the fixed standalone role and endpoint')
    return f'postgres://{role}:$({variable})@{p.primary_fqdn}'+suffix


def build_cutover_plan(app_objects: Any, job_objects: Any) -> dict[str, Any]:
    """Only exact DB URL StrategicMerge patches, reviewed preprovisioned jobs,
    and explicit domain egress. Caller retains old PVCs and owns all sequencing.
    """
    app_patches=[]; jobs=[]
    for p in profiles.domain_profiles():
        domain=p.domain
        deployment=_lookup(app_objects,'Deployment',domain)
        container=_container(deployment,domain)
        _secret_ref(container,'RUNTIME_DB_PASSWORD',domain,'runtime-password')
        # Runtime must never receive the domain owner password.
        for env in container['env']:
            ref=env.get('valueFrom',{}).get('secretKeyRef',{})
            if ref.get('name')==domain+'-db' and ref.get('key')!='runtime-password':
                raise PatroniAppProfileError('runtime contains unexpected database credential')
        url_name=domain.upper()+'_DATABASE_URL'
        new=_url(container,url_name,p,owner=False)
        app_patches.append({'name':domain,'namespace':profiles.APP_NAMESPACE,
                            'strategic_merge_patch':{'spec':{'template':{'spec':{'containers':[{
                                'name':domain,'env':[{'name':url_name,'value':new}]
                            }]}}}}})
        job=copy.deepcopy(_lookup(job_objects,'Job',domain+'-migrate'))
        c=_container(job,domain+'-migrate')
        _secret_ref(c,'OWNER_PASSWORD',domain,'owner-password')
        if domain=='calls':
            command='/usr/local/bin/calls-migrate'; job_url='CALLS_DATABASE_URL'
            mode='CALLS_RUNTIME_ROLE_MODE'; runtime_password='CALLS_RUNTIME_DB_PASSWORD'
        else:
            command='/usr/local/bin/migrate';job_url='MIGRATION_DATABASE_URL'
            mode='MIGRATION_RUNTIME_MODE';runtime_password='MIGRATION_RUNTIME_PASSWORD'
            if _env(c,'MIGRATION_SERVICE')!={'name':'MIGRATION_SERVICE','value':domain}:
                raise PatroniAppProfileError('migration service identity mismatch')
        if c.get('command')!=[command] or c.get('args') or any(e['name']==mode for e in c['env']):
            raise PatroniAppProfileError('migration command or mode differs from reviewed source')
        _secret_ref(c,runtime_password,domain,'runtime-password')
        new_job_url=_url(c,job_url,p,owner=True)
        _env(c,job_url)['value']=new_job_url
        # The preprovisioned mode no longer changes password or role; do not
        # grant the job unnecessary access to the runtime credential.
        c['env']=[e for e in c['env'] if e['name']!=runtime_password]
        c['env'].append({'name':mode,'value':'preprovisioned'})
        jobs.append(job)
    return {'deployments':app_patches,'migration_jobs':jobs,'app_egress':profiles.build_app_egress()}
