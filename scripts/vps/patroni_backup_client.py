"""Fixed, short-lived backup client profile; no live I/O or activation.

The executor must generate fresh per-run Pod names, verify non-existence,
create the exact reviewed manifest, observe UID/Ready process, verify the
primary before and after each operation, and clean up on all exit paths.
No dump payload, Secret value or live Kubernetes credential enters this API.
"""
from __future__ import annotations

import re
from typing import Any

from scripts.vps import patroni_four_profile as profiles, patroni_backup_preflight as preflight

POSTGRES_IMAGE = 'postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea'
MAX_CLIENT_LIFETIME = 1800


def _domain(domain: str) -> profiles.DomainProfile:
    if domain not in profiles.DOMAINS:
        raise ValueError('unknown PostgreSQL backup domain')
    return profiles.DOMAIN_PROFILES[domain]


def _name(p: profiles.DomainProfile, run_id: str) -> str:
    if not isinstance(run_id,str) or not re.fullmatch(r'[a-f0-9]{16}',run_id):
        raise ValueError('backup client needs a fresh bounded run ID')
    return f'patroni-backup-{p.domain}-{run_id}'


def build_client(domain: str, run_id: str, lifetime: int = 900) -> dict[str, Any]:
    p=_domain(domain)
    name=_name(p,run_id)
    if type(lifetime) is not int or not 30<=lifetime<=MAX_CLIENT_LIFETIME:
        raise ValueError('backup client lifetime must be bounded')
    return {
        'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':profiles.APP_NAMESPACE,
             'labels':{'app':p.domain+'-migrate','vault-backup-run':run_id}},
        'spec':{'restartPolicy':'Never','activeDeadlineSeconds':lifetime,'terminationGracePeriodSeconds':5,
                'automountServiceAccountToken':False,'enableServiceLinks':False,
                'securityContext':{'runAsNonRoot':True,'runAsUser':70,'runAsGroup':70,'seccompProfile':{'type':'RuntimeDefault'}},
                'containers':[{'name':'postgres-client','image':POSTGRES_IMAGE,'imagePullPolicy':'IfNotPresent',
                    'command':['sleep',str(lifetime)],
                    'env':[{'name':'PGPASSWORD','valueFrom':{'secretKeyRef':{'name':p.domain+'-db','key':'owner-password'}}},
                           {'name':'PGCONNECT_TIMEOUT','value':'5'},{'name':'PGSSLMODE','value':'disable'}],
                    'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},
                    'resources':{'requests':{'cpu':'10m','memory':'16Mi'},'limits':{'cpu':'250m','memory':'128Mi'}},
                    # Do not publish this client as a ready Service endpoint.
                    'readinessProbe':{'exec':{'command':['false']},'periodSeconds':5}}]},
    }


def _connection(p: profiles.DomainProfile) -> list[str]:
    return ['-h',p.primary_fqdn,'-p','5432','-U',p.owner,'-d',p.database]


SQL_OBSERVATION = """SELECT json_build_object('database',current_database(),'authenticated_role',session_user,'pg_is_in_recovery',pg_is_in_recovery(),'server_ip',host(inet_server_addr()),'server_port',inet_server_port()) WHERE current_user=session_user;"""


def observe_argv(domain: str, run_id: str) -> list[str]:
    p=_domain(domain)
    return ['-n',profiles.APP_NAMESPACE,'exec',_name(p,run_id),'-c','postgres-client','--',
            'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',*_connection(p),'-c',SQL_OBSERVATION]


def transfer_argv(plan: preflight.BackupRestorePlan, run_id: str, *, restore: bool = False) -> list[str]:
    """Arguments only, no command execution. Requires inspected preflight plan.

    The returned restore command is for a verified fresh empty target only.
    Preserve ownership by authenticating as the exact domain owner, reject
    any error and do not import historical cross-cluster ACLs. The separate
    preprovisioned migration Job establishes reviewed runtime grants.
    """
    if not isinstance(plan,preflight.BackupRestorePlan) or type(restore) is not bool:
        raise ValueError('verified typed preflight and explicit operation required')
    p=_domain(plan.domain)
    if (plan.namespace!=p.namespace or plan.service_name!=p.base or plan.service_address!=p.primary_fqdn
            or plan.database!=p.database or plan.role!=p.owner or plan.port!=5432
            or plan.source_only is not True or plan.recheck_before_and_after is not True):
        raise ValueError('primary preflight does not match domain backup client')
    prefix=['-n',profiles.APP_NAMESPACE,'exec']
    if restore:prefix.append('-i')
    prefix += [_name(p,run_id),'-c','postgres-client','--']
    if restore:
        return prefix+['pg_restore','--no-owner','--no-acl','--exit-on-error',*_connection(p)]
    return prefix+['pg_dump','--format=custom',*_connection(p)]
