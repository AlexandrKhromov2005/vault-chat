"""Opt-in source-only monitored four-domain Patroni profile.

No runtime callers or secret reads. The caller must provision the existing
narrow vaultmetrics role on each primary, verify replication to standbys, and
create the distinct namespaced Secret refs before applying. Existing singleton
monitoring remains unchanged. This module does not claim synchronous health.
"""
from __future__ import annotations

import copy
import json
from typing import Any

from scripts.vps import patroni_four_profile as profiles, postgres_metrics
from scripts.monitoring import k3s as monitoring
from scripts.monitoring import k3s_workloads

EXPORTER_IMAGE = 'quay.io/prometheuscommunity/postgres-exporter:v0.21.1@sha256:a88794758ad461c75f3825b51cde4bde730bdff04b3b24d00efe14217e41f615'
EXPORTER_PORT = 9187
MONITOR_NAMESPACE = k3s_workloads.NAMESPACE
MONITOR_LABEL = {'app': k3s_workloads.APP_LABEL}
METRIC_VOLUME = 'postgres-metrics'


def _port() -> list[dict[str, Any]]:
    return [{'port': EXPORTER_PORT, 'protocol': 'TCP'}]


def _exporter() -> dict[str, Any]:
    return {
        'name': 'postgres-exporter', 'image': EXPORTER_IMAGE, 'imagePullPolicy': 'IfNotPresent',
        'args': [
            '--datasource.uri=127.0.0.1:5432/postgres?sslmode=disable',
            '--datasource.user-file=/run/secrets/postgres-metrics/user',
            '--datasource.pass-file=/run/secrets/postgres-metrics/password',
            '--no-collector.settings', '--no-collector.stat_statements', '--no-collector.stat_activity',
        ],
        'ports': [{'name': 'pg-metrics', 'containerPort': EXPORTER_PORT, 'protocol': 'TCP'}],
        'resources': {'requests': {'cpu':'10m','memory':'16Mi'}, 'limits':{'cpu':'100m','memory':'64Mi'}},
        'securityContext': {
            'runAsNonRoot':True,'runAsUser':65534,'runAsGroup':65534,
            'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,
            'capabilities':{'drop':['ALL']},
        },
        'volumeMounts':[{'name':METRIC_VOLUME,'mountPath':'/run/secrets/postgres-metrics','readOnly':True}],
    }


def _policy(name: str, namespace: str, selector: dict, direction: str, peers: list[dict]) -> dict:
    key = 'from' if direction == 'Ingress' else 'to'
    return {
        'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy',
        'metadata':{'name':name,'namespace':namespace},
        'spec':{'podSelector':selector,'policyTypes':[direction],
                direction.lower():[{key:peers,'ports':_port()}]},
    }


def build_monitored_manifests(image: str, **verified_dcs: Any) -> dict[str, Any]:
    """Build the exact base profile with loopback-only PG exporter sidecars.

    Secret contents must never enter manifests. A separate verified role
    preparation and scrape validation is required; this is not an installer.
    """
    result = profiles.build_manifests(image, **verified_dcs)
    for p in profiles.domain_profiles():
        config, = [x for x in result['items'] if x['kind']=='ConfigMap' and x['metadata']['namespace']==p.namespace]
        body = json.loads(config['data']['patroni.yml'])
        body['postgresql']['pg_hba'].extend([
            f'host postgres {postgres_metrics.ROLE} 127.0.0.1/32 scram-sha-256',
            f'host postgres {postgres_metrics.ROLE} ::1/128 scram-sha-256',
        ])
        config['data']['patroni.yml'] = json.dumps(body, indent=2, sort_keys=True)+'\n'
        sts, = [x for x in result['items'] if x['kind']=='StatefulSet' and x['metadata']['namespace']==p.namespace]
        spec = sts['spec']['template']['spec']
        spec['containers'].append(_exporter())
        spec['volumes'].append({'name':METRIC_VOLUME,'secret':{
            'secretName':postgres_metrics.secret_name(p.domain),'defaultMode':0o444,
            'items':[{'key':postgres_metrics.USER_KEY,'path':'user'},{'key':postgres_metrics.PASSWORD_KEY,'path':'password'}],
        }})
        result['items'].append(_policy(
            p.domain+'-metrics-ingress',p.namespace,{'matchLabels':p.labels()},'Ingress',
            [{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':MONITOR_NAMESPACE}},
              'podSelector':{'matchLabels':MONITOR_LABEL}}]))
    return result


def build_monitor_egress() -> dict[str, Any]:
    """Explicit additive allow only exporter port from the existing monitor."""
    peers = [{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':p.namespace}},
              'podSelector':{'matchLabels':p.labels()}} for p in profiles.domain_profiles()]
    return {'apiVersion':'v1','kind':'List','items':[
        _policy('patroni-exporter-egress',MONITOR_NAMESPACE,{'matchLabels':MONITOR_LABEL},'Egress',peers)]}


def scrape_jobs() -> list[dict[str, Any]]:
    """One stable target per ordinal, never a load-balanced primary Service."""
    jobs=[]
    for p in profiles.domain_profiles():
        jobs.append({
            'job_name':f'postgres-{p.domain}','sample_limit':15000,'body_size_limit':'8MB',
            'static_configs':[
                {'targets':[f'{p.base}-{i}.{p.peer_service}.{p.namespace}.svc.cluster.local:{EXPORTER_PORT}'],
                 'labels':{'service':'postgres','domain':p.domain,'member':str(i)}} for i in range(profiles.REPLICAS)],
            'metric_relabel_configs':[
                {'source_labels':['__name__'],'regex':monitoring.POSTGRES_METRIC_KEEP_REGEX,'action':'keep'},
                {'source_labels':['__name__','datname'],'separator':';','regex':monitoring._postgres_datname_keep_regex(p.database),'action':'keep'},
                {'regex':'^(?:__name__|job|instance|service|datname|domain|member)$','action':'labelkeep'},
            ],
        })
    return jobs


def role_alert_rules() -> list[dict[str, Any]]:
    """Count every healthy expected target and primary/standby topology.

    Explicit absent checks avoid an empty-vector false healthy state.
    Role metrics do not independently prove sync or absence of lag.
    """
    rules=[]
    for p in profiles.domain_profiles():
        selector='{job="postgres-'+p.domain+'",member=~"0|1|2"}'
        role='pg_replication_is_replica'+selector
        terms=[f'count({role}) != 3',f'absent({role})',
               f'count({role} == 0) != 1',f'absent({role} == 0)',
               f'count({role} == 1) != 2',f'absent({role} == 1)',
               'sum(pg_exporter_last_scrape_error'+selector+') > 0']
        for ordinal in range(profiles.REPLICAS):
            match='{job="postgres-'+p.domain+'",member="'+str(ordinal)+'"}'
            for metric in ('up','pg_up'):
                healthy=metric+match+' == 1'
                terms.extend([f'count({healthy}) != 1',f'absent({healthy})'])
            role_member='pg_replication_is_replica'+match
            terms.extend([f'count({role_member}) != 1',f'absent({role_member})'])
        # Aggregate across per-member absent labels: one actionable alert per domain.
        expr='max('+' or '.join(terms)+')'
        rules.append({'alert':'PatroniDomainTopologyInvalid','expr':expr,'for':'1m',
                      'labels':{'severity':'critical','domain':p.domain,'job':'postgres-'+p.domain,'service':'postgres','condition':'topology'},
                      'annotations':{'summary':f'Patroni {p.domain}: expected one primary and two healthy replicas'}})
    return rules

def patch_rendered_monitoring(rendered: dict[str, Any]) -> dict[str, Any]:
    """Replace only the four known singleton jobs/probes in reviewed render.

    Existing Redis/MinIO/NATS and other application monitoring stays intact.
    Native exporter pg_up replaces obsolete TCP probes on stopped DB Services;
    do not open database port 5432 to the monitoring namespace.
    """
    result = copy.deepcopy(rendered)
    config = result['prometheus']
    jobs = config['scrape_configs']
    replacements = {j['job_name']: j for j in scrape_jobs()}
    replaced = []
    for job in jobs:
        if job['job_name'] not in replacements:
            replaced.append(job)
            continue
        name = job['job_name']
        replacement = replacements.pop(name)
        expected = next(service for key,service,_ in monitoring.POSTGRES_METRICS_SERVICES if key==name)
        if job['static_configs'][0]['targets'] != [f'{expected}.{monitoring.SERVICE_DOMAIN}:{EXPORTER_PORT}']:
            raise ValueError('unexpected singleton PostgreSQL monitoring target')
        replaced.append(replacement)
    if replacements:
        raise ValueError('missing singleton PostgreSQL monitoring jobs')
    old_pg_targets = {f'{d.domain}-postgres.{monitoring.SERVICE_DOMAIN}:5432' for d in profiles.domain_profiles()}
    data_job, = [j for j in replaced if j['job_name']=='data-tcp']
    targets = data_job['static_configs'][0]['targets']
    if not old_pg_targets <= set(targets):
        raise ValueError('missing expected singleton PostgreSQL probe targets')
    data_job['static_configs'][0]['targets'] = [t for t in targets if t not in old_pg_targets]
    config['scrape_configs'] = replaced
    group = result['presence_alert_group']
    removed = [r for r in group['rules'] if r['labels'].get('job')=='data-tcp' and r['labels'].get('instance') in old_pg_targets]
    if len(removed) != 4 or {r['labels']['instance'] for r in removed} != old_pg_targets:
        raise ValueError('missing expected singleton PostgreSQL presence rules')
    group['rules'] = [r for r in group['rules'] if r not in removed]
    result['ha_alert_rules'] = [*result.get('ha_alert_rules', ()), *role_alert_rules()]
    return result

def patch_services_dashboard(text: str) -> str:
    """Preserve existing dashboard; opt-in PG panels select actual primaries."""
    dashboard=json.loads(text)
    panels={p['id']:p for p in dashboard['panels']}
    jobs='postgres-auth|postgres-chat|postgres-media|postgres-calls'
    databases='auth_db|chat_db|media_db|calls_db'
    selector='{job=~"'+jobs+'",member=~"0|1|2",datname=~"'+databases+'"}'
    primary='pg_replication_is_replica{job=~"'+jobs+'",member=~"0|1|2"} == 0'
    expected={22:1,23:2,34:1}
    if any(len(panels[id_]['targets'])!=n for id_,n in expected.items()):
        raise ValueError('unexpected PostgreSQL dashboard panel shape')
    panels[22]['targets'][0]['expr']='sum by (datname) (pg_stat_database_numbackends'+selector+' and on(job,instance) ('+primary+'))'
    panels[22]['description']='Только текущие primary четырёх кластеров PostgreSQL; отсутствие метрики не равно нулю.'
    for target,metric in zip(panels[23]['targets'],('pg_stat_database_xact_commit','pg_stat_database_xact_rollback')):
        target['expr']='sum by (datname) (rate('+metric+selector+'[$__rate_interval]) and on(job,instance) ('+primary+'))'
    panels[23]['description']='Только текущие primary; реплики не удваивают статистику.'
    panels[34]['targets'][0]['expr']='pg_replication_is_replica{job=~"'+jobs+'",member=~"0|1|2"}'
    panels[34]['targets'][0]['legendFormat']='{{job}}/{{member}}'
    panels[34]['description']='12 отдельных экземпляров: 0 = primary, 1 = standby. Не доказывает синхронность и величину задержки.'
    return json.dumps(dashboard,ensure_ascii=False,indent=2)+'\n'
