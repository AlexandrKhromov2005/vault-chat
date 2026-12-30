"""Pure source fixtures; no cluster or credentials."""
import copy
import json
import unittest

from scripts.vps import patroni_four_profile as p, patroni_metrics as m


class PatroniMetrics(unittest.TestCase):
    def profiles(self):
        return m.build_monitored_manifests('example.invalid/patroni@sha256:'+'a'*64,
            pod_cidr='10.42.0.0/24',dcs_cidr='10.43.0.1/32',dcs_port=443,
            dcs_backend_cidr='10.0.2.15/32',dcs_backend_port=6443)

    def test_strict_sidecar_and_loopback_monitor_hba(self):
        result=self.profiles()
        for domain in p.domain_profiles():
            items=[x for x in result['items'] if x['metadata'].get('namespace')==domain.namespace]
            sts,=[x for x in items if x['kind']=='StatefulSet']
            cfg,=[x for x in items if x['kind']=='ConfigMap']
            spec=sts['spec']['template']['spec']
            self.assertEqual(len(spec['containers']),2)
            exporter=spec['containers'][1]
            self.assertEqual(exporter['image'],m.EXPORTER_IMAGE)
            self.assertTrue(exporter['securityContext']['readOnlyRootFilesystem'])
            self.assertFalse(exporter['securityContext']['allowPrivilegeEscalation'])
            self.assertEqual(exporter['securityContext']['runAsUser'],65534)
            self.assertIn('--no-collector.stat_activity',exporter['args'])
            self.assertNotIn('env',exporter)
            volume=next(x for x in spec['volumes'] if x['name']==m.METRIC_VOLUME)
            self.assertEqual(volume['secret']['secretName'],domain.domain+'-postgres-metrics')
            self.assertEqual({x['key'] for x in volume['secret']['items']},{'user','password'})
            hba=json.loads(cfg['data']['patroni.yml'])['postgresql']['pg_hba']
            self.assertEqual([x for x in hba if 'vaultmetrics' in x],[
                'host postgres vaultmetrics 127.0.0.1/32 scram-sha-256',
                'host postgres vaultmetrics ::1/128 scram-sha-256'])
            policy=next(x for x in items if x['metadata']['name']==domain.domain+'-metrics-ingress')
            self.assertEqual(policy['spec']['ingress'][0]['from'],[
                {'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':m.MONITOR_NAMESPACE}},
                 'podSelector':{'matchLabels':{'app':'monitoring'}}}])
            self.assertEqual(policy['spec']['ingress'][0]['ports'],[{'port':9187,'protocol':'TCP'}])

    def test_egress_no_broad_network(self):
        item,=m.build_monitor_egress()['items']
        self.assertEqual(item['metadata']['namespace'],m.MONITOR_NAMESPACE)
        egress,=item['spec']['egress']
        self.assertEqual(egress['ports'],[{'port':9187,'protocol':'TCP'}])
        self.assertEqual(len(egress['to']),4)
        self.assertEqual({x['namespaceSelector']['matchLabels']['kubernetes.io/metadata.name'] for x in egress['to']},{d.namespace for d in p.domain_profiles()})

    def test_twelve_unique_stable_targets_and_label_filter(self):
        jobs=m.scrape_jobs()
        self.assertEqual([j['job_name'] for j in jobs],['postgres-'+d for d in p.DOMAINS])
        targets=[s['targets'][0] for j in jobs for s in j['static_configs']]
        self.assertEqual(len(targets),12)
        self.assertEqual(len(set(targets)),12)
        for job,domain in zip(jobs,p.domain_profiles()):
            self.assertEqual([s['labels']['member'] for s in job['static_configs']],['0','1','2'])
            self.assertTrue(all(f'.{domain.peer_service}.{domain.namespace}.' in s['targets'][0] for s in job['static_configs']))
            self.assertIn('labelkeep',str(job['metric_relabel_configs']))
            self.assertIn(domain.database,str(job['metric_relabel_configs']))

    def test_topology_alert_metric_absence_is_explicit(self):
        rules=m.role_alert_rules()
        self.assertEqual(len(rules),4)
        for rule,d in zip(rules,p.DOMAINS):
            self.assertEqual(rule['labels']['domain'],d)
            self.assertIn('absent(pg_replication_is_replica',rule['expr'])
            self.assertIn('member=~"0|1|2"',rule['expr'])
            self.assertIn('member="0"',rule['expr'])
            self.assertIn('member="1"',rule['expr'])
            self.assertIn('member="2"',rule['expr'])
            self.assertIn('!= 3',rule['expr'])
            self.assertIn('!= 2',rule['expr'])
            self.assertIn('!= 1',rule['expr'])

    def test_patch_render_is_nondestructive_and_preserves_nats_and_redis(self):
        from scripts.monitoring import k3s
        ports={name:10000+i for i,name in enumerate(k3s.PORT_KEYS)}
        rendered=k3s.render(ports,'192.0.2.1',ha=True)
        original=copy.deepcopy(rendered)
        new=m.patch_rendered_monitoring(rendered)
        self.assertEqual(rendered,original)
        before={j['job_name']:j for j in original['prometheus']['scrape_configs']}
        after={j['job_name']:j for j in new['prometheus']['scrape_configs']}
        self.assertEqual(before['nats'],after['nats'])
        self.assertEqual(before['redis'],after['redis'])
        self.assertEqual(after['data-tcp']['static_configs'][0]['targets'],[f'redis.{k3s.SERVICE_DOMAIN}:6379'])
        self.assertEqual(len([r for r in new['ha_alert_rules'] if r['alert']=='PatroniDomainTopologyInvalid']),4)
        self.assertEqual(len(original['presence_alert_group']['rules'])-len(new['presence_alert_group']['rules']),4)
        self.assertTrue(all(len(after['postgres-'+d]['static_configs'])==3 for d in p.DOMAINS))
        with self.assertRaises(ValueError):m.patch_rendered_monitoring(new)
