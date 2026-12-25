import dataclasses,unittest
from scripts.vps import patroni_backup_client as c,patroni_backup_preflight as b,patroni_four_profile as p

RUN='deadbeefdeadbeef'

class BackupClient(unittest.TestCase):
 def test_secret_only_owner_and_bounded_client(self):
  for d in p.domain_profiles():
   x=c.build_client(d.domain,RUN)
   spec=x['spec'];container=spec['containers'][0]
   self.assertEqual(x['metadata']['labels']['app'],d.domain+'-migrate')
   self.assertFalse(spec['automountServiceAccountToken'])
   self.assertTrue(container['securityContext']['readOnlyRootFilesystem'])
   self.assertEqual(container['env'][0]['valueFrom']['secretKeyRef'],{'name':d.domain+'-db','key':'owner-password'})
   self.assertEqual(container['readinessProbe']['exec']['command'],['false'])
   self.assertEqual(container['image'],c.POSTGRES_IMAGE)
   self.assertIn(d.primary_fqdn,c.observe_argv(d.domain,RUN))
   self.assertIn('inet_server_addr()',c.observe_argv(d.domain,RUN)[-1])
  for run in ('../etc','A'*16,'123',None):
   with self.assertRaises(ValueError):c.build_client('auth',run)
  for limit in (True,0,1801):
   with self.assertRaises(ValueError):c.build_client('auth',RUN,limit)
 def test_argv_no_shell_or_password_and_refuse_domain_mix(self):
  d=p.DOMAIN_PROFILES['chat']
  plan=b.BackupRestorePlan(domain=d.domain,namespace=d.namespace,service_name=d.base,service_address=d.primary_fqdn,
   pod_name=d.base+'-0',pod_uid='test',pod_ip='10.42.0.10',port=5432,database=d.database,role=d.owner)
  dump=c.transfer_argv(plan,RUN)
  restore=c.transfer_argv(plan,RUN,restore=True)
  self.assertIn('pg_dump',dump);self.assertNotIn('-i',dump)
  self.assertIn('pg_restore',restore);self.assertIn('-i',restore);self.assertIn('--exit-on-error',restore)
  self.assertNotIn('sh',restore);self.assertNotIn('PGPASSWORD',restore)
  with self.assertRaises(ValueError):c.transfer_argv(dataclasses.replace(plan,role='auth'),RUN)
  with self.assertRaises(ValueError):c.transfer_argv(dataclasses.replace(plan,service_address='other'),RUN)
