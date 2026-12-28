from dataclasses import replace
import json,unittest
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_fresh_restore as f,nats_cutover_journal as j
from tests.ops.test_cnpg_nats_active_profile import record
from tests.ops.test_cnpg_nats_stage_render import make,stage_profile

class NewFreshRestoreTests(unittest.TestCase):
    def test_exact_record_bound_plan_keeps_replica_counts(self):
        data,source,ha,jobs=make();marker=b'fixture'
        bound=replace(record(marker=j.digest(marker)),standalone_render_sha256=f.render.digest(source),ha_render_sha256=f.render.digest(ha))
        streams=f._plan(bound,marker,stage_profile(),data,source,ha,jobs)
        replicas=f._replicas(streams['app']);self.assertEqual(set(replicas),set(j.DEPLOYMENTS))
        self.assertIn('nats-ha-a',streams['app']);self.assertNotIn('public-ca-placeholder',streams['app'])
        zero=json.loads(f.previous._zero_app_stream(streams['app']))['items']
        self.assertTrue(all(x['spec']['replicas']==0 for x in zero if x['kind']=='Deployment' and x['metadata']['name'] in j.DEPLOYMENTS))
        with self.assertRaises(f.fresh.FreshRestoreError):f._plan(bound,b'wrong',stage_profile(),data,source,ha,jobs)
        with self.assertRaises(f.render.RenderError):f._plan(replace(bound,ha_render_sha256='0'*64),marker,stage_profile(),data,source,ha,jobs)
    def test_no_source_storage_reuse_even_cross_uid_roles(self):
        old=record();new=tuple(replace(x,uid='00000000-0000-0000-0000-%012d'%(i+100),volume_uid='00000000-0000-0000-0000-%012d'%(i+200),volume='new-'+str(i)) for i,x in enumerate(old.active_stores))
        with patch.object(f.identity,'_evidence',return_value=(new,None)):
            self.assertEqual(f._distinct_storage(old,object()),new)
        for field in ('uid','volume_uid','volume'):
            with self.subTest(field=field),patch.object(f.identity,'_evidence',return_value=((replace(new[0],**{field:getattr(old.active_stores[-1],field)}),*new[1:]),None)):
                with self.assertRaises(f.fresh.FreshRestoreError):f._distinct_storage(old,object())
        with patch.object(f.identity,'_evidence',return_value=((replace(new[0],uid=old.active_stores[1].volume_uid),*new[1:]),None)):
            with self.assertRaises(f.fresh.FreshRestoreError):f._distinct_storage(old,object())
