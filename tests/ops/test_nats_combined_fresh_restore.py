import json,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import nats_combined_fresh_restore as f,nats_cutover_journal as j

class StageOnlyTests(unittest.TestCase):
    def test_only_five_apps_are_set_zero_broker_unchanged(self):
        apps=[{'kind':'Deployment','metadata':{'name':name},'spec':{'replicas':2}} for name in j.DEPLOYMENTS]
        brokers=[{'kind':'StatefulSet','metadata':{'name':'nats-ha-'+letter},'spec':{'replicas':1}} for letter in 'abc']
        stream=json.dumps({'items':apps+brokers})
        out=json.loads(f._zero_app_stream(stream))['items']
        self.assertEqual([x['spec']['replicas'] for x in out],[0]*5+[1]*3)
        self.assertEqual(json.loads(stream)['items'],apps+brokers)
        with self.assertRaisesRegex(f.fresh.FreshRestoreError,'incomplete'):f._zero_app_stream(json.dumps({'items':apps[:-1]+brokers}))
        with self.assertRaisesRegex(f.fresh.FreshRestoreError,'unexpected'):f._zero_app_stream(json.dumps({'items':apps+apps[:1]+brokers}))

    def test_edge_must_stay_fenced_and_all_apps_at_zero(self):
        c=SimpleNamespace(EDGE='vault-chat-edge',host_ports_free=lambda:True,private_edge_ports_free=lambda:True)
        apps=[{'metadata':{'name':name},'spec':{'replicas':0},'status':{}} for name in j.DEPLOYMENTS]
        def get(c,kind,namespace='vault-chat'):
            if namespace==c.EDGE:return {'items':[]}
            return {'items':apps if kind=='deployments' else []}
        with patch.object(f,'_get',side_effect=get):
            f._edge_and_apps_zero(c,staged=True)
            apps[0]['spec']['replicas']=1
            with self.assertRaisesRegex(f.fresh.FreshRestoreError,'zero'):f._edge_and_apps_zero(c,staged=True)
        c.host_ports_free=lambda:False
        with self.assertRaisesRegex(f.fresh.FreshRestoreError,'listening'):f._edge_and_apps_zero(c,staged=False)

    def test_pending_recovery_marker_blocks_normal_python(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path);j.require_no_pending(root)
            marker=root/j.RECOVERY_INTENT_NAME;marker.symlink_to(root/'none')
            with self.assertRaises(j.JournalError):j.require_no_pending(root)
            marker.unlink();marker.touch()
            with self.assertRaises(j.JournalError):j.require_no_pending(root)
