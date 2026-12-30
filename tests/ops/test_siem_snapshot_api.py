from copy import deepcopy
import unittest
from scripts.vps import siem_snapshot_api as a
from scripts.vps import siem_backup_receipt as r
from tests.ops.test_siem_backup_receipt import BACKUP_ID, BASE_TS, UUID

REPO=r.REPOSITORY_NAME_PREFIX+BACKUP_ID.lower(); SNAP=r.SNAPSHOT_NAME_PREFIX+BACKUP_ID.lower()
LOCATION=f'{r.REPOSITORY_ROOT}/{BACKUP_ID}/repository'; INDEX='vault-siem-2026.12.24'

class Fake:
    def __init__(self):
        self.calls=[]; self.prepares=[]; self.exists=False;self.change_index=False;self.index_calls=0
        self.snapshot={'snapshots':[{'snapshot':SNAP,'uuid':UUID,'indices':[INDEX],'state':'SUCCESS','include_global_state':False,
            'start_time_in_millis':(BASE_TS+1)*1000,'end_time_in_millis':(BASE_TS+2)*1000,'shards':{'total':1,'successful':1,'failed':0},'failures':[]}]}
    def request(self,method,path,body=None,*,timeout=30):
        self.calls.append((method,path,body))
        if path.startswith('/_cat/indices'):
            self.index_calls+=1;return 200,[{'index':INDEX if not self.change_index or self.index_calls==1 else 'vault-siem-2026.12.25','pri':'1'}]
        if method=='GET' and path==f'/_snapshot/{REPO}':
            return (200,{REPO:{'type':'fs','settings':{'location':LOCATION}}}) if self.exists else (404,{})
        if method=='PUT' and path==f'/_snapshot/{REPO}': self.exists=True;return 200,{'acknowledged':True}
        if method=='PUT' and path.startswith(f'/_snapshot/{REPO}/{SNAP}'): return 200,{}
        if method=='GET' and path==f'/_snapshot/{REPO}/_all': return 200,self.snapshot
        if method=='DELETE' and path==f'/_snapshot/{REPO}': self.exists=False;return 200,{'acknowledged':True}
        raise AssertionError((method,path))
    def prepare_empty_repository(self,loc):self.prepares.append(loc)

class Tests(unittest.TestCase):
    def test_exact_fresh_capture_and_restore_request(self):
        f=Fake(); c=a.capture_snapshot(f,BACKUP_ID)
        self.assertEqual(f.prepares,[LOCATION]);self.assertFalse(f.exists)
        path,body=a.restore_request(c.manifest,BACKUP_ID,f.snapshot,[])
        self.assertEqual(path,f'/_snapshot/{REPO}/{SNAP}/_restore?wait_for_completion=true')
        self.assertEqual(body,{'indices':INDEX,'include_global_state':False,'ignore_unavailable':False,'partial':False})
        with self.assertRaises(a.SnapshotError):a.restore_request(c.manifest,BACKUP_ID,f.snapshot,[{'index':INDEX,'pri':'1'}])
    def test_existing_repository_never_modified(self):
        f=Fake();f.exists=True
        with self.assertRaises(a.SnapshotError):a.capture_snapshot(f,BACKUP_ID)
        self.assertEqual(f.prepares,[]);self.assertEqual(len(f.calls),2)
    def test_failure_after_registration_does_not_unregister(self):
        for mutate in [lambda s:s.update(state='PARTIAL'),lambda s:s.update(include_global_state=True),lambda s:s.update(shards={'total':1,'successful':0,'failed':1}),lambda s:s.update(indices=[INDEX,'vault-siem-*']),lambda s:s.update(snapshot='wrong')]:
            f=Fake();mutate(f.snapshot['snapshots'][0]);
            with self.assertRaises((a.SnapshotError,r.SiemBackupReceiptError)):a.capture_snapshot(f,BACKUP_ID)
            self.assertTrue(f.exists);self.assertFalse(any(c[0]=='DELETE' for c in f.calls))
    def test_index_changing_after_snapshot_rejected(self):
        f=Fake();f.change_index=True
        with self.assertRaises(a.SnapshotError):a.capture_snapshot(f,BACKUP_ID)
        self.assertTrue(f.exists)
    def test_restore_manifest_uuid_or_time_mismatch(self):
        f=Fake();c=a.capture_snapshot(f,BACKUP_ID)
        other=deepcopy(f.snapshot);other['snapshots'][0]['uuid']='AbCdEfGhIjKlMnOpQrStUw'
        with self.assertRaises(a.SnapshotError):a.restore_request(c.manifest,BACKUP_ID,other,[])
        other=deepcopy(f.snapshot);other['snapshots'].append(other['snapshots'][0])
        with self.assertRaises(a.SnapshotError):a.restore_request(c.manifest,BACKUP_ID,other,[])

if __name__=='__main__':unittest.main()
