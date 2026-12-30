import copy,unittest
from scripts.vps import combined_backup_manifest as m
from datetime import datetime,timezone
B=int(datetime(2026,12,26,13,tzinfo=timezone.utc).timestamp())
def obj():
    return {'version':3,'kind':m.KIND,'backup_id':'20261226T130000Z','source_commit':'a'*40,'cluster_uid':'12345678-1234-1234-1234-123456789abc','nats':{'topology':'ha','image':m.PIN,'stream':'PUSH_SIGNALS','consumer':'auth-push','duplicate_horizon_seconds':120,'stream_messages':0,'pending':0,'ack_pending':0,'redelivered':0,'waiting':0,'last_seq':8,'ack_floor_stream':8},'checkpoint':{'checkpoint_before':B-121,'backup_started':B,'backup_finished':B+30,'checkpoint_after':B+35,'inventory_sha256':'b'*64,'quiesce_sha256':'c'*64,'watermark_sha256':'d'*64},'artifacts':{name:{'bytes':123,'sha256':'e'*64,'plaintext_sha256':'e'*64 if name=='images.txt' else 'f'*64}for name in m.FILES},'siem_receipt_sha256':'1'*64,'auth_marks_fingerprint':'2'*64}
class Manifest(unittest.TestCase):
    def test_exact_inventory(self):
        data=obj();self.assertEqual(m.validate(m.canonical(data),actual_artifacts=copy.deepcopy(data['artifacts']),now=B+60),data)
    def test_missing_component_wrong_cipher_or_plaintext(self):
        for name in ('auth.dump.age','siem-repository.tar.gz.age','media-objects.tar.gz.age'):
            data=obj();del data['artifacts'][name]
            with self.assertRaises(m.ManifestError):m.validate(m.canonical(data))
        for field in ('sha256','plaintext_sha256'):
            data=obj();actual=copy.deepcopy(data['artifacts']);actual['auth.dump.age'][field]='0'*64
            with self.assertRaises(m.ManifestError):m.validate(m.canonical(data),actual_artifacts=actual)
    def test_not_drained_wrong_identity_or_horizon(self):
        for fields in ({'pending':1},{'waiting':True},{'image':'nats:latest'},{'topology':'standalone'},{'last_seq':0}):
            data=obj();data['nats'].update(fields)
            with self.assertRaises(m.ManifestError):m.validate(m.canonical(data))
        data=obj();data['checkpoint']['checkpoint_before']=B-119
        with self.assertRaises(m.ManifestError):m.validate(m.canonical(data))
    def test_replay_future_and_duplicate(self):
        data=obj();raw=m.canonical(data)
        with self.assertRaises(m.ManifestError):m.validate(raw,now=B-1000)
        with self.assertRaises(m.ManifestError):m.validate(raw.replace('"version":3','"version":3,"version":3'))
        with self.assertRaises(m.ManifestError):m.validate(raw+' ')
