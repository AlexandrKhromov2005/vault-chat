import json,unittest
from datetime import datetime,timezone,timedelta
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_restore_edge as e,nats_cutover_journal as j,nats_quiesce as q

class NewRestoredEdgeTests(unittest.TestCase):
    def pair(self):
        d={k:'a'*64 for k in e.PAIR_KEYS};d.update(version=1,kind='post-containment-recovery-paired-read-only',scope='synthetic-fixture',edge_fenced=True,activation=False,restore_verified=False);return d
    def check(self,old,new):
        raw=e.private._canonical(old);return e._same_pair(raw,j.digest(raw),e.private._canonical(new))
    def test_only_fresh_gateway_read_digest_may_change(self):
        old=self.pair();new=dict(old,live_gateway_evidence_sha256='b'*64);self.assertEqual(self.check(old,new),old)
        for k in e.PAIR_KEYS-{'live_gateway_evidence_sha256'}:
            with self.subTest(field=k),self.assertRaises(q.QuiesceError):self.check(old,dict(new,**{k:'changed'}))
        with self.assertRaises(q.QuiesceError):self.check(old,dict(new,live_gateway_evidence_sha256='bad'))
    def test_exact_fresh_independently_pinned_negative(self):
        now=datetime.now(timezone.utc);uid='12345678-1234-1234-1234-123456789abc';stage='a'*64;p=dict(version=1,scope='synthetic-fixture',cluster_uid=uid,stage_sha256=stage,observed_at=now.isoformat(),endpoint='synthetic-loopback:24443',tls_reachable=False,probe_id='b'*64)
        def check(doc):
            raw=e.private._canonical(doc);return e._negative(raw,j.digest(raw),uid=uid,stage_sha=stage)
        with patch.object(e.private,'_now',return_value=now):
            self.assertIsNone(check(p))
            for k,v in [('scope','approved-real-provider'),('tls_reachable',0),('endpoint','public'),('stage_sha256','2'*64),('observed_at',(now-timedelta(seconds=31)).isoformat()),('version',True)]:
                with self.subTest(field=k),self.assertRaises(q.QuiesceError):check(dict(p,**{k:v}))
    def test_real_provider_fixture_refused(self):
        from types import SimpleNamespace
        from pathlib import Path
        with patch.object(e.entry,'require_lock'),self.assertRaises(q.QuiesceError):e._fixture(Path('/opt/vault-chat'),SimpleNamespace(scope='approved-real-provider'))
