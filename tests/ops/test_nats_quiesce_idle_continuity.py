from dataclasses import replace
from datetime import timedelta
import copy,json,unittest
from unittest.mock import patch
from scripts.vps import nats_quiesce_idle_continuity as c
from tests.ops.test_nats_quiesce_idle_collect import CollectTests
from tests.ops.test_nats_quiesce_idle_evidence import IdleTests
from tests.ops.test_nats_quiesce_evidence import chat_values,chat_metrics_text
from tests.ops.test_nats_cutover_edge_fence import uid
q=c.q

class ContinuityTests(CollectTests):
    def initialize(self):
        anchor=self.collect(); self.clock.sleep(2);self.index=0
        backend=c.b.Backend(self.t,monotonic=self.clock.monotonic,now=self.clock.now,sleep=self.clock.sleep)
        backend.auth_identity=anchor.auth_identity;backend.chat_identity=anchor.chat_identity
        return backend,anchor,{x.name:q._target_from_state(x) for x in self.raw.snapshot.deployments}
    def checked(self,b,anchor,targets,stopped=()):
        return c.check(b,anchor,targets,stopped,timeout=30)
    def test_idle_running_and_stopped_same_watermark(self):
        b,a,t=self.initialize();got=self.checked(b,a,t)
        self.assertEqual(got.counters,a.counters);self.assertEqual(got.phase.watermark,a.phase.watermark)
        self.assertFalse(got.backup_authorized);self.assertFalse(got.provider_ready_verified)
        self.assertEqual(self.t.patches,[])
        self.index=0;self.clock.sleep(2)
        self.raw=replace(self.raw,snapshot=replace(self.raw.snapshot,
            deployments=tuple(replace(x,replicas=0,pods=()) if x.name in q.STOP_ORDER else x for x in self.raw.snapshot.deployments),
            containers=tuple(x for x in self.raw.snapshot.containers if x.deployment_name=='auth')))
        b.chat_final=c.ev.parse_chat_metrics(chat_metrics_text(values=chat_values(vault_event_queue_pending=0)))
        got=self.checked(b,a,t,q.STOP_ORDER);self.assertEqual(got.auth.accepted_count,7)
        self.assertEqual(self.t.patches,[])
    def test_provider_activity_and_anchor_changes_fail(self):
        b,a,t=self.initialize()
        for bad in (replace(a,accepted_count=a.accepted_count+1),replace(a,provider_last_success=1),replace(a,cluster_uid=uid(888)),replace(a,backup_authorized=True)):
            with self.assertRaises(q.QuiesceError):self.checked(b,bad,t)
        with self.assertRaises(q.QuiesceError):self.checked(b,a,t,('chat',))
        self.assertEqual(self.t.patches,[])
    def test_changed_broker_watermark_and_expired_anchor_refused(self):
        b,a,t=self.initialize();self.rounds=copy.deepcopy(self.rounds)
        for rr in self.rounds:
            for raw in rr.values():
                state=raw['account_details'][0]['stream_detail'][0]['state'];state.update(first_seq=10,last_seq=9)
        with self.assertRaises(q.QuiesceError):self.checked(b,a,t)
        self.index=0;self.clock.sleep(301)
        with self.assertRaises(q.QuiesceError):self.checked(b,a,t)
    def test_chat_final_required_after_stopping(self):
        b,a,t=self.initialize();self.raw=replace(self.raw,snapshot=replace(self.raw.snapshot,
            deployments=tuple(replace(x,replicas=0,pods=()) if x.name in q.STOP_ORDER else x for x in self.raw.snapshot.deployments),
            containers=tuple(x for x in self.raw.snapshot.containers if x.deployment_name=='auth')))
        with self.assertRaises(q.QuiesceError):self.checked(b,a,t,q.STOP_ORDER)
        self.assertEqual(self.t.patches,[])
if __name__=='__main__':unittest.main()
