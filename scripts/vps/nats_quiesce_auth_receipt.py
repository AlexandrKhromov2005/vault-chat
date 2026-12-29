"""Final Auth worker receipt evidence. This does not authorize or perform a stop.

The separate final Auth stage must bind the log/runtime to the exact previously
observed Auth container, check the fresh broker zero rounds and verify CRI exit.
"""
from datetime import datetime
from scripts.vps import nats_quiesce as q, nats_quiesce_app_receipts as app, nats_quiesce_evidence as e

_TRUE = ('shutdown_requested','workers_stopped','broker_flush_ok','broker_info_verified')
_ZERO = ('dispatcher_pending','consumer_in_work','stream_pending','stream_ack_pending','stream_redelivered')
_COUNTERS = {
    'failed_total':'auth_push_failures','dropped_total':'auth_push_dropped',
    'invalid_tokens_total':'auth_push_invalid_tokens','malformed_total':'auth_push_malformed_signals',
    'skipped_total':'auth_push_skipped','expired_total':'auth_push_expired',
    'deliveries_total':'auth_push_signal_deliveries','acked_total':'auth_push_signals_acked',
    'retried_total':'auth_push_signals_retried','terminated_total':'auth_push_signals_terminated',
    'exhausted_total':'auth_push_signals_exhausted','consumer_expired_total':'auth_push_signals_expired',
}
_KEYS = frozenset(('time','level','msg','receipt_version',*_TRUE,*_ZERO,*_COUNTERS))
_IDLE_KEYS = _KEYS | {'sent_total','provider_last_success_unix_nanos'}


def verify_auth_receipt(raw, baseline: e.AuthPodMetrics, *, baseline_observed_at: datetime,
                        stop_requested_at: datetime, now: datetime, idle_baseline=None) -> datetime:
    """Check record, all frozen counters, readiness interval; caller binds identity."""
    baseline=e._validate_auth_metrics(baseline)
    q._require_fresh(baseline_observed_at,stop_requested_at,'final Auth metrics',code='unverified_receipt')
    if baseline_observed_at > stop_requested_at:
        app._fail('final Auth metrics observed after stop')
    for key in ('auth_push_pending','auth_push_signals_in_work','auth_push_stream_pending','auth_push_stream_ack_pending'):
        if getattr(baseline,key)!=0:app._fail('final Auth metrics not drained')
    obj=app._json(raw)
    version=obj.get('receipt_version')
    if type(version) is not int or version not in (1,2):
        app._fail('unexpected Auth receipt version')
    if set(obj)!=(_KEYS if version==1 else _IDLE_KEYS) or obj.get('msg')!='auth push workers drained' or obj.get('level')!='INFO':
        app._fail('unexpected Auth final receipt schema or status')
    if version==2:
        sent=e._receipt_count(obj['sent_total'],'sent_total')
        last_ns=e._receipt_count(obj['provider_last_success_unix_nanos'],'provider_last_success_unix_nanos')
        last=float(last_ns)/1_000_000_000
        if last_ns>2**63-1 or last>now.timestamp()+q.MAX_FUTURE_SKEW_SECONDS:
            app._fail('invalid final provider timestamp')
    if idle_baseline is not None:
        # Ordinary migration retains its existing strict provider preflight
        # and may still encounter the legacy v1 image. The separate idle
        # path must instead prove that no send happened during shutdown,
        # including best-effort Redis hints not counted by JetStream.
        from scripts.vps import nats_quiesce_idle_evidence as idle
        if (version!=2 or type(idle_baseline) is not idle.AuthIdleRead or
                idle_baseline.observed_at!=baseline_observed_at or idle_baseline.metrics!=baseline or
                idle_baseline.provider_state not in ('unknown','fresh-accepted') or
                type(idle_baseline.accepted_count) is not int or sent!=idle_baseline.accepted_count or
                last!=idle_baseline.provider_last_success):
            app._fail('idle Auth shutdown did not preserve provider activity evidence')
    if any(obj[key] is not True for key in _TRUE):
        app._fail('Auth shutdown or broker flush not confirmed')
    if any(type(obj[key]) is not int or obj[key]!=0 for key in _ZERO):
        app._fail('Auth or broker still has pending work')
    for field, attr in _COUNTERS.items():
        if e._receipt_count(obj[field],field)!=getattr(baseline,attr):
            app._fail('Auth counters changed after final drained observation')
    stamp=e._parse_slog_time(obj['time'])
    q._require_fresh(stamp,now,'Auth final receipt',code='unverified_receipt')
    if not stop_requested_at<=stamp<=now:app._fail('Auth receipt outside stop interval')
    return stamp



def verify_bound_final_auth_shutdown(target, item: app.AppStopInput, baseline: e.AuthPodMetrics, *,
                                     baseline_observed_at: datetime, stop_requested_at: datetime, now: datetime, idle_baseline=None):
    """Validate exact singleton Auth log/CRI evidence, without changing cluster state."""
    from scripts.vps import nats_quiesce_inventory as inv, nats_quiesce_stop as stop
    stop._validate_target(target,auth_only=True)
    if not isinstance(item,app.AppStopInput) or not isinstance(item.identity,inv.ContainerIdentity):
        app._fail('missing bound final Auth runtime evidence')
    i=item.identity;pod=target.original_pods[0]
    if (i.namespace!=target.namespace or i.deployment_name!=target.name or i.deployment_uid!=target.uid
            or i.container_name!=target.name or i.pod_name!=pod.name or i.pod_uid!=pod.uid):
        app._fail('final Auth runtime differs from original target')
    stamp=verify_auth_receipt(item.raw_log,baseline,baseline_observed_at=baseline_observed_at,
                              stop_requested_at=stop_requested_at,now=now,idle_baseline=idle_baseline)
    proof=stop.verify_final_auth_cri_exit(i,item.raw_cri,stop_requested_at=stop_requested_at,now=now)
    if stamp>proof.finished_at:app._fail('final Auth receipt follows its runtime exit')
    return proof
