"""Verify exact non-Chat application receipts together with clean runtime exit.

The caller captures log text via the trusted exact CRI container ID, never a
load-balanced Deployment log stream. An application receipt is insufficient
without independently verified CRI exit and the exact original Pod set.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
from typing import Sequence

from scripts.vps import nats_quiesce as q,nats_quiesce_evidence as e,nats_quiesce_inventory as inv,nats_quiesce_stop as stop


@dataclass(frozen=True)
class AppStopInput:
    identity: inv.ContainerIdentity
    raw_log: str | bytes
    raw_cri: str | bytes


_CALLS_TRUE=('drained','active_calls_verified','active_calls_drained','events_available','events_queue_drained',
             'events_frozen','producer_seal_verified','producer_quiescence_verified','admission_available',
             'admission_closed','admission_drained','call_children_available','call_children_zero',
             'recovery_available','recovery_ready','recovery_verified','producer_components_verified')
_CALLS_FALSE=('timed_out','events_in_flight')
_CALLS_ZERO=('active_calls','events_queue_pending','events_failed_total','events_dropped_total',
             'events_failed_during_drain','events_dropped_during_drain','events_restarts','events_restart_lost_total',
             'events_admission_timeout_total','events_admission_unavailable_total','events_admission_rejected_total',
             'events_outstanding','admission_in_flight','call_children')
_CALLS_COUNTS=('events_published_total','events_published_during_drain')
_CALLS_KEYS=frozenset({'receipt_version','kind','status','events_generation',*_CALLS_TRUE,*_CALLS_FALSE,*_CALLS_ZERO,*_CALLS_COUNTS})


def _fail(message: str):
    raise q.QuiesceError(message,code='unverified_receipt')


def _json(raw):
    text=e._bounded_input_text(raw,e.MAX_RECEIPT_BYTES,'application receipt','unverified_receipt')
    try:
        obj=json.loads(text,object_pairs_hook=e._receipt_object_pairs,parse_int=e._receipt_parse_int,
                       parse_float=e._receipt_parse_float,parse_constant=e._receipt_parse_constant)
    except (ValueError,TypeError) as exc:
        raise q.QuiesceError('invalid application receipt JSON',code='unverified_receipt') from exc
    if type(obj) is not dict:_fail('application receipt must be one JSON object')
    return obj


def _parse(name: str, raw: str | bytes) -> datetime:
    obj=_json(raw)
    if name in ('media','gateway'):
        fields=('grpc_graceful','workers_stopped') if name=='media' else ('http_graceful','websocket_graceful','hub_graceful')
        message='media producers drained' if name=='media' else 'gateway transports drained'
        if set(obj)!={'time','level','msg','receipt_version',*fields} or obj.get('msg')!=message or obj.get('level')!='INFO':
            _fail('unexpected application drain receipt schema or status')
        if type(obj.get('receipt_version')) is not int or obj['receipt_version']!=1 or any(obj[k] is not True for k in fields):
            _fail('application transport or worker did not drain')
    elif name=='calls':
        if (set(obj)!={'time','level','msg','application','pid'} or obj.get('level')!='notice'
                or obj.get('application')!='vault_calls' or not isinstance(obj.get('pid'),str) or not 1<=len(obj['pid'])<=128):
            _fail('unexpected Calls outer logger receipt')
        nested=_json(obj['msg'])
        if set(nested)!=_CALLS_KEYS or nested.get('kind')!='calls_termination' or nested.get('status')!='drained':
            _fail('unexpected Calls termination receipt schema or status')
        if (type(nested['receipt_version']) is not int or nested['receipt_version']!=1
                or type(nested['events_generation']) is not int or nested['events_generation']!=1
                or any(nested[k] is not True for k in _CALLS_TRUE)
                or any(nested[k] is not False for k in _CALLS_FALSE)
                or any(type(nested[k]) is not int or nested[k]!=0 for k in _CALLS_ZERO)):
            _fail('Calls producers or events are not proved sealed and loss-free')
        for k in _CALLS_COUNTS:e._receipt_count(nested[k],k)
        if nested['events_published_during_drain']>nested['events_published_total']:
            _fail('Calls published counters are inconsistent')
    else:_fail('unsupported application receipt target')
    return e._parse_slog_time(obj['time'])


def verify_nonchat_shutdown(target: q.DeploymentTarget, inputs: Sequence[AppStopInput], *,
                            stop_requested_at: datetime, now: datetime) -> q.ShutdownReceipt:
    """Require one versioned application log and clean CRI exit per exact Pod."""
    if not isinstance(target,q.DeploymentTarget) or target.name not in ('gateway','calls','media'):
        _fail('unexpected non-Chat shutdown target')
    stop._validate_target(target)
    if not isinstance(inputs,Sequence) or isinstance(inputs,(str,bytes)) or len(inputs)!=target.replicas:
        _fail('shutdown input does not cover original Pod set')
    expected={(x.name,x.uid) for x in target.original_pods}; seen=set(); containers=set()
    for item in inputs:
        if not isinstance(item,AppStopInput) or not isinstance(item.identity,inv.ContainerIdentity):
            _fail('missing bound application log identity')
        i=item.identity;pid=(i.pod_name,i.pod_uid)
        if (i.namespace!=target.namespace or i.deployment_name!=target.name or i.deployment_uid!=target.uid
                or i.container_name!=target.name or pid not in expected or pid in seen or i.container_id in containers):
            _fail('application log identity differs from original Pod set')
        seen.add(pid);containers.add(i.container_id)
        stamp=_parse(target.name,item.raw_log)
        verified=stop.verify_cri_exit(i,item.raw_cri,stop_requested_at=stop_requested_at,now=now)
        if not stop_requested_at<=stamp<=verified.finished_at or stamp>now:
            _fail('application receipt does not precede the verified clean runtime exit')
        q._require_fresh(stamp,now,'application receipt',code='unverified_receipt')
    if seen!=expected:_fail('shutdown receipt Pod set is incomplete')
    return q.ShutdownReceipt(target.name,target.uid,verified=True,graceful=True,forced=False,timed_out=False,
                             events_dropped_delta=0,signals_lost_delta=0,
                             stopped_pods=target.original_pods,observed_at=now)
