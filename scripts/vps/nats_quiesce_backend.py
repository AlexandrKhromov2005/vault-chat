"""Bounded quiesce backend wiring over an explicit trusted cluster transport.

This draft is not a production command. It accepts a typed transport whose
implementation must bind its individual Kubernetes/CRI operations to one
explicit authorized cluster. No command construction, credentials, discovery,
broker mutations or marker writes are performed here.
"""
from __future__ import annotations

from datetime import datetime, timezone
import math
import time
from typing import Protocol, Sequence

from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_app_receipts as app
from scripts.vps import nats_quiesce_broker as broker
from scripts.vps import nats_quiesce_evidence as evidence
from scripts.vps import nats_quiesce_inventory as inventory
from scripts.vps import nats_quiesce_read as read
from scripts.vps import nats_quiesce_stop as stop


class LogWatch(Protocol):
    """One direct CRI container log stream, established before scale patch."""
    def finish(self, *, timeout: float) -> Sequence[str | bytes]: ...
    def close(self) -> None: ...


class ExitWatch(Protocol):
    def finish(self, *, timeout: float) -> str | bytes: ...
    def close(self) -> None: ...


class Transport(broker.Transport, Protocol):
    def read_metrics(self, identity: inventory.ContainerIdentity, *, timeout: float) -> str | bytes: ...
    def watch_receipt(self, identity: inventory.ContainerIdentity, *, timeout: float) -> LogWatch: ...
    def scale_patch(self, namespace: str, name: str, operations: list[dict], *, timeout: float) -> None: ...
    def watch_exit(self, identity: inventory.ContainerIdentity, *, timeout: float) -> ExitWatch: ...


def fail(message: str, code: str='invalid_evidence'):
    raise q.QuiesceError(message,code=code)


class Backend:
    def __init__(self, transport: Transport, *, monotonic=time.monotonic,
                 now=lambda:datetime.now(timezone.utc), sleep=time.sleep):
        self.transport=transport;self.monotonic=monotonic;self.now=now;self.sleep=sleep
        self.auth_identity=None;self.chat_identity=None;self.chat_final=None
        self.last_broker_observation=None

    def _deadline(self, timeout: float) -> float:
        if isinstance(timeout,bool) or not isinstance(timeout,(int,float)) or not math.isfinite(timeout) or not 0<timeout<=q.MAX_TRANSITION_TIMEOUT_SECONDS:
            fail('invalid backend operation deadline','timeout')
        return self.monotonic()+timeout

    def _remaining(self, deadline: float, maximum: float=q.MAX_TRANSITION_TIMEOUT_SECONDS):
        delta=deadline-self.monotonic()
        if not math.isfinite(delta) or delta<=0:fail('backend operation deadline expired','timeout')
        return min(delta,maximum)

    def _inventory(self, deadline: float, *, converge=False) -> read.ReadInventory:
        while True:
            try:return read.collect_inventory(self.transport,timeout=self._remaining(deadline,read.MAX_READ_SECONDS),clock=self.monotonic)
            except q.QuiesceError as exc:
                # During a requested transition, missing counts/partial Pod
                # lists can be transient. Never accept them or widen scope.
                if not converge or exc.code not in ('invalid_inventory','unexpected_replacement'):
                    raise
                self.sleep(min(.5,self._remaining(deadline)))

    def list_deployments(self, namespace: str, *, timeout: float):
        if namespace!=q.NAMESPACE:fail('unexpected workload namespace','unauthorized_workload')
        return self._inventory(self._deadline(timeout),converge=True).snapshot.deployments

    @staticmethod
    def _deployment(snap, name):
        states=[x for x in snap.snapshot.deployments if x.name==name]
        versions=[x for x in snap.versions if x.name==name]
        if len(states)!=1 or len(versions)!=1:fail('deployment identity missing','invalid_inventory')
        return states[0],versions[0]

    @staticmethod
    def _identities(snap, target):
        state,version=Backend._deployment(snap,target.name)
        if (state.uid!=target.uid or state.replicas!=target.replicas or state.pods!=target.original_pods
                or state.ready is not True or version.uid!=target.uid):
            fail('original producer identity changed before stop','unexpected_replacement')
        ids=tuple(x for x in snap.snapshot.containers if x.deployment_name==target.name)
        if len(ids)!=target.replicas or {(x.pod_name,x.pod_uid) for x in ids}!={(x.name,x.uid) for x in target.original_pods}:
            fail('producer container inventory incomplete','invalid_inventory')
        return ids,version

    @staticmethod
    def _one(snap,name):
        ids=[x for x in snap.snapshot.containers if x.deployment_name==name]
        if len(ids)!=1:fail('unexpected singleton workload identity','invalid_inventory')
        return ids[0]

    @staticmethod
    def _chat_id(identity):
        return evidence.TrustedChatPodIdentity(identity.namespace,identity.deployment_name,identity.deployment_uid,identity.pod_name,identity.pod_uid)

    def consumer_health(self, namespace: str, *, timeout: float, provider_preflight=None):
        if namespace!=q.NAMESPACE:fail('unexpected consumer namespace','unauthorized_workload')
        deadline=self._deadline(timeout);before=self._inventory(deadline)
        auth=self._one(before,'auth')
        if self.auth_identity is None:self.auth_identity=auth
        elif auth!=self.auth_identity:fail('Auth runtime changed','unexpected_replacement')
        raw=self.transport.read_metrics(auth,timeout=self._remaining(deadline));stamp=self.now()
        check=read.verify_auth_health_metrics(raw,observed_at=stamp,now=self.now(),
            provider_preflight=provider_preflight,deployment_uid=auth.deployment_uid)
        chat_state,_=self._deployment(before,'chat')
        if chat_state.replicas:
            chat=self._one(before,'chat')
            if self.chat_identity is None:self.chat_identity=chat
            elif chat!=self.chat_identity:fail('Chat runtime changed','unexpected_replacement')
            chat_metrics=evidence.parse_chat_metrics(self.transport.read_metrics(chat,timeout=self._remaining(deadline)))
        else:
            if self.chat_final is None or chat_state.pods or self.chat_identity is None or chat_state.uid!=self.chat_identity.deployment_uid:
                fail('Chat is stopped without bound final metrics','unverified_receipt')
            chat_metrics=self.chat_final
        after=self._inventory(deadline)
        if self._one(after,'auth')!=auth or self._deployment(after,'chat')[0]!=chat_state:
            fail('consumer inventory changed during metrics read','unexpected_replacement')
        if chat_state.replicas and self._one(after,'chat')!=self.chat_identity:
            fail('Chat runtime changed during metrics read','unexpected_replacement')
        # Current provider readiness may be unknown only for a bounded,
        # retained preflight acceptance; process/consumer/brokers stay fresh.
        observed=self.now();q._require_fresh(stamp,observed,'Auth scrape',code='stale_consumer_health')
        return q.ConsumerHealth(namespace,'auth',auth.deployment_uid,True,True,check.provider_ready,stamp,
                                evidence.combine_consumer_metrics(chat_metrics,check.metrics),
                                check.provider_last_success)

    def observe_nats(self, topology: q.TopologyIdentity, *, timeout: float):
        deadline=self._deadline(timeout)
        if self.last_broker_observation is not None:
            # Three genuinely fresh rounds; fast API calls must not all
            # sample the same timestamp. This sleep is bounded by caller.
            delta=self.monotonic()-self.last_broker_observation
            if delta<1.1:self.sleep(min(1.1-delta,self._remaining(deadline)))
        result=broker.observe(self.transport,topology,timeout=self._remaining(deadline,broker.MAX_TIMEOUT),monotonic=self.monotonic,now=self.now)
        self.last_broker_observation=self.monotonic()
        return result

    def stop_deployment(self, namespace: str, target: q.DeploymentTarget, *, graceful: bool, timeout: float):
        if namespace!=q.NAMESPACE or graceful is not True:fail('unexpected or non-graceful stop scope','unauthorized_workload')
        stop._validate_target(target);deadline=self._deadline(timeout);snap=self._inventory(deadline)
        ids,version=self._identities(snap,target);watches=[];exit_watches=[];baseline=None;baseline_stamp=None
        try:
            if target.name=='chat':
                ident=ids[0]
                if self.chat_identity is not None and ident!=self.chat_identity:fail('Chat runtime changed','unexpected_replacement')
                self.chat_identity=ident
                baseline=evidence.parse_chat_metrics(self.transport.read_metrics(ident,timeout=self._remaining(deadline)))
                baseline_stamp=self.now()
            for ident in ids:
                watches.append(self.transport.watch_receipt(ident,timeout=self._remaining(deadline)))
                exit_watches.append(self.transport.watch_exit(ident,timeout=self._remaining(deadline)))
            # Re-read exact identities after establishing streams, and CAS the
            # freshly observed resourceVersion. Never scale stale names.
            second=self._inventory(deadline);ids2,version=self._identities(second,target)
            if ids2!=ids:fail('producer runtime replaced before scale patch','unexpected_replacement')
            request=self.now();ops=stop.build_scale_patch(target,version,action='stop')
            self.transport.scale_patch(namespace,target.name,ops,timeout=self._remaining(deadline))
            inputs=[]
            for ident,watch,exit_watch in zip(ids,watches,exit_watches,strict=True):
                raw_cri=exit_watch.finish(timeout=self._remaining(deadline))
                lines=watch.finish(timeout=self._remaining(deadline))
                if not isinstance(lines,Sequence) or isinstance(lines,(str,bytes)) or len(lines)!=1:
                    fail('missing or duplicate direct application receipt','unverified_receipt')
                inputs.append(app.AppStopInput(ident,lines[0],raw_cri))
            current=self.now()
            if target.name=='chat':
                item=inputs[0];verified_cri=stop.verify_cri_exit(item.identity,item.raw_cri,stop_requested_at=request,now=current)
                parsed=evidence.parse_chat_shutdown_receipt(item.raw_log,now=current)
                trusted=self._chat_id(item.identity)
                result=evidence.verify_bound_chat_shutdown(trusted,baseline,baseline_stamp,trusted,parsed,
                                                         stop_requested_at=request,now=current)
                if parsed.observed_at>verified_cri.finished_at:fail('Chat receipt after runtime exit','unverified_receipt')
                self.chat_final=evidence.ChatPodMetrics(parsed.queue_pending,parsed.dropped_total,parsed.events_failed_total,
                    parsed.event_encoding_failures_total,parsed.signals_stored_total,parsed.signals_lost_total,parsed.signal_encoding_failures_total)
                receipt=q.ShutdownReceipt(target.name,target.uid,verified=True,graceful=True,forced=False,timed_out=False,
                    events_dropped_delta=result.events_dropped_delta,signals_lost_delta=result.signals_lost_delta,
                    events_failed_delta=result.events_failed_delta,event_encoding_failures_delta=result.event_encoding_failures_delta,
                    signal_encoding_failures_delta=result.signal_encoding_failures_delta,pending_after=result.queue_pending_after,
                    stopped_pods=target.original_pods,observed_at=current)
            else:receipt=app.verify_nonchat_shutdown(target,inputs,stop_requested_at=request,now=current)
            final=self._inventory(deadline,converge=True);state,_=self._deployment(final,target.name)
            if state.uid!=target.uid or state.replicas!=0 or state.pods:fail('producer did not stop completely','partial_stop')
            return receipt
        finally:
            # All direct log streams are closed even if one cleanup fails.
            close_error=False
            for watch in (*watches,*exit_watches):
                try:watch.close()
                except Exception:close_error=True
            if close_error:fail('direct log watcher cleanup failed','unverified_receipt')

    def resume_deployment(self, namespace: str, target: q.DeploymentTarget, *, timeout: float):
        if namespace!=q.NAMESPACE:fail('unexpected resume scope','unauthorized_workload')
        stop._validate_target(target);deadline=self._deadline(timeout);snap=self._inventory(deadline,converge=True)
        state,version=self._deployment(snap,target.name)
        if state.uid!=target.uid:fail('original producer was replaced','unexpected_replacement')
        if state.replicas==target.replicas and state.ready is True:
            # Rollback may encounter an already-restored original Deployment.
            # Never toggle or patch it again; its exact UID and ready inventory
            # were independently validated above. Explicit handle resume still
            # requires a genuinely stopped target before invoking this method.
            return q.ResumeReceipt(target.name,target.uid,replicas=target.replicas,verified=True,ready=True,observed_at=self.now())
        if state.replicas!=0 or state.pods:fail('original producer is not exactly stopped','unexpected_replacement')
        self.transport.scale_patch(namespace,target.name,stop.build_scale_patch(target,version,action='resume'),timeout=self._remaining(deadline))
        final=self._inventory(deadline,converge=True);state,_=self._deployment(final,target.name)
        q._verify_resumed_state({target.name:state},target,require_new_pods=True)
        if target.name=='chat':self.chat_final=None;self.chat_identity=None
        return q.ResumeReceipt(target.name,target.uid,replicas=target.replicas,verified=True,ready=True,observed_at=self.now())
