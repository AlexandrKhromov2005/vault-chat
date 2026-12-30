"""Pure positive provider probe verification; no messaging, cluster IO or activation.

The caller must fence external ingress and all unrelated publishers and
recipients, authenticate a separately approved exact test recipient, capture
real direct broker and Auth metrics, and query the exact DB recipient mark.
A synthetic fixture receipt is never real FCM authorization. HTTP 200 is
provider acceptance only, not device delivery.
"""
from __future__ import annotations

from dataclasses import asdict,dataclass
from datetime import datetime,timezone
from scripts.vps import (
    nats_cutover_internal_receipt as internal,nats_cutover_journal as j,
    nats_cutover_locked_source as locked,nats_backup_watermark as watermark,
    nats_ha_migration as migration,nats_quiesce as q,nats_quiesce_evidence as ev,
    nats_quiesce_inventory as inv,nats_quiesce_read as read,
)

MAX_PROBE_SECONDS=120
SENT=(('vault_push_sent_total','sent','counter'),)
ZERO=('auth_push_pending','auth_push_signals_in_work','auth_push_stream_pending','auth_push_stream_ack_pending')
INCREASE=('auth_push_signal_deliveries','auth_push_signals_acked')


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_provider_positive_proof')


def _time(value):
    require(isinstance(value,datetime) and value.tzinfo is not None,'aware provider observation time required');return value


@dataclass(frozen=True)
class Challenge:
    internal_sha256:str
    scope:str
    signal_id:str
    recipient_uid:str
    started_at:datetime

    def __post_init__(self):
        require(isinstance(self.internal_sha256,str) and j.SHA.fullmatch(self.internal_sha256) and
                self.scope in ('synthetic-fixture','approved-real-provider') and
                isinstance(self.signal_id,str) and j.SHA.fullmatch(self.signal_id) and
                isinstance(self.recipient_uid,str) and j.UID.fullmatch(self.recipient_uid),
                'exact explicitly scoped provider challenge required')
        _time(self.started_at)


@dataclass(frozen=True)
class Cursor:
    servers:tuple
    raft_views:tuple
    stream_created:str
    consumer_created:str
    last:int
    delivered_consumer:int
    ack_consumer:int


def cursor(rounds,observed):
    """Live drained queue, not the stricter backup-with-no-pulls checkpoint."""
    _time(observed);require(type(rounds) is list and len(rounds)==3,'exact three direct HA rounds required')
    try:
        require(migration.verify_ha_drain_checks(rounds,observed_at=observed)['drained'] is True,'HA queue not drained')
        result=None
        for row in rounds:
            servers=[];values=[];raft=[]
            for name in migration.HA_PODS:
                raw=row[name];_,server,stamp=migration._parse_snapshot(raw);servers.append((name,server))
                payload=migration._parse_monitoring_json(raw);stream=payload['account_details'][0]['stream_detail'][0];state=stream['state'];consumer=stream['consumer_detail'][0]
                raft.append((migration._ha_cluster_view(stream['cluster'],name),migration._ha_cluster_view(consumer['cluster'],name)))
                sc,cc=stream['created'],consumer['created'];require(watermark.stamp(sc)<=watermark.stamp(cc)<=stamp,'invalid queue creation chronology')
                first,last=watermark.count(state['first_seq']),watermark.count(state['last_seq']);require(first==last+1 or first==last==0,'invalid drained queue cursor')
                require('lost' not in state and watermark.count(state['bytes'])==0,'lost or stored queue bytes')
                delivered,ack=consumer['delivered'],consumer['ack_floor'];ds,as_=watermark.count(delivered['stream_seq']),watermark.count(ack['stream_seq']);dc,ac=watermark.count(delivered['consumer_seq']),watermark.count(ack['consumer_seq'])
                require(ds==as_==last and dc==ac,'queue delivery/ACK cursor not exact')
                values.append((sc,cc,last,dc,ac))
            require(len(set(values))==1 and len(set(raft))==1,'three broker cursors disagree');current=Cursor(tuple(servers),raft[0],*values[0]);require(result is None or current==result,'drained queue cursor changed within observation');result=current
        return result
    except (migration.NatsMigrationError,watermark.WatermarkError,KeyError,IndexError,TypeError) as error:
        raise q.QuiesceError('invalid direct HA provider queue evidence',code='invalid_provider_positive_proof') from error


def validate_apps(journal,states,auth_identity):
    require(isinstance(journal,j.Journal) and journal.phase=='ha_clients_staged' and isinstance(auth_identity,inv.ContainerIdentity) and
            auth_identity.namespace==q.NAMESPACE and auth_identity.deployment_name==auth_identity.container_name=='auth' and
            isinstance(states,(tuple,list)) and len(states)==len(j.DEPLOYMENTS),'complete live internal app identity required')
    actual={x.name:x for x in states if type(x) is q.DeploymentState};require(set(actual)==set(j.DEPLOYMENTS),'unexpected app inventory')
    for old in journal.identity.deployments:
        st=actual[old.name];count=0 if old.name=='gateway' else old.replicas
        require(st.namespace==q.NAMESPACE and st.uid==old.uid and type(st.replicas) is int and st.replicas==count and len(st.pods)==count and
                (count==0 or st.ready is True) and not ({p.uid for p in st.pods}&{uid for _,uid in old.pods}),'live application identity/replicas differ')
    all_pods=[p.uid for state in actual.values() for p in state.pods];require(len(all_pods)==len(set(all_pods)),'duplicate live Pod UID')
    auth=actual['auth'];require(auth_identity.deployment_uid==auth.uid and len(auth.pods)==1 and (auth_identity.pod_name,auth_identity.pod_uid)==(auth.pods[0].name,auth.pods[0].uid),'Auth metrics not bound to exact live Pod')
    return tuple(sorted(states,key=lambda x:x.name))


@dataclass(frozen=True)
class Capture:
    observed_at:datetime
    apps:tuple
    auth:inv.ContainerIdentity
    cursor:Cursor
    metrics:ev.AuthPodMetrics
    sent:int
    provider_success:float|None
    mark_count:int
    provider_ready:bool|None=None


def capture(*,journal,states,auth_identity,metrics_raw,rounds,observed_at,now,mark_count,require_positive,continuity=None):
    """Only a trusted reader can supply real direct scrape/SQL observations."""
    _time(observed_at);_time(now);q._require_fresh(observed_at,now,'provider probe scrape',code='stale_consumer_health')
    apps=validate_apps(journal,states,auth_identity);metrics=ev.parse_auth_metrics(metrics_raw);sent=ev._parse_metrics(metrics_raw,SENT,'provider accepted Send')['sent']
    require(all(getattr(metrics,n)==0 for n in ZERO),'Auth queue not drained')
    require(type(mark_count) is int and mark_count in (0,1),'exact recipient mark count required')
    success=None;provider_ready=None
    if require_positive is True:
        preflight=None
        if continuity is not None:
            # This is not a new provider acceptance: retain the exact recent
            # positive observation, with unknown provider only when its proof
            # aged out naturally, never on a failure/regression or new Auth.
            require(type(continuity) is Capture and continuity.provider_ready is True and
                    continuity.provider_success is not None and continuity.auth==auth_identity and
                    continuity.apps==apps,'provider continuity not bound to exact positive Auth observation')
            q._require_fresh(continuity.observed_at,observed_at,'provider acceptance capture',code='invalid_provider_positive_proof')
            preflight=q.ProviderPreflight(auth_identity.deployment_uid,continuity.observed_at,
                datetime.fromtimestamp(continuity.provider_success,timezone.utc))
        health=read.verify_auth_health_metrics(metrics_raw,observed_at=observed_at,now=now,
             provider_preflight=preflight,deployment_uid=auth_identity.deployment_uid if preflight else None)
        success=dict(health.last_success)['vault_push_provider_last_success_timestamp_seconds'];provider_ready=health.provider_ready
        if continuity is not None:require(success==continuity.provider_success,'provider success changed after accepted probe')
    else:require(require_positive is False and continuity is None,'explicit positive health mode required')
    return Capture(observed_at,apps,auth_identity,cursor(rounds,observed_at),metrics,sent,success,mark_count,provider_ready)


def accept(challenge:Challenge,*,receipt:internal.InternalReceipt,before:Capture,after:Capture,puback_signal:str):
    require(type(challenge) is Challenge and type(receipt) is internal.InternalReceipt and type(before) is type(after) is Capture and
            challenge.internal_sha256==receipt.sha256 and puback_signal==challenge.signal_id,'positive PubAck is not bound to exact challenge')
    require(before.observed_at<=challenge.started_at<=after.observed_at and 0<=(after.observed_at-before.observed_at).total_seconds()<=MAX_PROBE_SECONDS,
            'positive challenge exceeded bounded observation')
    require(before.apps==after.apps and before.auth==after.auth,'application or Auth runtime changed during provider probe')
    first,last=before.cursor,after.cursor
    require((first.servers,first.raft_views,first.stream_created,first.consumer_created)==(last.servers,last.raft_views,last.stream_created,last.consumer_created) and
            last.last==first.last+1 and last.delivered_consumer==first.delivered_consumer+1 and last.ack_consumer==first.ack_consumer+1,
            'positive challenge is not one exact new stream/consumer acknowledgement')
    require(before.mark_count==0 and after.mark_count==1 and after.sent==before.sent+1 and after.provider_success is not None and after.provider_ready is True and
            challenge.started_at.timestamp()<=after.provider_success<=after.observed_at.timestamp()+q.MAX_FUTURE_SKEW_SECONDS,
            'provider acceptance or exact recipient mark was not established')
    for name,value in asdict(before.metrics).items():
        delta=getattr(after.metrics,name)-value
        require(delta==(1 if name in INCREASE else 0),'unrelated, failed, retried or duplicate activity during provider challenge')
    body={'internal':receipt.sha256,'scope':challenge.scope,'challenge':j.digest(locked.canonical({'signal_id':challenge.signal_id,'recipient_uid':challenge.recipient_uid,'started_at':challenge.started_at.isoformat()})),
        'accepted_at':after.observed_at.isoformat(),'provider_http_200':True,'device_delivery':False,'sequence':last.last,'sent_delta':1,'mark_count':1,'auth_uid':after.auth.pod_uid,'auth_container':after.auth.container_id}
    return {'receipt':j.digest(locked.canonical(body)),**body}
