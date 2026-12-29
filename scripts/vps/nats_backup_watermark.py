"""Source-only: validated zero-queue watermark observations flanking backup.
No I/O, no runtime activation, no transport, no receipt signing. Requires the
independently verified final Auth handle, exact app/broker inventory and closed
producer access throughout the checkpoint. This parser alone proves none of
those conditions. It cannot authorize backup, cutover, or restore.
"""
from dataclasses import dataclass
from datetime import datetime
import re
from scripts.vps import nats_ha_migration as m

STAMP=re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z\Z')
DUPLICATE_WINDOW_SECONDS=120
MAX_CHECKPOINT_SECONDS=3600

class WatermarkError(ValueError):pass

def require(ok,message):
    if not ok:raise WatermarkError(message)

def count(value):
    require(type(value) is int and 0<=value<2**64,'invalid sequence or count')
    return value

def stamp(value):
    require(type(value) is str and STAMP.fullmatch(value),'missing or invalid creation time')
    try:return datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError:raise WatermarkError('invalid creation time') from None

@dataclass(frozen=True)
class Watermark:
    stream_created:str
    consumer_created:str
    first:int
    last:int
    delivered_consumer:int
    delivered_stream:int
    ack_consumer:int
    ack_stream:int

@dataclass(frozen=True)
class RoundEvidence:
    identity:tuple
    watermark:Watermark
    first_at:datetime
    last_at:datetime


@dataclass(frozen=True)
class IdleRoundEvidence:
    """Only a running-singleton-Auth idle observation, never a backup bracket."""
    identity:tuple
    watermark:Watermark
    first_at:datetime
    last_at:datetime


def _one(raw,*,running_idle):
    try:
        status,server,now=m._parse_snapshot(raw)
        body=m._parse_monitoring_json(raw)
        stream=body['account_details'][0]['stream_detail'][0]
        state=stream['state'];consumer=stream['consumer_detail'][0]
        require(status['drained'] is True,'queue is not drained')
        waiting=count(consumer.get('num_waiting'))
        require(count(state.get('bytes'))==0 and (waiting==0 or running_idle and waiting==1),'unresolved waiting or stored bytes')
        require('lost' not in state,'reported lost stream data')
        first,last=count(state.get('first_seq')),count(state.get('last_seq'))
        require(first==last+1 or first==last==0,'inconsistent empty stream sequence')
        sc,cc=stream.get('created'),consumer.get('created')
        require(stamp(sc)<=stamp(cc)<=now,'inconsistent creation chronology')
        delivered,ack=consumer.get('delivered'),consumer.get('ack_floor')
        require(type(delivered) is dict and type(ack) is dict,'missing consumer sequence information')
        dc,ds,ac,as_=map(count,(delivered.get('consumer_seq'),delivered.get('stream_seq'),ack.get('consumer_seq'),ack.get('stream_seq')))
        require(ac<=dc and as_<=ds<=last,'inconsistent delivery/ack sequence')
        return server, now, Watermark(sc,cc,first,last,dc,ds,ac,as_)
    except (m.NatsMigrationError,KeyError,IndexError,TypeError):
        raise WatermarkError('invalid direct monitor evidence') from None


def one(raw):
    """Strict stopped consumer; a pull waiter is not a clean drain."""
    return _one(raw,running_idle=False)


def idle_one(raw):
    """Running singleton Auth does one bounded pull; allow only 0 or 1 waiter.

    This is not a shutdown receipt. Nonzero pending, unacked, messages, bytes,
    redeliveries and data-loss reports are still refused.
    """
    return _one(raw,running_idle=True)


def _phase(rounds, *, observed_at, topology, running_idle):
    require(isinstance(observed_at,datetime) and observed_at.tzinfo is not None,'aware observation time required')
    require(type(rounds) is list and len(rounds)==3,'exact three rounds required')
    require(not running_idle or topology=='ha','running idle evidence is HA-only')
    read=idle_one if running_idle else one
    all_values=[];identity=None
    try:
        if topology=='standalone':
            require(m.verify_drain_checks(rounds)['drained'] is True,'standalone drain rejected')
            for raw in rounds:
                server,at,watermark=read(raw)
                require(-2<=(observed_at-at).total_seconds()<=30,'stale direct monitor evidence')
                ident=(server,)
                require(identity is None or identity==ident,'standalone broker replaced')
                identity=ident;all_values.append((at,watermark))
        elif topology=='ha':
            require(m.verify_ha_drain_checks(rounds,observed_at=observed_at)['drained'] is True,'HA drain rejected')
            for sample in rounds:
                servers=[];stream_views=[];consumer_views=[]
                for name in m.HA_PODS:
                    raw=sample[name];server,at,watermark=read(raw);servers.append((name,server));all_values.append((at,watermark))
                    body=m._parse_monitoring_json(raw);stream=body['account_details'][0]['stream_detail'][0]
                    stream_views.append(m._ha_cluster_view(stream['cluster'],name))
                    consumer_views.append(m._ha_cluster_view(stream['consumer_detail'][0]['cluster'],name))
                ident=(tuple(servers),stream_views[0],consumer_views[0])
                require(identity is None or identity==ident,'HA broker or leadership replaced')
                identity=ident
        else:raise WatermarkError('unknown topology')
    except m.NatsMigrationError:raise WatermarkError('direct drain evidence rejected') from None
    require(len({x[1] for x in all_values})==1,'zero queue changed sequences or creation identity')
    cls=IdleRoundEvidence if running_idle else RoundEvidence
    return cls(identity,all_values[0][1],min(x[0] for x in all_values),max(x[0] for x in all_values))


def phase(rounds, *, observed_at, topology):
    return _phase(rounds,observed_at=observed_at,topology=topology,running_idle=False)


def idle_phase(rounds, *, observed_at):
    return _phase(rounds,observed_at=observed_at,topology='ha',running_idle=True)


def bracket(before, after, *, start, finish):
    """Require unchanged exact watermarks around the entire bounded backup.

    Start must follow the last pre-backup sample by the full 120 s dedup window.
    Caller must independently fence all producers and Auth throughout; this
    does not establish a trusted backup receipt or prove artifact consistency.
    """
    require(type(before) is RoundEvidence and type(after) is RoundEvidence,'validated phase evidence required')
    require(all(isinstance(x,datetime) and x.tzinfo is not None for x in (start,finish)),'aware backup times required')
    require(before.identity==after.identity and before.watermark==after.watermark,'queue changed during checkpoint')
    require((start-before.last_at).total_seconds()>=DUPLICATE_WINDOW_SECONDS,'dedup horizon not elapsed before backup')
    require(start<=finish<=after.first_at and (after.last_at-before.first_at).total_seconds()<=MAX_CHECKPOINT_SECONDS,'invalid bounded backup interval')
    return before.watermark
