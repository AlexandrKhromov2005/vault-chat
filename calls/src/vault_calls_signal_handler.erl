-module(vault_calls_signal_handler).
-moduledoc """
SIGTERM drain before the normal OTP shutdown.

Closes producer admission, waits for in-flight creation leases, verifies the
database active count, call children and recovery readiness within one deadline,
then seals the proved-empty producer supervisors and freezes/drains events.
A local producer receipt is only verified after the same surviving process
identities, zero active calls and exact loss-free event generation are
rechecked. Operator proof must separately bind the receipt to clean runtime
exit and verify the broker/consumer drain; no migration is performed here.
""".
-behaviour(gen_event).

-export([install/0, receipt/2, receipt/3, log_receipt/1]).
-export([init/1, handle_event/2, handle_call/2, handle_info/2, terminate/2, code_change/3]).

-define(SHUTDOWN_BUDGET_MS, 9000).

-spec install() -> ok.
install() ->
    _ = gen_event:delete_handler(erl_signal_server, erl_signal_handler, []),
    case gen_event:add_handler(erl_signal_server, ?MODULE, []) of
        ok -> ok;
        {'EXIT', _} -> ok;
        {error, already_present} -> ok
    end.

-spec init(list()) -> {ok, map()}.
init([]) -> {ok, #{}}.

-spec handle_event(atom(), map()) -> {ok, map()}.
handle_event(sigterm, State) ->
    _ = spawn(fun() -> shutdown() end),
    {ok, State};
handle_event(sigusr1, State) ->
    erlang:halt("Received SIGUSR1"),
    {ok, State};
handle_event(sigquit, State) ->
    erlang:halt(),
    {ok, State};
handle_event(_Signal, State) -> {ok, State}.

-spec handle_call(term(), map()) -> {ok, ok, map()}.
handle_call(_Request, State) -> {ok, ok, State}.

-spec handle_info(term(), map()) -> {ok, map()}.
handle_info(_Message, State) -> {ok, State}.

-spec terminate(term(), map()) -> ok.
terminate(_Reason, _State) -> ok.

-spec code_change(term(), map(), term()) -> {ok, map()}.
code_change(_OldVersion, State, _Extra) -> {ok, State}.

-spec shutdown() -> ok.
shutdown() ->
    Deadline = erlang:monotonic_time(millisecond) + ?SHUTDOWN_BUDGET_MS,
    Prepared = safe_prepare(Deadline),
    ActiveResult = case maps:find(active_result, Prepared) of
        {ok, Value} -> Value;
        error -> unknown
    end,
    Seal = try vault_calls_quiesce:seal(Prepared, Deadline) catch _:_ -> #{} end,
    Remaining = max(0, Deadline - erlang:monotonic_time(millisecond)),
    EventsResult = vault_calls_events:drain(Remaining),
    SealVerified = try vault_calls_quiesce:verify_seal(Seal, EventsResult, Deadline) catch _:_ -> false end,
    Evidence = receipt(ActiveResult, EventsResult, Prepared#{seal_verified => SealVerified}),
    ok = log_receipt(Evidence),
    init:stop().

-spec safe_prepare(integer()) -> map().
safe_prepare(Deadline) ->
    try vault_calls_quiesce:prepare(Deadline) of
        Prepared -> Prepared
    catch
        _:_ -> #{}
    end.

-spec receipt(term(), term()) -> map().
receipt(ActiveResult, EventsResult) ->
    build_receipt(ActiveResult, EventsResult, legacy).

-spec receipt(term(), term(), term()) -> map().
receipt(ActiveResult, EventsResult, Producer) ->
    build_receipt(ActiveResult, EventsResult, Producer).

-spec build_receipt(term(), term(), term()) -> map().
build_receipt(ActiveResult, EventsResult, Producer) ->
    {ActiveDrained, ActiveTimedOut, Active} = active_result(ActiveResult),
    {EventsDrained, EventsReason, Events} = events_result(EventsResult),
    {ProducerFields, ProducerState} = producer_result(Producer),
    EventsAvailable = maps:get(available, Events, false),
    ProducerTimedOut = maps:get(timed_out, ProducerState, false),
    ProducerAvailable = maps:get(available, ProducerState, false),
    ProducerAllowed = maps:get(allowed, ProducerState, false),
    TimedOut = ActiveTimedOut orelse EventsReason =:= timeout orelse ProducerTimedOut,
    Drained = ActiveDrained andalso EventsDrained andalso EventsAvailable andalso
              not TimedOut andalso EventsReason =:= ok andalso ProducerAllowed,
    Status = status(Drained, TimedOut, EventsReason, ProducerAvailable),
    SealVerified = is_map(Producer) andalso maps:get(seal_verified, Producer, false) =:= true,
    ProducerVerified = Drained andalso SealVerified andalso strict_events(Events),
    Base = #{receipt_version => 1,
      kind => <<"calls_termination">>,
      status => Status,
      drained => Drained,
      timed_out => TimedOut,
      active_calls => maps:get(active_calls, Active, 0),
      active_calls_verified => maps:get(active_calls_verified, Active, false),
      active_calls_drained => ActiveDrained,
      events_available => EventsAvailable,
      events_queue_drained => EventsDrained,
      events_queue_pending => maps:get(queued, Events, 0),
      events_in_flight => maps:get(publishing, Events, false),
      events_published_total => maps:get(published, Events, 0),
      events_failed_total => maps:get(failed, Events, 0),
      events_dropped_total => maps:get(dropped, Events, 0),
      events_published_during_drain => maps:get(published_during_drain, Events, 0),
      events_failed_during_drain => maps:get(failed_during_drain, Events, 0),
      events_dropped_during_drain => maps:get(dropped_during_drain, Events, 0),
      events_generation => maps:get(generation, Events, 0),
      events_restarts => maps:get(restarts, Events, 0),
      events_restart_lost_total => maps:get(restart_lost, Events, 0),
      events_frozen => maps:get(frozen, Events, false),
      events_admission_timeout_total => maps:get(admission_timeout, Events, 0),
      events_admission_unavailable_total => maps:get(admission_unavailable, Events, 0),
      events_admission_rejected_total => maps:get(admission_rejected, Events, 0),
      events_outstanding => maps:get(outstanding, Events, 0),
      %% A locally sealed producer set is still only one component of the
      %% external migration proof. The operator must also bind this receipt
      %% to a clean stopped Pod and observe the broker/consumer drain.
      producer_seal_verified => SealVerified,
      producer_quiescence_verified => ProducerVerified},
    maps:merge(Base, ProducerFields).

-spec strict_events(map()) -> boolean().
strict_events(Events) ->
    maps:get(frozen, Events, false) =:= true andalso maps:get(generation, Events, 0) =:= 1 andalso
    lists:all(fun(K) -> maps:get(K, Events, undefined) =:= 0 end,
        [outstanding, restarts, restart_lost, admission_timeout, admission_unavailable, admission_rejected]).

-spec producer_result(term()) -> {map(), map()}.
producer_result(legacy) ->
    {producer_fields(#{}, #{}, #{}),
     #{verified => false, timed_out => false, available => true, allowed => true}};
producer_result(Producer) when is_map(Producer) ->
    Admission = component(Producer, admission),
    Children = component(Producer, call_children),
    Recovery = component(Producer, recovery),
    AdmissionAvailable = maps:get(available, Admission, false) =:= true,
    AdmissionClosed = maps:get(closed, Admission, false) =:= true,
    InFlight = case maps:get(in_flight, Admission, null) of
        Value when is_integer(Value), Value >= 0 -> Value;
        _ -> null
    end,
    AdmissionVerified = maps:get(verified, Admission, false) =:= true andalso
                        AdmissionAvailable andalso AdmissionClosed andalso InFlight =:= 0,
    ChildrenAvailable = maps:get(available, Children, false) =:= true,
    ChildrenCount = case maps:get(count, Children, null) of
        Count when is_integer(Count), Count >= 0 -> Count;
        _ -> null
    end,
    ChildrenVerified = maps:get(verified, Children, false) =:= true andalso
                       ChildrenAvailable andalso ChildrenCount =:= 0,
    RecoveryAvailable = maps:get(available, Recovery, false) =:= true,
    RecoveryReady = maps:get(ready, Recovery, false) =:= true,
    RecoveryVerified = maps:get(verified, Recovery, false) =:= true andalso
                       RecoveryAvailable andalso RecoveryReady,
    Verified = AdmissionVerified andalso ChildrenVerified andalso RecoveryVerified,
    TimedOut = maps:get(timed_out, Producer, false) =:= true orelse
               maps:get(timed_out, Admission, false) =:= true orelse
               maps:get(timed_out, Children, false) =:= true orelse
               maps:get(timed_out, Recovery, false) =:= true,
    Available = AdmissionAvailable andalso ChildrenAvailable andalso RecoveryAvailable,
    Fields = producer_fields(Admission, Children, Recovery),
    {Fields, #{verified => Verified, timed_out => TimedOut, available => Available,
               allowed => Verified}};
producer_result(_Producer) ->
    {producer_fields(#{}, #{}, #{}),
     #{verified => false, timed_out => false, available => false, allowed => false}}.

-spec component(map(), atom()) -> map().
component(Producer, Key) ->
    case maps:get(Key, Producer, #{}) of
        Value when is_map(Value) -> Value;
        _ -> #{}
    end.

-spec producer_fields(map(), map(), map()) -> map().
producer_fields(Admission, Children, Recovery) ->
    AdmissionAvailable = maps:get(available, Admission, false) =:= true,
    AdmissionClosed = maps:get(closed, Admission, false) =:= true,
    InFlight = case maps:get(in_flight, Admission, null) of
        Value when is_integer(Value), Value >= 0 -> Value;
        _ -> null
    end,
    AdmissionVerified = maps:get(verified, Admission, false) =:= true andalso
                        AdmissionAvailable andalso AdmissionClosed andalso InFlight =:= 0,
    ChildrenAvailable = maps:get(available, Children, false) =:= true,
    ChildrenCount = case maps:get(count, Children, null) of
        Count when is_integer(Count), Count >= 0 -> Count;
        _ -> null
    end,
    ChildrenVerified = maps:get(verified, Children, false) =:= true andalso
                       ChildrenAvailable andalso ChildrenCount =:= 0,
    RecoveryAvailable = maps:get(available, Recovery, false) =:= true,
    RecoveryReady = maps:get(ready, Recovery, false) =:= true,
    RecoveryVerified = maps:get(verified, Recovery, false) =:= true andalso
                       RecoveryAvailable andalso RecoveryReady,
    #{admission_available => AdmissionAvailable,
      admission_closed => AdmissionClosed,
      admission_in_flight => InFlight,
      admission_drained => AdmissionVerified,
      call_children_available => ChildrenAvailable,
      call_children => ChildrenCount,
      call_children_zero => ChildrenVerified,
      recovery_available => RecoveryAvailable,
      recovery_ready => RecoveryReady,
      recovery_verified => RecoveryVerified,
      producer_components_verified =>
          AdmissionVerified andalso ChildrenVerified andalso RecoveryVerified}.

-spec log_receipt(map()) -> ok.
log_receipt(#{drained := true, producer_quiescence_verified := true} = Evidence) ->
    %% OTP defaults to notice; an info receipt may be silently filtered.
    _ = logger:notice("~ts", [json:encode(Evidence)]),
    ok;
log_receipt(Evidence) ->
    _ = logger:warning("~ts", [json:encode(Evidence)]),
    ok.

-spec active_result(term()) -> {boolean(), boolean(), map()}.
active_result({ok, Evidence}) when is_map(Evidence) ->
    Active = maps:get(active_calls, Evidence, null),
    Verified = maps:get(active_calls_verified, Evidence, false) =:= true,
    Drained = maps:get(active_calls_drained, Evidence, false) =:= true andalso
              Verified andalso Active =:= 0,
    TimedOut = maps:get(timed_out, Evidence, false) =:= true,
    {Drained, TimedOut, Evidence};
active_result({error, timeout, Evidence}) when is_map(Evidence) ->
    {false, true, Evidence};
active_result(_) ->
    {false, false, #{active_calls => 0, active_calls_verified => false,
                     active_calls_drained => false, timed_out => false}}.

-spec events_result(term()) -> {boolean(), ok | timeout | failed | unavailable | incomplete, map()}.
events_result({ok, Stats}) when is_map(Stats) ->
    Events = normalize_events(Stats),
    Drained = maps:get(available, Events) =:= true andalso
              maps:get(queued, Events) =:= 0 andalso
              maps:get(publishing, Events) =:= false andalso
              maps:get(failed, Events) =:= 0 andalso
              maps:get(dropped, Events) =:= 0 andalso
              maps:get(restart_lost, Events) =:= 0 andalso
              maps:get(failed_during_drain, Events) =:= 0 andalso
              maps:get(dropped_during_drain, Events) =:= 0,
    Reason = case Drained of
        true -> ok;
        false -> incomplete
    end,
    {Drained, Reason, Events};
events_result({error, Reason, Stats}) when is_map(Stats) ->
    NormalizedReason = case Reason of
        Value when Value =:= timeout; Value =:= failed; Value =:= unavailable -> Value;
        _ -> incomplete
    end,
    {false, NormalizedReason, normalize_events(Stats)};
events_result(_) ->
    {false, unavailable, normalize_events(#{})}.

-spec normalize_events(map()) -> map().
normalize_events(Stats) ->
    maps:merge(#{available => false, published => 0, failed => 0, dropped => 0,
                 queued => 0, publishing => false, published_during_drain => 0,
                 failed_during_drain => 0, dropped_during_drain => 0,
                 generation => 0, restarts => 0, restart_lost => 0, frozen => false,
                 admission_timeout => 0, admission_unavailable => 0,
                 admission_rejected => 0, outstanding => 0}, Stats).

-spec status(boolean(), boolean(), atom(), boolean()) -> binary().
status(true, _TimedOut, _Reason, _Available) -> <<"drained">>;
status(false, true, _Reason, _Available) -> <<"timeout">>;
status(false, false, failed, _Available) -> <<"failed">>;
status(false, false, unavailable, _Available) -> <<"unavailable">>;
status(false, false, _Reason, true) -> <<"incomplete">>;
status(false, false, _Reason, false) -> <<"unavailable">>.
