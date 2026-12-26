-module(vault_calls_quiesce).
-moduledoc """
Bounded producer freeze and verification for Calls shutdown.

Closes the admission gate, waits for admitted creation leases to reach zero,
then verifies the actual database active-call count is zero, no supervised call
children remain and startup recovery has finished. It never terminates an
active call and never treats a missing, timed-out or malformed component as
proof. Event admission is synchronously bounded and the events drain freezes
admission before draining, within the same caller deadline. The local seal
terminates only already empty producer supervisors and requires an unchanged
core identity and clean event generation after drain. External broker and
actual runtime exit proof remain separate requirements.
""".
-export([prepare/1, seal/2, verify_seal/3]).

-define(POLL_MS, 20).
-define(STORE_TIMEOUT, 2500).
-define(PROBE_TIMEOUT, 250).

-spec prepare(integer()) -> map().
prepare(Deadline) when is_integer(Deadline) ->
    _ = application:set_env(vault_calls, draining, true),
    Identity = identity(),
    Admission = close_admission(Deadline),
    ActiveResult = drain_active(Deadline),
    {CallChildren, Recovery} = wait_call_producers(Deadline),
    #{identity => Identity,
      admission => Admission,
      active_result => ActiveResult,
      call_children => CallChildren,
      recovery => Recovery}.

-spec close_admission(integer()) -> map().
close_admission(Deadline) ->
    Close = vault_calls_admission:close(),
    Wait = vault_calls_admission:wait_for_zero(remaining(Deadline)),
    admission_evidence(Close, Wait).

-spec admission_evidence(term(), term()) -> map().
admission_evidence(Close, Wait) ->
    {CloseOk, CloseClosed} = case Close of
        {ok, #{available := true, closed := true}} -> {true, true};
        _ -> {false, false}
    end,
    {WaitAvailable, WaitClosed, InFlight, WaitVerified, WaitTimedOut} = wait_fields(Wait),
    Available = CloseOk andalso WaitAvailable,
    Closed = CloseClosed andalso WaitClosed,
    Verified = Available andalso Closed andalso WaitVerified andalso InFlight =:= 0,
    #{available => Available,
      closed => Closed,
      in_flight => InFlight,
      verified => Verified,
      timed_out => WaitTimedOut}.

-spec wait_fields(term()) -> {boolean(), boolean(), non_neg_integer() | null, boolean(), boolean()}.
wait_fields({ok, Evidence}) ->
    evidence_fields(Evidence, false);
wait_fields({error, timeout, Evidence}) ->
    evidence_fields(Evidence, true);
wait_fields(_Result) ->
    {false, false, null, false, false}.

-spec evidence_fields(term(), boolean()) ->
    {boolean(), boolean(), non_neg_integer() | null, boolean(), boolean()}.
evidence_fields(#{available := true, closed := Closed, in_flight := InFlight,
                  verified := Verified}, TimedOut)
  when is_boolean(Closed), is_integer(InFlight), InFlight >= 0, is_boolean(Verified) ->
    {true, Closed, InFlight, Verified, TimedOut};
evidence_fields(_Evidence, TimedOut) ->
    {false, false, null, false, TimedOut}.

-spec drain_active(integer()) -> {ok, map()} | {error, timeout, map()}.
drain_active(Deadline) ->
    Timeout = max(1, min(?STORE_TIMEOUT, remaining(Deadline))),
    Result = try vault_calls_store:list_active(vault_calls_store, Timeout) of
        Value -> Value
    catch
        _:_ -> {error, unavailable}
    end,
    case Result of
        {ok, Ids} when is_list(Ids) ->
            Active = length(Ids),
            case Active of
                0 ->
                    {ok, active_evidence(0, true, false)};
                _ ->
                    case remaining(Deadline) of
                        0 ->
                            {error, timeout, active_evidence(Active, true, true)};
                        Wait ->
                            timer:sleep(min(100, Wait)),
                            drain_active(Deadline)
                    end
            end;
        _ ->
            case remaining(Deadline) of
                0 ->
                    {error, timeout, active_evidence(0, false, true)};
                Wait ->
                    timer:sleep(min(100, Wait)),
                    drain_active(Deadline)
            end
    end.

-spec active_evidence(non_neg_integer(), boolean(), boolean()) -> map().
active_evidence(Active, Verified, TimedOut) ->
    #{active_calls => Active,
      active_calls_verified => Verified,
      active_calls_drained => Active =:= 0 andalso Verified andalso not TimedOut,
      timed_out => TimedOut}.

-spec wait_call_producers(integer()) -> {map(), map()}.
wait_call_producers(Deadline) ->
    %% Recovery must finish before counting call children, otherwise it can
    %% start a child after a zero sample but before declaring itself ready.
    RecoveryPid = whereis(vault_calls_recovery),
    RecoveryTimeout = max(1, min(?PROBE_TIMEOUT, remaining(Deadline))),
    Recovery0 = recovery_evidence(RecoveryTimeout),
    ProbeTimeout = max(1, min(?PROBE_TIMEOUT, remaining(Deadline))),
    Children = call_children_evidence(ProbeTimeout),
    Recovery = case is_pid(RecoveryPid) andalso RecoveryPid =:= whereis(vault_calls_recovery) of
        true -> Recovery0;
        false -> unavailable_recovery()
    end,
    case {maps:get(verified, Children, false) =:= true,
          maps:get(verified, Recovery, false) =:= true} of
        {true, true} ->
            {Children, Recovery};
        _ ->
            case remaining(Deadline) of
                0 ->
                    {mark_timeout(Children), mark_timeout(Recovery)};
                Wait ->
                    timer:sleep(min(?POLL_MS, Wait)),
                    wait_call_producers(Deadline)
            end
    end.

-spec call_children_evidence(non_neg_integer()) -> map().
call_children_evidence(Timeout) ->
    try vault_call_sup:live_children(Timeout) of
        {ok, 0} ->
            #{available => true, count => 0, verified => true, timed_out => false};
        {ok, Count} when is_integer(Count), Count > 0 ->
            #{available => true, count => Count, verified => false, timed_out => false};
        _ ->
            unavailable_children()
    catch
        _:_ -> unavailable_children()
    end.

-spec unavailable_children() -> map().
unavailable_children() ->
    #{available => false, count => null, verified => false, timed_out => false}.

-spec recovery_evidence(non_neg_integer()) -> map().
recovery_evidence(Timeout) ->
    try vault_calls_recovery:ready(Timeout) of
        ok ->
            #{available => true, ready => true, verified => true, timed_out => false};
        {error, timeout} ->
            #{available => true, ready => false, verified => false, timed_out => false};
        _ ->
            unavailable_recovery()
    catch
        _:_ -> unavailable_recovery()
    end.

-spec unavailable_recovery() -> map().
unavailable_recovery() ->
    #{available => false, ready => false, verified => false, timed_out => false}.

-spec mark_timeout(map()) -> map().
mark_timeout(#{verified := true} = Evidence) ->
    Evidence;
mark_timeout(Evidence) ->
    Evidence#{timed_out => true}.

%% The only valid call event producers are the supervised call children and
%% an admitted create request. Recovery is the other child-start path. Once
%% new admission is closed and the database and child count are zero, stop
%% recovery first, recheck, and stop the now empty call supervisor. Never
%% terminate a producer tree while it has a live or unknown call.
-spec seal(map(), integer()) -> map().
seal(Prepared, Deadline) when is_map(Prepared) ->
    Identity = maps:get(identity, Prepared, #{}),
    Verified = prepared_verified(Prepared) andalso valid_identity(Identity) andalso
               identity() =:= Identity andalso remaining(Deadline) > 0,
    Sealed = case Verified of
        true -> seal_ready(Identity, Deadline);
        false -> false
    end,
    #{sealed => Sealed, identity => Identity, timed_out => remaining(Deadline) =:= 0};
seal(_Prepared, _Deadline) -> #{sealed => false, identity => #{}, timed_out => false}.

-spec seal_ready(map(), integer()) -> boolean().
seal_ready(Identity, Deadline) ->
    Top = maps:get(vault_calls_sup, Identity),
    Core = maps:without([vault_calls_recovery, vault_call_sup], Identity),
    bounded_terminate(Top, vault_calls_recovery, Deadline) andalso
    whereis(vault_calls_recovery) =:= undefined andalso
    same_core(Core) andalso whereis(vault_call_sup) =:= maps:get(vault_call_sup, Identity) andalso
    admission_zero(Deadline) andalso active_zero(Deadline) andalso
    maps:get(verified, call_children_evidence(max(1, min(?PROBE_TIMEOUT, remaining(Deadline)))), false) =:= true andalso
    remaining(Deadline) > 0 andalso bounded_terminate(Top, vault_call_sup, Deadline) andalso
    producers_absent(Core).

-spec verify_seal(map(), term(), integer()) -> boolean().
verify_seal(#{sealed := true, identity := Identity}, {ok, Stats}, Deadline) when is_map(Stats) ->
    Core = maps:without([vault_calls_recovery, vault_call_sup], Identity),
    valid_identity(Identity) andalso remaining(Deadline) > 0 andalso producers_absent(Core) andalso
    admission_zero(Deadline) andalso active_zero(Deadline) andalso
    case vault_calls_events:stats() of
        {ok, After} -> clean_events(Stats) andalso clean_events(After) andalso
                       maps:get(published, Stats, null) =:= maps:get(published, After, undefined) andalso
                       producers_absent(Core) andalso remaining(Deadline) > 0;
        _ -> false
    end;
verify_seal(_, _, _) -> false.

-spec clean_events(map()) -> boolean().
clean_events(S) ->
    maps:get(available, S, false) =:= true andalso maps:get(frozen, S, false) =:= true andalso
    maps:get(generation, S, 0) =:= 1 andalso maps:get(publishing, S, true) =:= false andalso
    lists:all(fun(K) -> maps:get(K, S, undefined) =:= 0 end,
        [queued, outstanding, restarts, restart_lost, failed, dropped, failed_during_drain,
         dropped_during_drain, admission_timeout, admission_unavailable, admission_rejected]).

-spec identity() -> map().
identity() -> maps:from_list([{Name, whereis(Name)} || Name <-
    [vault_calls_sup, vault_calls_admission, vault_calls_events, vault_calls_registry,
     vault_calls_store, vault_call_sup, vault_calls_recovery]]).

-spec valid_identity(map()) -> boolean().
valid_identity(Identity) when map_size(Identity) =:= 7 ->
    lists:all(fun(Pid) -> is_pid(Pid) end, maps:values(Identity));
valid_identity(_) -> false.

-spec same_core(map()) -> boolean().
same_core(Core) -> maps:fold(fun(Name, Pid, Acc) -> Acc andalso whereis(Name) =:= Pid end, true, Core).

-spec producers_absent(map()) -> boolean().
producers_absent(Core) -> same_core(Core) andalso whereis(vault_call_sup) =:= undefined andalso
                         whereis(vault_calls_recovery) =:= undefined.

-spec prepared_verified(map()) -> boolean().
prepared_verified(#{admission := #{verified := true, closed := true, in_flight := 0},
                    active_result := {ok, #{active_calls := 0, active_calls_verified := true, active_calls_drained := true}},
                    call_children := #{verified := true, count := 0},
                    recovery := #{verified := true, ready := true}}) -> true;
prepared_verified(_) -> false.

-spec admission_zero(integer()) -> boolean().
admission_zero(Deadline) ->
    case vault_calls_admission:wait_for_zero(remaining(Deadline)) of
        {ok, #{available := true, verified := true, closed := true, in_flight := 0}} -> true;
        _ -> false
    end.

-spec active_zero(integer()) -> boolean().
active_zero(Deadline) ->
    case drain_active(Deadline) of
        {ok, #{active_calls := 0, active_calls_verified := true, active_calls_drained := true}} -> true;
        _ -> false
    end.

-spec bounded_terminate(pid(), atom(), integer()) -> boolean().
bounded_terminate(Top, Child, Deadline) ->
    Parent = self(), Ref = make_ref(),
    {Pid, Monitor} = spawn_monitor(fun() ->
        Result = try supervisor:terminate_child(Top, Child) catch _:_ -> {error, unavailable} end,
        Parent ! {Ref, Result}
    end),
    receive
        {Ref, ok} -> erlang:demonitor(Monitor, [flush]), true;
        {Ref, _} -> erlang:demonitor(Monitor, [flush]), false;
        {'DOWN', Monitor, process, Pid, _} -> false
    after remaining(Deadline) ->
        erlang:demonitor(Monitor, [flush]), exit(Pid, kill), false
    end.

-spec remaining(integer()) -> non_neg_integer().
remaining(Deadline) when is_integer(Deadline) ->
    max(0, Deadline - erlang:monotonic_time(millisecond)).
