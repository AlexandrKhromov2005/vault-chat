-module(vault_calls_quiesce_tests).

-include_lib("eunit/include/eunit.hrl").

-export([init/1, handle_call/3, handle_cast/2, handle_info/2, start_probe_link/2]).

prepare_success_verifies_every_component_test() ->
    with_probes(#{}, fun(_AdmissionPid) ->
        Prepared = vault_calls_quiesce:prepare(deadline(500)),
        {ok, Active} = maps:get(active_result, Prepared),
        ?assertEqual(#{active_calls => 0, active_calls_verified => true,
                       active_calls_drained => true, timed_out => false}, Active),
        Admission = maps:get(admission, Prepared),
        ?assertEqual(true, maps:get(available, Admission)),
        ?assertEqual(true, maps:get(closed, Admission)),
        ?assertEqual(true, maps:get(verified, Admission)),
        ?assertEqual(0, maps:get(in_flight, Admission)),
        ?assertEqual(false, maps:get(timed_out, Admission)),
        Children = maps:get(call_children, Prepared),
        ?assertEqual(#{available => true, count => 0, verified => true, timed_out => false}, Children),
        Recovery = maps:get(recovery, Prepared),
        ?assertEqual(#{available => true, ready => true, verified => true, timed_out => false}, Recovery),
        ?assertEqual({error, closed}, vault_calls_admission:acquire()),
        Receipt = vault_calls_signal_handler:receipt(
            maps:get(active_result, Prepared), {ok, event_stats()}, Prepared),
        ?assertEqual(<<"drained">>, maps:get(status, Receipt)),
        ?assertEqual(true, maps:get(drained, Receipt)),
        ?assertEqual(true, maps:get(producer_components_verified, Receipt)),
        ?assertEqual(false, maps:get(producer_quiescence_verified, Receipt)),
        ?assertEqual(true, maps:get(admission_closed, Receipt)),
        ?assertEqual(0, maps:get(admission_in_flight, Receipt)),
        ?assertEqual(true, maps:get(call_children_zero, Receipt)),
        ?assertEqual(true, maps:get(recovery_verified, Receipt))
    end).

prepare_times_out_on_active_call_without_forcing_end_test() ->
    Store = fun() -> {ok, [<<"active-call">>]} end,
    with_probes(#{store => Store}, fun(_Admission) ->
        Prepared = vault_calls_quiesce:prepare(deadline(30)),
        {error, timeout, Active} = maps:get(active_result, Prepared),
        ?assertEqual(1, maps:get(active_calls, Active)),
        ?assertEqual(true, maps:get(active_calls_verified, Active)),
        ?assertEqual(false, maps:get(active_calls_drained, Active)),
        ?assertEqual(true, maps:get(timed_out, Active)),
        Receipt = vault_calls_signal_handler:receipt(
            maps:get(active_result, Prepared), {ok, event_stats()}, Prepared),
        ?assertEqual(<<"timeout">>, maps:get(status, Receipt)),
        ?assertEqual(false, maps:get(drained, Receipt)),
        ?assertEqual(true, maps:get(timed_out, Receipt)),
        ?assertEqual(1, maps:get(active_calls, Receipt))
    end).

prepare_store_unavailable_fails_closed_test() ->
    Store = fun() -> {error, unavailable} end,
    with_probes(#{store => Store}, fun(_Admission) ->
        Prepared = vault_calls_quiesce:prepare(deadline(30)),
        {error, timeout, Active} = maps:get(active_result, Prepared),
        ?assertEqual(0, maps:get(active_calls, Active)),
        ?assertEqual(false, maps:get(active_calls_verified, Active)),
        ?assertEqual(false, maps:get(active_calls_drained, Active)),
        ?assertEqual(true, maps:get(timed_out, Active)),
        Receipt = vault_calls_signal_handler:receipt(
            maps:get(active_result, Prepared), {ok, event_stats()}, Prepared),
        ?assertEqual(<<"timeout">>, maps:get(status, Receipt)),
        ?assertEqual(false, maps:get(drained, Receipt)),
        ?assertEqual(false, maps:get(active_calls_verified, Receipt))
    end).

prepare_with_inflight_lease_times_out_and_waits_release_test() ->
    with_probes(#{}, fun(_AdmissionPid) ->
        {ok, Lease} = vault_calls_admission:acquire(),
        Prepared = vault_calls_quiesce:prepare(deadline(30)),
        Admission = maps:get(admission, Prepared),
        ?assertEqual(true, maps:get(available, Admission)),
        ?assertEqual(true, maps:get(closed, Admission)),
        ?assertEqual(1, maps:get(in_flight, Admission)),
        ?assertEqual(false, maps:get(verified, Admission)),
        ?assertEqual(true, maps:get(timed_out, Admission)),
        Receipt = vault_calls_signal_handler:receipt(
            maps:get(active_result, Prepared), {ok, event_stats()}, Prepared),
        ?assertEqual(<<"timeout">>, maps:get(status, Receipt)),
        ?assertEqual(false, maps:get(drained, Receipt)),
        ?assertEqual(false, maps:get(admission_drained, Receipt)),
        ?assertEqual(1, maps:get(admission_in_flight, Receipt)),
        ok = vault_calls_admission:release(Lease),
        {ok, Done} = vault_calls_admission:wait_for_zero(1000),
        ?assertEqual(true, maps:get(verified, Done))
    end).

prepare_rejects_live_call_children_test() ->
    Children = fun() -> [{undefined, self(), worker, [vault_call]}] end,
    with_probes(#{children => Children}, fun(_Admission) ->
        Prepared = vault_calls_quiesce:prepare(deadline(30)),
        ChildEvidence = maps:get(call_children, Prepared),
        ?assertEqual(true, maps:get(available, ChildEvidence)),
        ?assertEqual(1, maps:get(count, ChildEvidence)),
        ?assertEqual(false, maps:get(verified, ChildEvidence)),
        ?assertEqual(true, maps:get(timed_out, ChildEvidence)),
        Receipt = vault_calls_signal_handler:receipt(
            maps:get(active_result, Prepared), {ok, event_stats()}, Prepared),
        ?assertEqual(<<"timeout">>, maps:get(status, Receipt)),
        ?assertEqual(false, maps:get(drained, Receipt)),
        ?assertEqual(1, maps:get(call_children, Receipt)),
        ?assertEqual(false, maps:get(call_children_zero, Receipt))
    end).

prepare_missing_recovery_fails_closed_test() ->
    with_probes(#{recovery => none}, fun(_Admission) ->
        Prepared = vault_calls_quiesce:prepare(deadline(30)),
        Recovery = maps:get(recovery, Prepared),
        ?assertEqual(false, maps:get(available, Recovery)),
        ?assertEqual(false, maps:get(ready, Recovery)),
        ?assertEqual(false, maps:get(verified, Recovery)),
        ?assertEqual(true, maps:get(timed_out, Recovery)),
        Receipt = vault_calls_signal_handler:receipt(
            maps:get(active_result, Prepared), {ok, event_stats()}, Prepared),
        ?assertEqual(false, maps:get(drained, Receipt)),
        ?assertEqual(false, maps:get(recovery_available, Receipt)),
        ?assertEqual(false, maps:get(recovery_ready, Receipt)),
        ?assertEqual(false, maps:get(recovery_verified, Receipt)),
        ?assertEqual(false, maps:get(producer_components_verified, Receipt))
    end).

prepare_unknown_probe_response_fails_closed_test() ->
    Store = fun() -> unexpected end,
    with_probes(#{store => Store}, fun(_Admission) ->
        Prepared = vault_calls_quiesce:prepare(deadline(30)),
        {error, timeout, Active} = maps:get(active_result, Prepared),
        ?assertEqual(false, maps:get(active_calls_verified, Active)),
        ?assertEqual(true, maps:get(timed_out, Active)),
        Receipt = vault_calls_signal_handler:receipt(
            maps:get(active_result, Prepared), {ok, event_stats()}, Prepared),
        ?assertEqual(false, maps:get(drained, Receipt)),
        ?assertEqual(false, maps:get(active_calls_verified, Receipt))
    end).

sealed_producers_actual_supervisor_and_postcheck_test() ->
    with_seal_supervisor(fun() -> {ok, []} end, fun() -> [] end, fun() ->
        Deadline = deadline(2000), Prepared = vault_calls_quiesce:prepare(Deadline),
        Seal = vault_calls_quiesce:seal(Prepared, Deadline),
        ?assertEqual(true, maps:get(sealed, Seal)),
        ?assertEqual(undefined, whereis(vault_call_sup)),
        ?assertEqual(undefined, whereis(vault_calls_recovery)),
        Events = vault_calls_events:drain(500),
        ?assertEqual(true, vault_calls_quiesce:verify_seal(Seal, Events, Deadline)),
        Receipt = vault_calls_signal_handler:receipt(maps:get(active_result, Prepared), Events, Prepared#{seal_verified => true}),
        ?assertEqual(true, maps:get(producer_quiescence_verified, Receipt)),
        %% An unexpected late caller cannot publish and invalidates a prior
        %% snapshot of event counters. Do not treat the old receipt as proof.
        ok = vault_calls_events:call_changed(#{id => <<"late">>, room_id => <<"room">>, caller => <<"a">>, callee => <<"b">>, state => ended, state_version => 1}),
        ?assertEqual(false, vault_calls_quiesce:verify_seal(Seal, Events, Deadline))
    end).

seal_keeps_active_children_test() ->
    with_seal_supervisor(fun() -> {ok, [<<"active">>]} end, fun() -> [{undefined, self(), worker, [vault_call]}] end, fun() ->
        Deadline = deadline(100), Prepared = vault_calls_quiesce:prepare(Deadline),
        Before = whereis(vault_call_sup), Recovery = whereis(vault_calls_recovery),
        Seal = vault_calls_quiesce:seal(Prepared, Deadline),
        ?assertEqual(false, maps:get(sealed, Seal)),
        ?assertEqual(Before, whereis(vault_call_sup)),
        ?assertEqual(Recovery, whereis(vault_calls_recovery))
    end).

recovery_started_during_drain_is_unavailable_without_store_test() ->
    ok = application:set_env(vault_calls, draining, true),
    try
        {ok, Pid} = vault_calls_recovery:start_link(),
        try ?assertEqual({error, unavailable}, vault_calls_recovery:ready())
        after gen_server:stop(Pid) end
    after application:set_env(vault_calls, draining, false) end.

with_seal_supervisor(Store, Children, Test) ->
    ok = vault_calls_events:stop(),
    ok = application:set_env(vault_calls, draining, false),
    ok = application:set_env(vault_calls, admission_started, false),
    ok = application:set_env(vault_calls, admission_closed, false),
    {ok, Sup} = supervisor:start_link({local, vault_calls_sup}, ?MODULE, {seal_sup, Store, Children}),
    try Test()
    after
        unlink(Sup), _ = catch gen_server:stop(Sup, shutdown, 2000),
        ok = vault_calls_events:stop(),
        ok = application:set_env(vault_calls, draining, false),
        ok = application:set_env(vault_calls, admission_started, false),
        ok = application:set_env(vault_calls, admission_closed, false)
    end.

start_probe_link(Name, State) -> gen_server:start_link({local, Name}, ?MODULE, State, []).

with_probes(Options, TestFun) ->
    _ = application:load(vault_calls),
    ok = application:set_env(vault_calls, draining, false),
    ok = application:set_env(vault_calls, admission_started, false),
    ok = application:set_env(vault_calls, admission_closed, false),
    {ok, Admission} = vault_calls_admission:start_link(),
    StoreFun = maps:get(store, Options, fun() -> {ok, []} end),
    ChildrenFun = maps:get(children, Options, fun() -> [] end),
    Store = start_probe(vault_calls_store, {store, StoreFun}),
    Children = start_probe(vault_call_sup, {children, ChildrenFun}),
    Recovery = case maps:get(recovery, Options, default) of
        none -> undefined;
        RecoveryFun when is_function(RecoveryFun, 0) ->
            start_probe(vault_calls_recovery, {recovery, RecoveryFun});
        default ->
            start_probe(vault_calls_recovery, {recovery, fun() -> ok end})
    end,
    try
        TestFun(Admission)
    after
        stop_probe(Recovery),
        stop_probe(Children),
        stop_probe(Store),
        _ = catch gen_server:stop(Admission),
        ok = application:set_env(vault_calls, draining, false),
        ok = application:set_env(vault_calls, admission_started, false),
        ok = application:set_env(vault_calls, admission_closed, false)
    end.

start_probe(Name, State) ->
    {ok, Pid} = gen_server:start_link({local, Name}, ?MODULE, State, []),
    Pid.

stop_probe(undefined) ->
    ok;
stop_probe(Pid) ->
    _ = catch gen_server:stop(Pid),
    ok.

deadline(Timeout) ->
    erlang:monotonic_time(millisecond) + Timeout.

event_stats() ->
    #{available => true, published => 0, failed => 0, dropped => 0,
      queued => 0, publishing => false, published_during_drain => 0,
      failed_during_drain => 0, dropped_during_drain => 0}.

init({seal_sup, Store, Children}) ->
    Probe = fun(Name, State) -> #{id => Name, start => {?MODULE, start_probe_link, [Name, State]}} end,
    {ok, {#{strategy => one_for_one},
          [Probe(vault_calls_registry, registry), Probe(vault_calls_store, {store, Store}),
           #{id => vault_calls_admission, start => {vault_calls_admission, start_link, []}},
           #{id => vault_calls_events, start => {vault_calls_events, start_link, [#{publisher => fun(_, _) -> ok end}]}},
           Probe(vault_call_sup, {children, Children}), Probe(vault_calls_recovery, {recovery, fun() -> ok end})]}};
init(State) -> {ok, State}.

handle_call(list_active, _From, {store, Fun} = State) ->
    {reply, Fun(), State};
handle_call(which_children, _From, {children, Fun} = State) ->
    {reply, Fun(), State};
handle_call(ready, _From, {recovery, Fun} = State) ->
    {reply, Fun(), State};
handle_call(_Request, _From, State) ->
    {reply, {error, badarg}, State}.

handle_cast(_Request, State) -> {noreply, State}.

handle_info(_Message, State) -> {noreply, State}.
