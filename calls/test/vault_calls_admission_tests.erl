-module(vault_calls_admission_tests).

-include_lib("eunit/include/eunit.hrl").

admission_test_() ->
    {foreach, fun setup/0, fun cleanup/1, [
        fun(Pid) -> fun() -> close_rejects_new_leases_and_both_creates(Pid) end end,
        fun(Pid) -> fun() -> wait_holds_until_lease_release(Pid) end end,
        fun(Pid) -> fun() -> wait_timeout_reports_open_lease(Pid) end end,
        fun(Pid) -> fun() -> owner_down_releases_lease_but_invalidates_proof(Pid) end end,
        fun(Pid) -> fun() -> in_flight_leases_are_bounded(Pid) end end
    ]}.

setup() ->
    _ = application:load(vault_calls),
    ok = application:set_env(vault_calls, admission_started, false),
    ok = application:set_env(vault_calls, admission_closed, false),
    ok = application:set_env(vault_calls, draining, false),
    {ok, Pid} = vault_calls_admission:start_link(),
    Pid.

cleanup(Pid) ->
    _ = catch gen_server:stop(Pid),
    ok = application:set_env(vault_calls, admission_started, false),
    ok = application:set_env(vault_calls, admission_closed, false),
    ok = application:set_env(vault_calls, draining, false),
    ok.

missing_gate_fails_closed_test() ->
    stop_admission_if_running(),
    ok = application:set_env(vault_calls, admission_started, false),
    ok = application:set_env(vault_calls, admission_closed, false),
    ok = application:set_env(vault_calls, draining, false),
    try
        ?assertEqual({error, unavailable}, vault_calls_admission:acquire()),
        ?assertEqual({error, unavailable}, vault_calls_admission:close()),
        {error, unavailable, Status} = vault_calls_admission:wait_for_zero(20),
        ?assertEqual(false, maps:get(available, Status)),
        ?assertEqual(false, maps:get(verified, Status)),
        ?assertEqual({grpc_error, {<<"14">>, <<"unavailable">>}},
                     vault_calls_rpc:create(ctx:new(), #{})),
        ?assertEqual({503, #{<<"error">> => <<"unavailable">>}, []}, http_create())
    after
        ok = application:set_env(vault_calls, admission_started, false),
        ok = application:set_env(vault_calls, admission_closed, false),
        ok = application:set_env(vault_calls, draining, false)
    end.

close_rejects_new_leases_and_both_creates(_) ->
    {ok, #{closed := true, available := true, verified := true, in_flight := 0}} =
        vault_calls_admission:close(),
    ?assertEqual({error, closed}, vault_calls_admission:acquire()),
    ?assertEqual({grpc_error, {<<"14">>, <<"capacity">>}},
                 vault_calls_rpc:create(ctx:new(), #{})),
    ?assertEqual({503, #{<<"error">> => <<"capacity">>}, "retry-after: 5\r\n"},
                 http_create()).

wait_holds_until_lease_release(_) ->
    {ok, Lease} = vault_calls_admission:acquire(),
    {ok, #{closed := true, in_flight := 1}} = vault_calls_admission:close(),
    Parent = self(),
    _Waiter = spawn(fun() ->
        Parent ! {wait_result, vault_calls_admission:wait_for_zero(1000)}
    end),
    receive
        {wait_result, Early} -> error({wait_returned_early, Early})
    after 30 -> ok
    end,
    ok = vault_calls_admission:release(Lease),
    receive
        {wait_result, {ok, Evidence}} ->
            ?assertEqual(true, maps:get(verified, Evidence)),
            ?assertEqual(true, maps:get(closed, Evidence)),
            ?assertEqual(0, maps:get(in_flight, Evidence))
    after 1000 -> error(wait_timeout)
    end.

wait_timeout_reports_open_lease(_) ->
    {ok, Lease} = vault_calls_admission:acquire(),
    {ok, _} = vault_calls_admission:close(),
    {error, timeout, Evidence} = vault_calls_admission:wait_for_zero(50),
    ?assertEqual(true, maps:get(available, Evidence)),
    ?assertEqual(true, maps:get(closed, Evidence)),
    ?assertEqual(1, maps:get(in_flight, Evidence)),
    ?assertEqual(false, maps:get(verified, Evidence)),
    ?assertEqual(true, maps:get(timed_out, Evidence)),
    ok = vault_calls_admission:release(Lease),
    {ok, Done} = vault_calls_admission:wait_for_zero(1000),
    ?assertEqual(true, maps:get(verified, Done)),
    ?assertEqual(0, maps:get(in_flight, Done)).

owner_down_releases_lease_but_invalidates_proof(_) ->
    Parent = self(),
    _Owner = spawn(fun() ->
        {ok, _Lease} = vault_calls_admission:acquire(),
        Parent ! lease_acquired
    end),
    receive lease_acquired -> ok after 1000 -> error(owner_not_started) end,
    {ok, _} = vault_calls_admission:close(),
    {error, timeout, Evidence} = vault_calls_admission:wait_for_zero(50),
    ?assertEqual(false, maps:get(verified, Evidence)),
    ?assertEqual(0, maps:get(in_flight, Evidence)),
    {ok, #{verified := false, in_flight := 0}} = vault_calls_admission:status().

in_flight_leases_are_bounded(_) ->
    {ok, #{max_in_flight := Max}} = vault_calls_admission:status(),
    Leases = acquire_many(Max + 1, []),
    ?assertEqual(Max, length(Leases)),
    ?assertEqual({error, capacity}, vault_calls_admission:acquire()),
    [ok = vault_calls_admission:release(Lease) || Lease <- Leases],
    {ok, #{in_flight := 0}} = vault_calls_admission:status().

restart_loses_proof_and_rejects_new_leases_test() ->
    Pid = setup(),
    {ok, _Lease} = vault_calls_admission:acquire(),
    ok = gen_server:stop(Pid),
    {ok, Restarted} = vault_calls_admission:start_link(),
    try
        ?assertEqual({error, closed}, vault_calls_admission:acquire()),
        {ok, #{verified := false, trustworthy := false}} = vault_calls_admission:close(),
        {error, timeout, #{verified := false}} = vault_calls_admission:wait_for_zero(20),
        ?assertEqual(true, vault_calls_metrics:draining())
    after cleanup(Restarted) end.

acquire_many(0, Acc) ->
    Acc;
acquire_many(Remaining, Acc) ->
    case vault_calls_admission:acquire() of
        {ok, Lease} -> acquire_many(Remaining - 1, [Lease | Acc]);
        {error, capacity} -> Acc;
        {error, Reason} -> error({unexpected_acquire_error, Reason})
    end.

http_create() ->
    Env = [{request_method, <<"POST">>},
           {script_name, <<"/api/v1/calls">>},
           {http_authorization, "Bearer prototype:alice:phone"}],
    Body = <<"{\"room_id\":\"room-1\",\"command_id\":\"command-1\"}">>,
    vault_calls_http:route(Env, Body).

stop_admission_if_running() ->
    case whereis(vault_calls_admission) of
        undefined -> ok;
        Pid -> ok = gen_server:stop(Pid)
    end.
