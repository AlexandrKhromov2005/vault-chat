-module(vault_calls_events_tests).

-include_lib("eunit/include/eunit.hrl").

publishes_committed_changes_to_participants_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    {ok, _} = vault_calls_events:start_link(#{publisher => fun(Channel, Payload) ->
        Parent ! {published, Channel, Payload}, ok
    end}),
    ok = vault_calls_events:call_changed(call(ended)),
    ok = vault_calls_events:signal(call(connecting), #{signal_seq => 2, sender_seq => 1,
                                                       kind => offer, payload => <<"sdp">>}),
    ?assertEqual(<<"chat:user:alice">>, channel()),
    ?assertEqual(<<"chat:user:bob">>, channel()),
    ?assertEqual(<<"chat:user:alice">>, channel()),
    ?assertEqual(<<"chat:user:bob">>, channel()),
    {ok, _} = wait_stats(fun(S) -> maps:get(published, S) =:= 4 end),
    ?assertEqual({4, 0, 0}, vault_calls_events:counts()),
    ok = vault_calls_events:stop().

publish_failure_is_not_counted_as_published_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    {ok, _} = vault_calls_events:start_link(#{publisher => fun(Channel, _Payload) ->
        Parent ! {attempted, Channel},
        {error, unavailable}
    end}),
    ok = vault_calls_events:call_changed(call(ended)),
    receive {attempted, <<"chat:user:alice">>} -> ok after 1000 -> error(missing_attempt) end,
    receive {attempted, <<"chat:user:bob">>} -> ok after 1000 -> error(missing_attempt) end,
    {ok, Stats} = wait_stats(fun(S) -> maps:get(failed, S) =:= 2 end),
    ?assertEqual(0, maps:get(published, Stats)),
    ?assertEqual(2, maps:get(failed, Stats)),
    ok = vault_calls_events:stop().

drain_timeout_reports_unfinished_events_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    {ok, _} = vault_calls_events:start_link(#{publisher => fun(_, _) ->
        case get(first_publish) of
            undefined ->
                put(first_publish, true), Parent ! {publisher_blocked, self()},
                receive release -> ok end;
            _ -> Parent ! second_published, ok
        end
    end}),
    ok = vault_calls_events:call_changed(call(ended)),
    Worker = receive {publisher_blocked, WorkerPid} -> WorkerPid after 1000 -> error(publisher_not_started) end,
    {error, timeout, TimedOut} = vault_calls_events:drain(50),
    ?assertEqual(true, maps:get(available, TimedOut)),
    ?assertEqual(true, maps:get(publishing, TimedOut)),
    ?assertEqual(0, maps:get(published, TimedOut)),
    Worker ! release,
    receive second_published -> ok after 1000 -> error(queued_event_lost) end,
    {ok, Final} = wait_stats(fun(S) -> maps:get(published, S) =:= 2 end),
    ?assertEqual(0, maps:get(queued, Final)),
    ?assertEqual(2, maps:get(published, Final)),
    ?assertEqual(0, maps:get(dropped, Final)),
    ok = vault_calls_events:stop().

drain_success_reports_verified_counts_test() ->
    ok = vault_calls_events:stop(),
    {ok, _} = vault_calls_events:start_link(#{publisher => fun(_, _) -> ok end}),
    ok = vault_calls_events:call_changed(call(ended)),
    {ok, Stats} = vault_calls_events:drain(1000),
    ?assertEqual(true, maps:get(available, Stats)),
    ?assertEqual(0, maps:get(queued, Stats)),
    ?assertEqual(false, maps:get(publishing, Stats)),
    ?assertEqual(2, maps:get(published, Stats)),
    ?assertEqual(0, maps:get(failed, Stats)),
    ?assertEqual(0, maps:get(dropped, Stats)),
    ?assertEqual(0, maps:get(failed_during_drain, Stats)),
    ?assertEqual(0, maps:get(dropped_during_drain, Stats)),
    ok = vault_calls_events:stop().

new_call_wakes_callee_without_signaling_content_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    {ok, _} = vault_calls_events:start_link(#{publisher => fun(Channel, Payload) ->
        Parent ! {published, Channel, Payload}, ok
    end}),
    ok = vault_calls_events:call_changed(call(ringing)),
    ?assertEqual(<<"chat:user:alice">>, channel()),
    ?assertEqual(<<"chat:user:bob">>, channel()),
    receive
        {published, <<"push:signal:v1">>, Payload} ->
            ?assertEqual(#{<<"room_id">> => <<"room-1">>, <<"user_ids">> => [<<"bob">>]}, json:decode(Payload))
    after 1000 -> error(missing_push_signal)
    end,
    ok = vault_calls_events:stop().

queue_is_bounded_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    {ok, _} = vault_calls_events:start_link(#{publisher => fun(_, _) ->
        case get(publisher_blocked) of
            undefined ->
                put(publisher_blocked, true),
                Parent ! {publisher_blocked, self()},
                receive release -> ok end;
            _ -> ok
        end
    end}),
    [ok = vault_calls_events:call_changed(call(ended, integer_to_binary(N))) || N <- lists:seq(1, 600)],
    Worker = receive {publisher_blocked, WorkerPid} -> WorkerPid after 1000 -> error(publisher_not_started) end,
    Worker ! release,
    {_Published, Dropped, Queued} = vault_calls_events:counts(),
    ?assert(Dropped > 0),
    ?assert(Queued =< 1024),
    ok = vault_calls_events:stop().

blocked_publisher_backlog_is_bounded_without_blocking_admission_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    Publisher = fun(Channel, _Payload) ->
        Parent ! {attempted, Channel},
        receive release -> ok end
    end,
    {ok, _Pid} = vault_calls_events:start_link(#{publisher => Publisher}),
    try
        ok = vault_calls_events:call_changed(call(ended, <<"seed">>)),
        receive {attempted, _} -> ok after 1000 -> error(publisher_not_started) end,
        [ok = vault_calls_events:call_changed(call(ended, integer_to_binary(N))) || N <- lists:seq(1, 600)],
        {ok, Stats} = vault_calls_events:stats(),
        ?assertEqual(true, maps:get(available, Stats)),
        ?assertEqual(true, maps:get(publishing, Stats)),
        ?assertEqual(false, maps:get(frozen, Stats)),
        ?assert(maps:get(queued, Stats) =< 1024),
        ?assert(maps:get(dropped, Stats) > 0),
        ?assert(maps:get(admission_rejected, Stats) > 0),
        ?assertEqual(0, maps:get(published, Stats)),
        ?assertEqual(0, maps:get(failed, Stats))
    after
        _ = catch vault_calls_events:stop()
    end.

bounded_admission_timeout_is_counted_once_and_late_enqueue_is_rejected_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    Publisher = fun(Channel, _Payload) -> Parent ! {published, Channel}, ok end,
    {ok, Pid} = vault_calls_events:start_link(#{publisher => Publisher}),
    try
        ok = sys:suspend(Pid),
        ok = vault_calls_events:call_changed(call(ended)),
        ok = sys:resume(Pid),
        {ok, Stats} = wait_stats(fun(S) -> maps:get(admission_timeout, S) >= 2 end),
        ?assertEqual(2, maps:get(admission_timeout, Stats)),
        ?assertEqual(2, maps:get(dropped, Stats)),
        ?assertEqual(0, maps:get(queued, Stats)),
        ?assertEqual(0, maps:get(published, Stats)),
        ?assertEqual(0, maps:get(failed, Stats)),
        ?assertEqual(0, maps:get(outstanding, Stats)),
        receive {published, _} -> error(late_event_published) after 50 -> ok end
    after
        _ = catch vault_calls_events:stop()
    end.

suspended_admission_does_not_block_active_call_paths_test() ->
    ok = vault_calls_events:stop(),
    {ok, Pid} = vault_calls_events:start_link(#{publisher => fun(_, _) -> ok end}),
    try
        Active = call(active),
        Signal = #{signal_seq => 7, sender_seq => 3, kind => candidate, payload => <<"ice">>},
        ok = sys:suspend(Pid),
        Started = erlang:monotonic_time(millisecond),
        ok = vault_calls_events:call_changed(Active),
        ok = vault_calls_events:signal(Active, Signal),
        Elapsed = erlang:monotonic_time(millisecond) - Started,
        ?assert(Elapsed < 3000),
        ok = sys:resume(Pid),
        {ok, Stats} = wait_stats(fun(S) -> maps:get(admission_timeout, S) >= 4 end),
        ?assertEqual(4, maps:get(dropped, Stats)),
        ?assertEqual(4, maps:get(admission_timeout, Stats)),
        ?assertEqual(0, maps:get(queued, Stats)),
        ?assertEqual(0, maps:get(published, Stats)),
        ?assertEqual(0, maps:get(failed, Stats)),
        ?assertEqual(0, maps:get(outstanding, Stats))
    after
        _ = catch vault_calls_events:stop()
    end.

missing_producer_loss_is_counted_and_preserved_across_start_test() ->
    ok = vault_calls_events:stop(),
    ok = vault_calls_events:call_changed(call(ended)),
    ?assertEqual({error, unavailable}, vault_calls_events:stats()),
    {ok, _Pid} = vault_calls_events:start_link(#{publisher => fun(_, _) -> ok end}),
    try
        {ok, Stats} = vault_calls_events:stats(),
        ?assertEqual(2, maps:get(dropped, Stats)),
        ?assertEqual(2, maps:get(admission_unavailable, Stats)),
        ?assertEqual(0, maps:get(published, Stats)),
        ?assertEqual(1, maps:get(generation, Stats)),
        ?assertEqual(0, maps:get(restarts, Stats)),
        {error, failed, Failed} = vault_calls_events:drain(100),
        ?assertEqual(2, maps:get(dropped, Failed)),
        ?assertEqual(0, maps:get(dropped_during_drain, Failed)),
        ?assertEqual(true, maps:get(frozen, Failed))
    after
        _ = catch vault_calls_events:stop()
    end.

frozen_drain_rejects_late_admission_and_fails_closed_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    Publisher = fun(_, _) ->
        case get(blocked) of
            undefined ->
                put(blocked, true),
                Parent ! {publisher_blocked, self()},
                receive release -> ok end;
            _ -> ok
        end
    end,
    {ok, _Pid} = vault_calls_events:start_link(#{publisher => Publisher}),
    try
        ok = vault_calls_events:call_changed(call(ended)),
        Worker = receive {publisher_blocked, WorkerPid} -> WorkerPid after 1000 -> error(publisher_not_started) end,
        _Drainer = spawn(fun() -> Parent ! {drain_result, vault_calls_events:drain(1000)} end),
        ok = wait_until(fun() ->
            case vault_calls_events:stats() of
                {ok, Stats} -> maps:get(frozen, Stats) =:= true;
                _ -> false
            end
        end),
        ok = vault_calls_events:call_changed(call(ended)),
        Worker ! release,
        receive
            {drain_result, {error, failed, Stats}} ->
                ?assertEqual(true, maps:get(frozen, Stats)),
                ?assertEqual(2, maps:get(admission_rejected, Stats)),
                ?assert(maps:get(dropped_during_drain, Stats) >= 2),
                ?assertEqual(2, maps:get(published, Stats)),
                ?assertEqual(0, maps:get(queued, Stats))
        after 2000 -> error(drain_did_not_fail_closed)
        end
    after
        _ = catch vault_calls_events:stop()
    end.

restart_identity_and_lost_outstanding_are_accounted_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    Publisher = fun(_, _) ->
        Parent ! publisher_blocked,
        receive release -> ok end
    end,
    {ok, Pid} = vault_calls_events:start_link(#{publisher => Publisher}),
    ok = vault_calls_events:call_changed(call(ended)),
    receive publisher_blocked -> ok after 1000 -> error(publisher_not_started) end,
    unlink(Pid),
    Monitor = monitor(process, Pid),
    exit(Pid, kill),
    receive {'DOWN', Monitor, process, Pid, _} -> ok after 1000 -> error(not_killed) end,
    {ok, _Restarted} = vault_calls_events:start_link(#{publisher => fun(_, _) -> ok end}),
    try
        {ok, Stats} = vault_calls_events:stats(),
        ?assertEqual(2, maps:get(generation, Stats)),
        ?assertEqual(1, maps:get(restarts, Stats)),
        ?assertEqual(2, maps:get(restart_lost, Stats)),
        ?assertEqual(2, maps:get(dropped, Stats)),
        ?assertEqual(0, maps:get(published, Stats)),
        ?assertEqual(0, maps:get(queued, Stats)),
        ?assertEqual(0, maps:get(outstanding, Stats)),
        {error, failed, Failed} = vault_calls_events:drain(100),
        ?assertEqual(2, maps:get(restart_lost, Failed))
    after
        _ = catch vault_calls_events:stop()
    end.

graceful_drain_freezes_and_closes_admission_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    Publisher = fun(Channel, _Payload) -> Parent ! {published, Channel}, ok end,
    {ok, _Pid} = vault_calls_events:start_link(#{publisher => Publisher}),
    try
        ok = vault_calls_events:call_changed(call(ended)),
        {ok, Stats} = vault_calls_events:drain(1000),
        ?assertEqual(true, maps:get(frozen, Stats)),
        ?assertEqual(2, maps:get(published, Stats)),
        ?assertEqual(0, maps:get(failed, Stats)),
        ?assertEqual(0, maps:get(dropped, Stats)),
        ?assertEqual(0, maps:get(queued, Stats)),
        ?assertEqual(0, maps:get(outstanding, Stats)),
        ok = vault_calls_events:call_changed(call(ended)),
        {ok, After} = vault_calls_events:stats(),
        ?assertEqual(true, maps:get(frozen, After)),
        ?assertEqual(2, maps:get(dropped, After)),
        ?assertEqual(2, maps:get(admission_rejected, After)),
        ?assertEqual(0, maps:get(queued, After)),
        ?assertEqual(2, maps:get(published, After))
    after
        _ = catch vault_calls_events:stop()
    end.

redis_publish_failure_fails_closed_drain_test() ->
    ok = vault_calls_events:stop(),
    Parent = self(),
    Publisher = fun(Channel, _Payload) ->
        Parent ! {attempted, Channel},
        {error, unavailable}
    end,
    {ok, _Pid} = vault_calls_events:start_link(#{publisher => Publisher}),
    try
        ok = vault_calls_events:call_changed(call(ended)),
        receive {attempted, <<"chat:user:alice">>} -> ok after 1000 -> error(missing_attempt) end,
        receive {attempted, <<"chat:user:bob">>} -> ok after 1000 -> error(missing_attempt) end,
        {error, failed, Stats} = vault_calls_events:drain(1000),
        ?assertEqual(0, maps:get(published, Stats)),
        ?assertEqual(2, maps:get(failed, Stats)),
        ?assert(maps:get(failed_during_drain, Stats) =:= 0 orelse
                maps:get(failed_during_drain, Stats) =:= 2),
        ?assertEqual(0, maps:get(queued, Stats)),
        ?assertEqual(0, maps:get(outstanding, Stats))
    after
        _ = catch vault_calls_events:stop()
    end.

redis_worker_owns_socket_and_reconnects_without_replay_test() ->
    ok = vault_calls_events:stop(),
    OldEndpoint = application:get_env(vault_calls, redis_endpoint),
    OldPassword = application:get_env(vault_calls, redis_password),
    {ok, Listen} = gen_tcp:listen(0, [binary, {packet, line}, {active, false},
                                     {ip, {127,0,0,1}}, {reuseaddr,true}]),
    {ok, {{127,0,0,1}, Port}} = inet:sockname(Listen),
    ok = application:set_env(vault_calls, redis_endpoint, {{127,0,0,1}, Port}),
    ok = application:set_env(vault_calls, redis_password, "synthetic-test-secret"),
    Parent = self(),
    {Server, Mon} = spawn_monitor(fun() ->
        {ok, S1} = gen_tcp:accept(Listen, 3000),
        ok = fixture_auth(S1),
        [<<"PUBLISH">>, <<"chat:user:alice">>, _] = fixture_resp(S1),
        ok = gen_tcp:send(S1, <<":">>),
        timer:sleep(20),
        ok = gen_tcp:send(S1, <<"1\r\n">>),
        [<<"PUBLISH">>, <<"chat:user:bob">>, _] = fixture_resp(S1),
        %% The broker may have processed this event, but its reply is lost.
        %% Closing must count failure, never replay the ambiguous event.
        ok = gen_tcp:close(S1),
        Parent ! first_connection_closed,
        {ok, S2} = gen_tcp:accept(Listen, 3000),
        ok = fixture_auth(S2),
        [<<"PUBLISH">>, <<"chat:user:alice">>, _] = fixture_resp(S2),
        ok = gen_tcp:send(S2, <<":0\r\n">>),
        [<<"PUBLISH">>, <<"chat:user:bob">>, _] = fixture_resp(S2),
        ok = gen_tcp:send(S2, <<":1\r\n">>),
        Parent ! second_connection_complete,
        %% No unrequested reconnect/replay; the owning worker closes at stop.
        {error, closed} = gen_tcp:recv(S2, 0, 3000)
    end),
    try
        {ok, _} = vault_calls_events:start_link(),
        ok = vault_calls_events:call_changed(call(ended, <<"first">>)),
        receive first_connection_closed -> ok after 3000 -> error(first_connection_not_closed) end,
        {ok, _} = wait_stats(fun(S) -> maps:get(published, S) =:= 1 andalso maps:get(failed, S) =:= 1 end),
        ok = vault_calls_events:call_changed(call(ended, <<"second">>)),
        receive second_connection_complete -> ok after 3000 -> error(second_connection_not_complete) end,
        {ok, Final} = wait_stats(fun(S) -> maps:get(published, S) =:= 3 end),
        ?assertEqual(1, maps:get(failed, Final)),
        ?assertEqual(0, maps:get(outstanding, Final)),
        ?assertMatch({error, failed, _}, vault_calls_events:drain(1000)),
        ok = vault_calls_events:stop(),
        receive {'DOWN', Mon, process, Server, normal} -> ok after 3000 -> error(worker_socket_not_closed) end
    after
        _ = catch vault_calls_events:stop(),
        _ = gen_tcp:close(Listen),
        _ = catch exit(Server, kill),
        restore_env(redis_endpoint, OldEndpoint),
        restore_env(redis_password, OldPassword)
    end.

fixture_auth(Socket) ->
    [<<"AUTH">>, <<"synthetic-test-secret">>] = fixture_resp(Socket),
    ok = gen_tcp:send(Socket, <<"+OK\r\n">>).

fixture_resp(Socket) ->
    {ok, <<$*, Size/binary>>} = gen_tcp:recv(Socket, 0, 2000),
    N = binary_to_integer(binary:part(Size, 0, byte_size(Size)-2)),
    [fixture_resp_bulk(Socket) || _ <- lists:seq(1, N)].

fixture_resp_bulk(Socket) ->
    {ok, <<$$, Size/binary>>} = gen_tcp:recv(Socket, 0, 2000),
    N = binary_to_integer(binary:part(Size, 0, byte_size(Size)-2)),
    {ok, Frame} = gen_tcp:recv(Socket, 0, 2000),
    <<Content:N/binary, "\r\n">> = Frame,
    Content.

restore_env(Name, undefined) -> application:unset_env(vault_calls, Name);
restore_env(Name, {ok, Value}) -> application:set_env(vault_calls, Name, Value).

wait_stats(Predicate) ->
    wait_stats(Predicate, erlang:monotonic_time(millisecond) + 2000).

wait_stats(Predicate, Deadline) ->
    case vault_calls_events:stats() of
        {ok, Stats} ->
            case Predicate(Stats) of
                true -> {ok, Stats};
                false ->
                    case erlang:monotonic_time(millisecond) >= Deadline of
                        true -> error({stats_timeout, Stats});
                        false -> timer:sleep(5), wait_stats(Predicate, Deadline)
                    end
            end;
        Error ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true -> error({stats_timeout, Error});
                false -> timer:sleep(5), wait_stats(Predicate, Deadline)
            end
    end.

wait_until(Predicate) ->
    wait_until(Predicate, erlang:monotonic_time(millisecond) + 2000).

wait_until(Predicate, Deadline) ->
    case Predicate() of
        true -> ok;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true -> error(wait_timeout);
                false -> timer:sleep(5), wait_until(Predicate, Deadline)
            end
    end.

call(State) -> call(State, <<"call-1">>).
call(State, Id) ->
    #{id => Id, room_id => <<"room-1">>, state => State, state_version => 2,
      caller => <<"alice">>, callee => <<"bob">>}.

channel() ->
    receive {published, Channel, _Payload} -> Channel
    after 1000 -> error(missing_publication)
    end.
