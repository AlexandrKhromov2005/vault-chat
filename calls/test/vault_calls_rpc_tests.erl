-module(vault_calls_rpc_tests).

-include_lib("eunit/include/eunit.hrl").

-export([get_room/3, check_membership/2]).

rpc_test_() ->
    {foreach, fun setup/0, fun cleanup/1, [
        fun(Setup) -> fun() -> lifecycle_and_reconciliation(Setup) end end,
        fun(Setup) -> fun() -> identity_cannot_be_forged(Setup) end end,
        fun(Setup) -> fun() -> every_command_checks_dependencies(Setup) end end,
        fun(Setup) -> fun() -> monitor_ends_revoked_or_removed_calls(Setup) end end,
        fun(Setup) -> fun() -> turn_credentials_are_bounded(Setup) end end,
        fun(Setup) -> fun() -> drain_rejects_create(Setup) end end,
        fun(Setup) -> fun() -> e2ee_mode_create_is_rejected_before_admission(Setup) end end,
        fun(Setup) -> fun() -> unknown_or_future_mode_is_rejected_before_admission(Setup) end end,
        fun(Setup) -> fun() -> unsupported_adapter_error_is_failed_precondition(Setup) end end,
        fun(Setup) -> fun() -> malformed_mode_aware_replies_fail_closed(Setup) end end,
        fun(Setup) -> fun() -> plain_mode_aware_reply_creates_call(Setup) end end,
        fun(Setup) -> fun() -> unspecified_mode_aware_reply_creates_call(Setup) end end,
        fun(Setup) -> fun() -> legacy_two_element_reply_creates_call(Setup) end end,
        fun(Setup) -> fun() -> rejected_create_does_not_consume_plain_retry(Setup) end end
    ]}.

setup() ->
    Url = case os:getenv("VAULT_CHAT_TEST_CALLS_DATABASE_URL") of
        false -> error(database_url_required);
        Value -> unicode:characters_to_binary(Value)
    end,
    _ = application:load(vault_calls),
    {ok, Store} = vault_calls_store:start_link(Url),
    ok = vault_calls_store:migrate(Store),
    {ok, Connection} = vault_calls_store:connect(Url),
    [{ok, [], []}, {ok, 1}] = epgsql:squery(Connection,
        "TRUNCATE call_commands, call_signals, call_participants, calls; UPDATE call_capacity SET active_calls = 0"),
    ok = epgsql:close(Connection),
    ok = vault_calls_store:stop(Store),
    [ok = application:set_env(vault_calls, Key, Value) || {Key, Value} <-
        [{database_url, Url}, {ringing_timeout, 60000}, {connecting_timeout, 60000},
         {heartbeat_timeout, 60000}, {max_call_duration, 60000},
         {http_enabled, false}, {auth_available, true}, {chat_available, true},
         {auth_mod, vault_calls_auth_stub}, {chat_mod, vault_calls_chat_stub},
         {rooms, #{<<"room-1">> => [<<"alice">>, <<"bob">>]}}]],
    {ok, _} = application:ensure_all_started(vault_calls),
    ok.

cleanup(_) ->
    ok = application:stop(vault_calls),
    ok = application:unset_env(vault_calls, chat_test_reply),
    ok = application:unset_env(vault_calls, chat_mod),
    ok = application:unload(vault_calls).

lifecycle_and_reconciliation(_) ->
    Created = create(identity(<<"alice">>, <<"phone">>), <<"create-1">>),
    Call = response_call(Created),
    Id = maps:get(call_id, Call),
    ?assertEqual(<<"ringing">>, maps:get(state, Call)),
    ?assertEqual(Call, response_call(create(identity(<<"alice">>, <<"phone">>), <<"create-1">>))),
    Accepted = vault_calls_rpc:accept(ctx:new(), #{
        identity => identity(<<"bob">>, <<"laptop">>), call_id => Id, command_id => <<"accept-1">>}),
    ?assertEqual(<<"connecting">>, maps:get(state, response_call(Accepted))),
    Active = vault_calls_rpc:list_active(ctx:new(), #{identity => identity(<<"bob">>, <<"laptop">>)}),
    {ok, #{calls := Calls}, _} = Active,
    ?assert(lists:any(fun(Item) -> maps:get(call_id, Item) =:= Id end, Calls)),
    Signaled = vault_calls_rpc:signal(ctx:new(), #{
        identity => identity(<<"alice">>, <<"phone">>), call_id => Id,
        kind => <<"offer">>, payload => <<"sdp">>, sender_seq => 1}),
    ?assertMatch({ok, #{state := <<"connecting">>, signal_seq := 1}, _}, Signaled),
    {ok, #{signals := [Signal]}, _} = vault_calls_rpc:signals(ctx:new(), #{
        identity => identity(<<"bob">>, <<"laptop">>), call_id => Id, 'after' => 0}),
    ?assertEqual(#{signal_seq => 1, sender_device => <<"phone">>, sender_seq => 1,
                   kind => <<"offer">>, payload => <<"sdp">>}, Signal),
    {ok, Ended, _} = vault_calls_rpc:hangup(ctx:new(), #{
        identity => identity(<<"bob">>, <<"laptop">>), call_id => Id, command_id => <<"end-1">>}),
    ?assertEqual(<<"ended">>, maps:get(state, maps:get(call, Ended))),
    ?assertMatch({grpc_error, {<<"5">>, <<"not_found">>}},
                 vault_calls_rpc:get(ctx:new(), #{identity => identity(<<"bob">>, <<"laptop">>), call_id => Id})).

identity_cannot_be_forged(_) ->
    ForgedUser = create(#{access_token => <<"prototype:alice:phone">>, user_id => <<"mallory">>, session_id => <<"phone">>}, <<"forged-user">>),
    ForgedSession = create(#{access_token => <<"prototype:alice:phone">>, user_id => <<"alice">>, session_id => <<"other">>}, <<"forged-session">>),
    ?assertEqual({grpc_error, {<<"16">>, <<"unauthorized">>}}, ForgedUser),
    ?assertEqual({grpc_error, {<<"16">>, <<"unauthorized">>}}, ForgedSession),
    ?assertEqual({ok, []}, vault_calls_store:list_active(vault_calls_store)).

every_command_checks_dependencies(_) ->
    {ok, Created, _} = create(identity(<<"alice">>, <<"phone">>), <<"create-1">>),
    Id = maps:get(call_id, maps:get(call, Created)),
    ok = application:set_env(vault_calls, chat_available, false),
    ?assertEqual({grpc_error, {<<"14">>, <<"unavailable">>}}, vault_calls_rpc:heartbeat(ctx:new(), #{
        identity => identity(<<"alice">>, <<"phone">>), call_id => Id, command_id => <<"heartbeat-1">>})),
    ok = application:set_env(vault_calls, chat_available, true),
    ok = application:set_env(vault_calls, auth_available, false),
    ?assertEqual({grpc_error, {<<"14">>, <<"unavailable">>}}, vault_calls_rpc:list_active(ctx:new(), #{
        identity => identity(<<"alice">>, <<"phone">>)})).

turn_credentials_are_bounded(_) ->
    ok = application:set_env(vault_calls, turn_secret, <<"synthetic-turn-secret">>),
    ok = application:set_env(vault_calls, turn_uris, [<<"turn:turn.example.test:3478?transport=udp">>]),
    {ok, Created, _} = create(identity(<<"alice">>, <<"phone">>), <<"create-1">>),
    Id = maps:get(call_id, maps:get(call, Created)),
    Request = #{identity => identity(<<"alice">>, <<"phone">>), call_id => Id},
    ?assertEqual({grpc_error, {<<"9">>, <<"conflict">>}}, vault_calls_rpc:turn(ctx:new(), Request)),
    {ok, _, _} = vault_calls_rpc:accept(ctx:new(), #{
        identity => identity(<<"bob">>, <<"laptop">>), call_id => Id, command_id => <<"accept-1">>}),
    {ok, #{ttl := 600, ice_servers := [Server]}, _} = vault_calls_rpc:turn(ctx:new(), Request),
    ?assertEqual([<<"turn:turn.example.test:3478?transport=udp">>], maps:get(urls, Server)),
    Username = maps:get(username, Server),
    [Expiry, Id, <<"alice">>] = binary:split(Username, <<":">>, [global]),
    ?assert(abs(binary_to_integer(Expiry) - erlang:system_time(second) - 600) =< 2),
    ?assertEqual(base64:encode(crypto:mac(hmac, sha, <<"synthetic-turn-secret">>, Username)),
                 maps:get(credential, Server)),
    {ok, _, _} = vault_calls_rpc:hangup(ctx:new(), #{
        identity => identity(<<"alice">>, <<"phone">>), call_id => Id, command_id => <<"end-1">>}),
    ?assertEqual({grpc_error, {<<"5">>, <<"not_found">>}}, vault_calls_rpc:turn(ctx:new(), Request)).

drain_rejects_create(_) ->
    ok = application:set_env(vault_calls, draining, true),
    ?assertEqual({grpc_error, {<<"14">>, <<"capacity">>}},
        create(identity(<<"alice">>, <<"phone">>), <<"drain-create">>)),
    ?assertEqual({ok, []}, vault_calls_store:list_active(vault_calls_store)).

e2ee_mode_create_is_rejected_before_admission(_) ->
    use_chat_reply({ok, <<"bob">>, 'ROOM_ENCRYPTION_MODE_E2EE_V1'}),
    Result = create(identity(<<"alice">>, <<"phone">>), <<"e2ee-create">>),
    assert_failed_precondition(Result),
    assert_no_admission().

unknown_or_future_mode_is_rejected_before_admission(_) ->
    lists:foreach(fun(Mode) ->
        use_chat_reply({ok, <<"bob">>, Mode}),
        Result = create(identity(<<"alice">>, <<"phone">>), <<"unknown-mode-create">>),
        assert_failed_precondition(Result),
        assert_no_admission()
    end, ['ROOM_ENCRYPTION_MODE_FUTURE', 3]).

unsupported_adapter_error_is_failed_precondition(_) ->
    use_chat_reply({error, unsupported}),
    Result = create(identity(<<"alice">>, <<"phone">>), <<"unsupported-create">>),
    assert_failed_precondition(Result),
    assert_no_admission().

malformed_mode_aware_replies_fail_closed(_) ->
    Replies = [
        {ok, <<"bob">>, <<"ROOM_ENCRYPTION_MODE_PLAIN">>},
        {ok, <<"bob">>, undefined},
        {ok, <<"bob">>, plain},
        {ok, <<"bob">>, 'ROOM_ENCRYPTION_MODE_PLAIN', <<"extra">>},
        {ok, 42, 'ROOM_ENCRYPTION_MODE_PLAIN'}
    ],
    lists:foreach(fun(Reply) ->
        use_chat_reply(Reply),
        Result = create(identity(<<"alice">>, <<"phone">>), <<"malformed-create">>),
        ?assertMatch({grpc_error, {_, _}}, Result),
        assert_no_admission()
    end, Replies).

plain_mode_aware_reply_creates_call(_) ->
    use_chat_reply({ok, <<"bob">>, 'ROOM_ENCRYPTION_MODE_PLAIN'}),
    assert_created(create(identity(<<"alice">>, <<"phone">>), <<"plain-mode-create">>)),
    assert_admitted().

unspecified_mode_aware_reply_creates_call(_) ->
    use_chat_reply({ok, <<"bob">>, 'ROOM_ENCRYPTION_MODE_UNSPECIFIED'}),
    assert_created(create(identity(<<"alice">>, <<"phone">>), <<"unspecified-mode-create">>)),
    assert_admitted().

legacy_two_element_reply_creates_call(_) ->
    use_chat_reply({ok, <<"bob">>}),
    assert_created(create(identity(<<"alice">>, <<"phone">>), <<"legacy-create">>)),
    assert_admitted().

rejected_create_does_not_consume_plain_retry(_) ->
    use_chat_reply({ok, <<"bob">>, 'ROOM_ENCRYPTION_MODE_E2EE_V1'}),
    Rejected = create(identity(<<"alice">>, <<"phone">>), <<"retry-after-reject">>),
    assert_failed_precondition(Rejected),
    assert_no_admission(),
    ok = application:set_env(vault_calls, chat_mod, vault_calls_chat_stub),
    assert_created(create(identity(<<"alice">>, <<"phone">>), <<"retry-after-reject">>)),
    assert_admitted().

monitor_ends_revoked_or_removed_calls(_) ->
    {ok, Monitor} = vault_calls_monitor:start_link(),
    {ok, Created, _} = create(identity(<<"alice">>, <<"phone">>), <<"create-1">>),
    Id = maps:get(call_id, maps:get(call, Created)),
    ok = application:set_env(vault_calls, revoked_sessions, [{<<"alice">>, <<"phone">>}]),
    ok = vault_calls_monitor:check_now(),
    ok = wait_missing(Id, 100),
    ok = application:set_env(vault_calls, revoked_sessions, []),
    {ok, Second, _} = create(identity(<<"alice">>, <<"phone">>), <<"create-2">>),
    SecondId = maps:get(call_id, maps:get(call, Second)),
    ok = application:set_env(vault_calls, rooms, #{}),
    ok = vault_calls_monitor:check_now(),
    ok = wait_missing(SecondId, 100),
    ok = gen_server:stop(Monitor).

wait_missing(Id, Attempts) ->
    case vault_calls_store:get_call(vault_calls_store, Id) of
        {error, not_found} -> ok;
        _ when Attempts =:= 0 -> error(call_still_active);
        _ -> timer:sleep(20), wait_missing(Id, Attempts - 1)
    end.

-spec get_room(binary(), binary(), binary()) -> term().
get_room(_RoomId, _User, _Token) ->
    case application:get_env(vault_calls, chat_test_reply) of
        {ok, Reply} -> Reply;
        undefined -> {error, unavailable}
    end.

-spec check_membership(binary(), binary()) -> ok.
check_membership(_RoomId, _User) -> ok.

use_chat_reply(Reply) ->
    ok = application:set_env(vault_calls, chat_mod, ?MODULE),
    ok = application:set_env(vault_calls, chat_test_reply, Reply).

assert_failed_precondition(Result) ->
    ?assertMatch({grpc_error, {<<"9">>, _}}, Result).

assert_created(Result) ->
    ?assertMatch({ok, #{call := #{state := <<"ringing">>, caller_id := <<"alice">>,
                                  callee_id := <<"bob">>}}, _}, Result).

assert_no_admission() ->
    ?assertEqual(#{calls => 0, participants => 0, commands => 0, active_calls => 0},
                 admission_counts()).

assert_admitted() ->
    ?assertEqual(#{calls => 1, participants => 2, commands => 1, active_calls => 1},
                 admission_counts()).

admission_counts() ->
    {ok, Url} = application:get_env(vault_calls, database_url),
    {ok, Connection} = vault_calls_store:connect(Url),
    try
        {ok, _, [{Calls, Participants, Commands, Active}]} = epgsql:squery(Connection,
            "SELECT (SELECT count(*) FROM calls), (SELECT count(*) FROM call_participants), "
            "(SELECT count(*) FROM call_commands), (SELECT active_calls FROM call_capacity WHERE id = 1)"),
        #{calls => binary_to_integer(Calls), participants => binary_to_integer(Participants),
          commands => binary_to_integer(Commands), active_calls => binary_to_integer(Active)}
    after
        ok = epgsql:close(Connection)
    end.

create(Identity, CommandId) ->
    vault_calls_rpc:create(ctx:new(), #{identity => Identity, room_id => <<"room-1">>, command_id => CommandId}).

identity(User, Session) ->
    #{access_token => <<"prototype:", User/binary, ":", Session/binary>>, user_id => User, session_id => Session}.

response_call({ok, #{call := Call}, _}) -> Call.
