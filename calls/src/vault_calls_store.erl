-module(vault_calls_store).
-moduledoc "PostgreSQL storage and admission for the Calls prototype.".
-behaviour(gen_server).

-include_lib("epgsql/include/epgsql.hrl").

-export([start_link/0, start_link/1, stop/1, connect/1, migrate/1, create_call/2]).
-export([get_call/2, list_active/1, list_active/2, signals_after/2, signals_after/3, append_signal/4, persist/4, replay/2, replay_signal/6]).
-export([purge_expired/1]).
-ifdef(TEST).
-export([provision_preprovisioned_runtime/4, connection_options/1]).
-endif.
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-define(RUNTIME_DATABASE, <<"calls_db">>).
-define(RUNTIME_OWNER, <<"calls">>).
-define(RUNTIME_ROLE, <<"calls_app">>).
-define(DB_SSL_QUERY, <<"sslmode=verify-full&sslrootcert=/etc/vault-db-ca/ca.crt">>).
-define(DB_CA_FILE, "/etc/vault-db-ca/ca.crt").

-type create_args() :: #{id := binary(), room_id := binary(), caller := binary(),
                         caller_device := binary(), callee := binary(), command_id := binary(),
                         fingerprint := binary()}.
-type command_meta() :: #{device := binary(), command_id := binary(), fingerprint := binary()}.
-type create_reply() :: {ok, map()} | {error, busy | capacity | command_id_reused | badarg | unavailable}.
-type persist_reply() :: {ok, atom()} | {replay, atom()} |
                       {error, not_found | conflict | command_id_reused | badarg | unavailable}.
-export_type([create_args/0, create_reply/0, command_meta/0]).

-spec start_link() -> gen_server:start_ret().
start_link() ->
    {ok, Url} = application:get_env(vault_calls, database_url),
    gen_server:start_link({local, ?MODULE}, ?MODULE, Url, []).

-spec start_link(binary()) -> gen_server:start_ret().
start_link(Url) ->
    gen_server:start_link(?MODULE, Url, []).

-spec stop(gen_server:server_ref()) -> ok.
stop(Store) ->
    gen_server:stop(Store).

-spec migrate(gen_server:server_ref()) -> ok | {error, unavailable}.
migrate(Store) ->
    request(Store, migrate, 15000).

-spec create_call(gen_server:server_ref(), create_args()) -> create_reply().
create_call(Store, Args) ->
    request(Store, {create_call, Args}, 2500).

-spec get_call(gen_server:server_ref(), binary()) -> {ok, map()} | {error, not_found | unavailable}.
get_call(Store, Id) ->
    request(Store, {get_call, Id}, 2500).

-spec list_active(gen_server:server_ref()) -> {ok, [binary()]} | {error, unavailable}.
list_active(Store) ->
    list_active(Store, 2500).

-spec list_active(gen_server:server_ref(), non_neg_integer()) -> {ok, [binary()]} | {error, unavailable}.
list_active(Store, Timeout) when is_integer(Timeout), Timeout >= 0 ->
    request(Store, list_active, Timeout).

-spec purge_expired(gen_server:server_ref()) -> ok | {error, unavailable}.
purge_expired(Store) ->
    request(Store, purge_expired, 2500).

-spec signals_after(gen_server:server_ref(), binary()) -> {ok, [map()]} | {error, badarg | unavailable}.
signals_after(Store, Id) ->
    signals_after(Store, Id, 0).

-spec signals_after(gen_server:server_ref(), binary(), non_neg_integer()) ->
    {ok, [map()]} | {error, badarg | unavailable}.
signals_after(Store, Id, After) ->
    request(Store, {signals_after, Id, After}, 2500).

-spec append_signal(gen_server:server_ref(), binary(), {atom(), non_neg_integer()}, map()) ->
    {ok, atom(), pos_integer()} | {replay, atom(), pos_integer()} |
    {error, not_found | conflict | seq_reused | signal_limit | signal_rate_limited | candidate_limit | badarg | unavailable}.
append_signal(Store, Id, Expected, Next) ->
    request(Store, {append_signal, Id, Expected, Next}, 2500).

-spec replay_signal(gen_server:server_ref(), binary(), binary(), pos_integer(), atom(), binary()) ->
    {ok, atom(), pos_integer()} | {error, not_found | seq_reused | badarg | unavailable}.
replay_signal(Store, Id, Device, SenderSeq, Kind, Payload) ->
    request(Store, {replay_signal, Id, Device, SenderSeq, Kind, Payload}, 2500).

-spec persist(gen_server:server_ref(), binary(), {atom(), non_neg_integer()}, map()) -> persist_reply().
persist(Store, Id, Expected, Next) ->
    request(Store, {persist, Id, Expected, Next}, 2500).

-spec replay(gen_server:server_ref(), command_meta()) ->
    {ok, atom()} | {error, not_found | command_id_reused | badarg | unavailable}.
replay(Store, Meta) ->
    request(Store, {replay, Meta}, 2500).

-spec connect(binary()) -> {ok, epgsql:connection()} | {error, badarg | unavailable}.
connect(Url) ->
    case connection_options(Url) of
        {ok, Options} ->
            ConnectionResult = try epgsql:connect(Options) catch _:_ -> {error, unavailable} end,
            case ConnectionResult of
                {ok, Connection} ->
                    case epgsql:squery(Connection, "SET statement_timeout = 2000; SET lock_timeout = 1500") of
                        [{ok, [], []}, {ok, [], []}] -> {ok, Connection};
                        _ -> close(Connection), {error, unavailable}
                    end;
                {error, _} -> {error, unavailable}
            end;
        error -> {error, badarg}
    end.

-spec init(binary()) -> {ok, epgsql:connection()} | {stop, badarg | unavailable}.
init(Url) ->
    case connect(Url) of
        {ok, Connection} -> {ok, Connection};
        {error, Reason} -> {stop, Reason}
    end.

-spec handle_call(term(), gen_server:from(), epgsql:connection()) ->
    {reply, term(), epgsql:connection()}.
handle_call(migrate, _From, Connection) ->
    {reply, migrate_database(Connection), Connection};
handle_call({create_call, Args}, _From, Connection) ->
    {reply, safe(fun() -> create(Connection, Args) end), Connection};
handle_call({get_call, Id}, _From, Connection) ->
    {reply, safe(fun() -> get(Connection, Id) end), Connection};
handle_call(list_active, _From, Connection) ->
    {reply, safe(fun() -> active(Connection) end), Connection};
handle_call(purge_expired, _From, Connection) ->
    {reply, safe(fun() -> purge(Connection) end), Connection};
handle_call({persist, Id, Expected, Next}, _From, Connection) ->
    {reply, safe(fun() -> save(Connection, Id, Expected, Next) end), Connection};
handle_call({append_signal, Id, Expected, Next}, _From, Connection) ->
    {reply, safe(fun() -> append(Connection, Id, Expected, Next) end), Connection};
handle_call({signals_after, Id, After}, _From, Connection) ->
    {reply, safe(fun() -> signal_page(Connection, Id, After) end), Connection};
handle_call({replay_signal, Id, Device, SenderSeq, Kind, Payload}, _From, Connection) ->
    {reply, safe(fun() -> saved_signal(Connection, Id, Device, SenderSeq, Kind, Payload) end), Connection};
handle_call({replay, Meta}, _From, Connection) ->
    {reply, safe(fun() -> replay_saved(Connection, Meta) end), Connection};
handle_call(_Request, _From, Connection) ->
    {reply, {error, badarg}, Connection}.

-spec handle_cast(term(), epgsql:connection()) -> {noreply, epgsql:connection()}.
handle_cast(_Request, Connection) ->
    {noreply, Connection}.

-spec handle_info(term(), epgsql:connection()) -> {noreply, epgsql:connection()}.
handle_info(_Message, Connection) ->
    {noreply, Connection}.

-spec terminate(term(), epgsql:connection()) -> ok.
terminate(_Reason, Connection) ->
    close(Connection).

-spec replay_saved(epgsql:connection(), term()) ->
    {ok, atom()} | {error, not_found | command_id_reused | badarg | unavailable}.
replay_saved(Connection, #{device := Device, command_id := CommandId, fingerprint := Fingerprint})
  when is_binary(Device), byte_size(Device) > 0, byte_size(Device) =< 256,
       is_binary(CommandId), byte_size(CommandId) > 0, byte_size(CommandId) =< 128,
       is_binary(Fingerprint), byte_size(Fingerprint) =:= 32 ->
    case query(Connection, "SELECT fingerprint, response FROM call_commands WHERE device = $1 AND command_id = $2",
               [Device, CommandId]) of
        {ok, _, [{Fingerprint, Response}]} ->
            #{<<"state">> := State} = json:decode(Response),
            {ok, state_from_binary(State)};
        {ok, _, [{_, _}]} -> {error, command_id_reused};
        {ok, _, []} -> {error, not_found}
    end;
replay_saved(_Connection, _Meta) ->
    {error, badarg}.

-spec create(epgsql:connection(), term()) -> create_reply().
create(Connection, #{id := Id, room_id := Room, caller := Caller, caller_device := Device,
                     callee := Callee, command_id := CommandId, fingerprint := Fingerprint})
  when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 128,
       is_binary(Room), byte_size(Room) > 0, byte_size(Room) =< 128,
       is_binary(Caller), byte_size(Caller) > 0, byte_size(Caller) =< 256,
       is_binary(Device), byte_size(Device) > 0, byte_size(Device) =< 256,
       is_binary(Callee), byte_size(Callee) > 0, byte_size(Callee) =< 256,
       Caller =/= Callee, is_binary(CommandId), byte_size(CommandId) > 0,
       byte_size(CommandId) =< 128, is_binary(Fingerprint), byte_size(Fingerprint) =:= 32 ->
    Args = {Id, Room, Caller, Device, Callee, CommandId, Fingerprint},
    case epgsql:with_transaction(Connection, fun(C) -> create_transaction(C, Args) end,
                                 #{ensure_committed => true, reraise => false}) of
        {rollback, {abort, Reason}} -> {error, Reason};
        {rollback, _} -> {error, unavailable};
        Reply -> Reply
    end;
create(_Connection, _Args) ->
    {error, badarg}.


-spec safe(fun(() -> term())) -> term().
safe(Fun) ->
    try Fun() of
        Result -> Result
    catch
        _:_ -> {error, unavailable}
    end.

-spec get(epgsql:connection(), binary()) -> {ok, map()} | {error, not_found | badarg}.
get(Connection, Id) when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 128 ->
    case query(Connection,
        "SELECT id, room_id, state, state_version, caller_id, caller_device, callee_id, "
        "coalesce(callee_device, ''), connected_caller, connected_callee, offered, coalesce(pending_offer, ''), "
        "floor(extract(epoch from state_entered_at) * 1000)::bigint, "
        "coalesce(floor(extract(epoch from caller_heartbeat_at) * 1000)::bigint, 0), "
        "coalesce(floor(extract(epoch from callee_heartbeat_at) * 1000)::bigint, 0) "
        "FROM calls WHERE id = $1 AND state <> 'ended'", [Id]) of
        {ok, _, [{Id, Room, State, Version, Caller, Device, Callee, CalleeDevice,
                  ConnectedCaller, ConnectedCallee, Offered, Pending, Entered, CallerHeartbeat, CalleeHeartbeat}]} ->
            {ok, #{id => Id, room_id => Room, state => state_from_binary(State), state_version => Version,
                   caller => Caller, caller_device => Device, callee => Callee,
                   callee_device => optional_binary(CalleeDevice),
                   connected => connected_roles(ConnectedCaller, ConnectedCallee), offered => Offered,
                   pending_offer => optional_role(Pending), state_entered_at => Entered,
                   caller_heartbeat_at => CallerHeartbeat, callee_heartbeat_at => CalleeHeartbeat}};
        {ok, _, []} -> {error, not_found}
    end;
get(_Connection, _Id) ->
    {error, badarg}.

-spec active(epgsql:connection()) -> {ok, [binary()]}.
active(Connection) ->
    {ok, _, Rows} = query(Connection,
        "SELECT id FROM calls WHERE state <> 'ended' ORDER BY created_at LIMIT 200", []),
    {ok, [Id || {Id} <- Rows]}.

-spec purge(epgsql:connection()) -> ok.
purge(Connection) ->
    {ok, _} = query(Connection, "DELETE FROM call_commands WHERE created_at < clock_timestamp() - interval '24 hours'", []),
    {ok, _} = query(Connection,
        "DELETE FROM call_signals WHERE call_id IN "
        "(SELECT id FROM calls WHERE state = 'ended' AND ended_at < clock_timestamp() - interval '1 hour')", []),
    ok.

-spec save(epgsql:connection(), binary(), {atom(), non_neg_integer()}, map()) -> persist_reply().
save(Connection, Id, {ExpectedState, ExpectedVersion},
     #{command := #{device := Device, command_id := CommandId, fingerprint := Fingerprint},
       state := NextState, state_version := NextVersion, callee_device := _,
       connected := Connected, offered := Offered, pending_offer := Pending,
       state_entered_at := Entered, caller_heartbeat_at := CallerHeartbeat,
       callee_heartbeat_at := CalleeHeartbeat} = Next)
  when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 128,
       is_atom(ExpectedState), is_integer(ExpectedVersion), ExpectedVersion >= 0,
       is_atom(NextState), is_integer(NextVersion), NextVersion >= ExpectedVersion,
       is_binary(Device), byte_size(Device) > 0, byte_size(Device) =< 256,
       is_binary(CommandId), byte_size(CommandId) > 0, byte_size(CommandId) =< 128,
       is_binary(Fingerprint), byte_size(Fingerprint) =:= 32,
       is_list(Connected), is_boolean(Offered), is_atom(Pending),
       is_integer(Entered), Entered > 0, is_integer(CallerHeartbeat), is_integer(CalleeHeartbeat) ->
    Args = {Id, ExpectedState, ExpectedVersion, Device, CommandId, Fingerprint, Next},
    case epgsql:with_transaction(Connection, fun(C) -> save_transaction(C, Args) end,
                                 #{ensure_committed => true, reraise => false}) of
        {rollback, {abort, Reason}} -> {error, Reason};
        {rollback, _} -> {error, unavailable};
        Reply -> Reply
    end;
save(_Connection, _Id, _Expected, _Next) ->
    {error, badarg}.

-spec save_transaction(epgsql:connection(), tuple()) -> {ok, atom()} | {replay, atom()} | {error, not_found | conflict}.
save_transaction(Connection, {Id, ExpectedState, ExpectedVersion, Device, CommandId, Fingerprint, Next}) ->
    [_, Replay, Call] = batch(Connection, [
        {"SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))", [Device, CommandId]},
        {"SELECT fingerprint, response FROM call_commands WHERE device = $1 AND command_id = $2", [Device, CommandId]},
        {"SELECT state, state_version FROM calls WHERE id = $1 FOR UPDATE", [Id]}]),
    case Replay of
        {ok, [{Fingerprint, Response}]} ->
            #{<<"state">> := State} = json:decode(Response),
            {replay, state_from_binary(State)};
        {ok, [{_, _}]} -> abort(command_id_reused);
        {ok, []} ->
            case Call of
                {ok, [{State, Version}]} ->
                    case {state_from_binary(State), Version} of
                        {ExpectedState, ExpectedVersion} ->
                            persist_row(Connection, Id, ExpectedState, ExpectedVersion,
                                        Device, CommandId, Fingerprint, Next);
                        _ -> {error, conflict}
                    end;
                {ok, _, []} -> {error, not_found}
            end
    end.

-spec saved_signal(epgsql:connection(), binary(), binary(), pos_integer(), atom(), binary()) ->
    {ok, atom(), pos_integer()} | {error, not_found | seq_reused | badarg}.
saved_signal(Connection, Id, Device, SenderSeq, Kind, Payload)
  when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 128,
       is_binary(Device), byte_size(Device) > 0, byte_size(Device) =< 256,
       is_integer(SenderSeq), SenderSeq > 0, is_atom(Kind), is_binary(Payload) ->
    case valid_payload(Kind, Payload) of
        false -> {error, badarg};
        true ->
            KindBinary = signal_kind(Kind),
            case query(Connection,
                "SELECT s.kind, s.payload, s.signal_seq, c.state FROM call_signals s "
                "JOIN calls c ON c.id = s.call_id WHERE s.call_id = $1 AND s.sender_device = $2 AND s.sender_seq = $3",
                [Id, Device, SenderSeq]) of
                {ok, _, [{KindBinary, Payload, SignalSeq, State}]} -> {ok, state_from_binary(State), SignalSeq};
                {ok, _, [{_, _, _, _}]} -> {error, seq_reused};
                {ok, _, []} -> {error, not_found}
            end
    end;
saved_signal(_Connection, _Id, _Device, _SenderSeq, _Kind, _Payload) ->
    {error, badarg}.

-spec append(epgsql:connection(), binary(), {atom(), non_neg_integer()}, map()) ->
    {ok, atom(), pos_integer()} | {replay, atom(), pos_integer()} |
    {error, not_found | conflict | seq_reused | signal_limit | signal_rate_limited | candidate_limit | badarg}.
append(Connection, Id, {ExpectedState, ExpectedVersion}, Next)
  when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 128,
       is_atom(ExpectedState), is_integer(ExpectedVersion), ExpectedVersion >= 0, is_map(Next) ->
    case valid_signal_next(Next) of
        true ->
            Args = {Id, ExpectedState, ExpectedVersion, Next},
            case epgsql:with_transaction(Connection, fun(C) -> append_transaction(C, Args) end,
                                         #{ensure_committed => true, reraise => false}) of
                {rollback, {abort, Reason}} -> {error, Reason};
                {rollback, _} -> {error, unavailable};
                Reply -> Reply
            end;
        false -> {error, badarg}
    end;
append(_Connection, _Id, _Expected, _Next) ->
    {error, badarg}.

-spec append_transaction(epgsql:connection(), tuple()) ->
    {ok, atom(), pos_integer()} | {replay, atom(), pos_integer()} | {error, not_found | conflict | seq_reused}.
append_transaction(Connection, {Id, ExpectedState, ExpectedVersion,
                                #{signal := #{sender_device := Device, sender_seq := SenderSeq,
                                              kind := Kind, payload := Payload}} = Next}) ->
    KindBinary = signal_kind(Kind),
    case query(Connection, "SELECT state, state_version FROM calls WHERE id = $1 FOR UPDATE", [Id]) of
        {ok, _, []} -> {error, not_found};
        {ok, _, [{State, Version}]} ->
            case query(Connection,
                "SELECT kind, payload, signal_seq FROM call_signals "
                "WHERE call_id = $1 AND sender_device = $2 AND sender_seq = $3", [Id, Device, SenderSeq]) of
                {ok, _, [{ExistingKind, ExistingPayload, ExistingSeq}]} ->
                    case {ExistingKind, ExistingPayload} of
                        {KindBinary, Payload} -> {replay, state_from_binary(State), ExistingSeq};
                        _ -> {error, seq_reused}
                    end;
                {ok, _, []} ->
                    case {state_from_binary(State), Version} of
                        {ExpectedState, ExpectedVersion} ->
                            append_new_signal(Connection, Id, ExpectedState, ExpectedVersion, Next);
                        _ -> {error, conflict}
                    end
            end
    end.

-spec append_new_signal(epgsql:connection(), binary(), atom(), non_neg_integer(), map()) ->
    {ok, atom(), pos_integer()}.
append_new_signal(Connection, Id, ExpectedState, ExpectedVersion,
                  #{signal := #{sender_device := Device, sender_seq := SenderSeq,
                                kind := Kind, payload := Payload}} = Next) ->
    {ok, _, [{Count}]} = query(Connection, "SELECT count(*) FROM call_signals WHERE call_id = $1", [Id]),
    Count < 200 orelse abort(signal_limit),
    check_signal_rate(Connection, Id, Device),
    check_candidate_budget(Connection, Id, Device, Kind),
    NextState = maps:get(state, Next),
    _ = update_signal_row(Connection, Id, ExpectedState, ExpectedVersion, Next),
    {ok, _, [{SignalSeq}]} = query(Connection,
        "SELECT coalesce(max(signal_seq), 0) + 1 FROM call_signals WHERE call_id = $1", [Id]),
    {ok, 1} = query(Connection,
        "INSERT INTO call_signals (call_id, sender_device, sender_seq, signal_seq, kind, payload) "
        "VALUES ($1, $2, $3, $4, $5, $6)",
        [Id, Device, SenderSeq, SignalSeq, signal_kind(Kind), Payload]),
    {ok, NextState, SignalSeq}.

-spec update_signal_row(epgsql:connection(), binary(), atom(), non_neg_integer(), map()) -> binary().
update_signal_row(Connection, Id, ExpectedState, ExpectedVersion,
                  #{state := NextState, state_version := NextVersion, callee_device := CalleeDevice,
                    connected := Connected, offered := Offered, pending_offer := Pending,
                    state_entered_at := Entered, caller_heartbeat_at := CallerHeartbeat,
                    callee_heartbeat_at := CalleeHeartbeat}) ->
    NextStateBinary = atom_to_binary(NextState),
    {ok, 1} = query(Connection,
        "UPDATE calls SET state = $2, state_version = $3, callee_device = $4, "
        "connected_caller = $5, connected_callee = $6, offered = $7, pending_offer = $8, "
        "state_entered_at = to_timestamp($9 / 1000.0), "
        "caller_heartbeat_at = case when $10::bigint = 0 then null else to_timestamp($10 / 1000.0) end, "
        "callee_heartbeat_at = case when $11::bigint = 0 then null else to_timestamp($11 / 1000.0) end, "
        "ended_at = null WHERE id = $1 AND state = $12 AND state_version = $13",
        [Id, NextStateBinary, NextVersion, CalleeDevice, lists:member(caller, Connected),
         lists:member(callee, Connected), Offered, nullable_role(Pending), Entered, CallerHeartbeat, CalleeHeartbeat,
         atom_to_binary(ExpectedState), ExpectedVersion]),
    NextStateBinary.

-spec check_signal_rate(epgsql:connection(), binary(), binary()) -> ok.
check_signal_rate(Connection, Id, Device) ->
    {ok, _, [{Count}]} = query(Connection,
        "SELECT count(*) FROM call_signals WHERE call_id = $1 AND sender_device = $2 "
        "AND created_at > clock_timestamp() - interval '1 second'", [Id, Device]),
    Count < 20 orelse abort(signal_rate_limited),
    ok.

-spec check_candidate_budget(epgsql:connection(), binary(), binary(), atom()) -> ok.
check_candidate_budget(Connection, Id, Device, candidate) ->
    {ok, _, [{Count}]} = query(Connection,
        "SELECT count(*) FROM call_signals WHERE call_id = $1 AND sender_device = $2 AND kind = 'candidate'",
        [Id, Device]),
    Count < 32 orelse abort(candidate_limit),
    ok;
check_candidate_budget(_Connection, _Id, _Device, _Kind) ->
    ok.

-spec valid_signal_next(map()) -> boolean().
valid_signal_next(#{state := NextState, state_version := NextVersion, callee_device := CalleeDevice,
                    connected := Connected, offered := Offered, pending_offer := Pending,
                    state_entered_at := Entered, caller_heartbeat_at := CallerHeartbeat,
                    callee_heartbeat_at := CalleeHeartbeat,
                    signal := #{sender_device := Device, sender_seq := SenderSeq, kind := Kind, payload := Payload}}) ->
    lists:member(NextState, [ringing, connecting, active]) andalso is_integer(NextVersion) andalso NextVersion >= 0 andalso
    (is_binary(CalleeDevice) orelse CalleeDevice =:= undefined) andalso is_list(Connected) andalso
    is_boolean(Offered) andalso lists:member(Pending, [none, caller, callee]) andalso
    is_integer(Entered) andalso Entered > 0 andalso is_integer(CallerHeartbeat) andalso CallerHeartbeat >= 0 andalso
    is_integer(CalleeHeartbeat) andalso CalleeHeartbeat >= 0 andalso is_binary(Device) andalso
    byte_size(Device) > 0 andalso byte_size(Device) =< 256 andalso is_integer(SenderSeq) andalso SenderSeq > 0 andalso
    valid_payload(Kind, Payload);
valid_signal_next(_Next) ->
    false.

-spec valid_payload(atom(), binary()) -> boolean().
valid_payload(offer, Payload) -> valid_text(Payload, 8192);
valid_payload(answer, Payload) -> valid_text(Payload, 8192);
valid_payload(candidate, Payload) -> valid_text(Payload, 512);
valid_payload(end_of_candidates, Payload) -> Payload =:= <<>>;
valid_payload(_Kind, _Payload) -> false.

-spec valid_text(binary(), non_neg_integer()) -> boolean().
valid_text(Payload, Limit) when is_binary(Payload), byte_size(Payload) =< Limit ->
    is_list(unicode:characters_to_list(Payload));
valid_text(_Payload, _Limit) ->
    false.

-spec signal_page(epgsql:connection(), binary(), non_neg_integer()) -> {ok, [map()]} | {error, badarg}.
signal_page(Connection, Id, After)
  when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 128, is_integer(After), After >= 0 ->
    {ok, _, Rows} = query(Connection,
        "SELECT signal_seq, sender_device, sender_seq, kind, payload FROM call_signals "
        "WHERE call_id = $1 AND signal_seq > $2 ORDER BY signal_seq LIMIT 200", [Id, After]),
    {ok, [#{signal_seq => SignalSeq, sender_device => Device, sender_seq => SenderSeq,
            kind => signal_kind_from_binary(Kind), payload => Payload}
          || {SignalSeq, Device, SenderSeq, Kind, Payload} <- Rows]};
signal_page(_Connection, _Id, _After) ->
    {error, badarg}.

-spec signal_kind(atom()) -> binary().
signal_kind(end_of_candidates) -> <<"end-of-candidates">>;
signal_kind(Kind) -> atom_to_binary(Kind).

-spec signal_kind_from_binary(binary()) -> atom().
signal_kind_from_binary(<<"offer">>) -> offer;
signal_kind_from_binary(<<"answer">>) -> answer;
signal_kind_from_binary(<<"candidate">>) -> candidate;
signal_kind_from_binary(<<"end-of-candidates">>) -> end_of_candidates.

-spec persist_row(epgsql:connection(), binary(), atom(), non_neg_integer(), binary(), binary(), binary(), map()) ->
    {ok, atom()}.
persist_row(Connection, Id, ExpectedState, ExpectedVersion, Device, CommandId, Fingerprint,
            #{state := NextState, state_version := NextVersion, callee_device := CalleeDevice,
              connected := Connected, offered := Offered, pending_offer := Pending,
              state_entered_at := Entered, caller_heartbeat_at := CallerHeartbeat,
              callee_heartbeat_at := CalleeHeartbeat}) ->
    NextStateBinary = atom_to_binary(NextState),
    Encoded = iolist_to_binary(json:encode(#{<<"state">> => NextStateBinary})),
    [{ok, 1}, {ok, 1}] = batch(Connection, [
        {"UPDATE calls SET state = $2, state_version = $3, callee_device = $4, "
         "connected_caller = $5, connected_callee = $6, offered = $7, pending_offer = $8, "
         "state_entered_at = to_timestamp($9 / 1000.0), "
         "caller_heartbeat_at = case when $10::bigint = 0 then null else to_timestamp($10 / 1000.0) end, "
         "callee_heartbeat_at = case when $11::bigint = 0 then null else to_timestamp($11 / 1000.0) end, "
         "ended_at = case when $2 = 'ended' then clock_timestamp() else null end "
         "WHERE id = $1 AND state = $12 AND state_version = $13",
         [Id, NextStateBinary, NextVersion, CalleeDevice, lists:member(caller, Connected),
          lists:member(callee, Connected), Offered, nullable_role(Pending), Entered, CallerHeartbeat, CalleeHeartbeat,
          atom_to_binary(ExpectedState), ExpectedVersion]},
        {"INSERT INTO call_commands (device, command_id, call_id, fingerprint, response) "
         "VALUES ($1, $2, $3, $4, $5)", [Device, CommandId, Id, Fingerprint, Encoded]}]),
    NextState =:= ended andalso release(Connection, Id),
    {ok, NextState}.

-spec batch(epgsql:connection(), list()) -> list().
batch(Connection, Statements) ->
    Prepared = [prepare(Connection, Sql, Params) || {Sql, Params} <- Statements],
    Results = epgsql:execute_batch(Connection, Prepared),
    case lists:any(fun(Result) -> element(1, Result) =:= error end, Results) of
        true -> abort(unavailable);
        false -> Results
    end.

-spec prepare(epgsql:connection(), iodata(), list()) -> {epgsql:statement(), list()}.
prepare(Connection, Sql, Params) ->
    case get({vault_prepared, Sql}) of
        undefined ->
            Name = "vault_" ++ integer_to_list(erlang:unique_integer([positive])),
            case epgsql:parse(Connection, Name, Sql, []) of
                {ok, Statement} ->
                    put({vault_prepared, Sql}, Statement),
                    {Statement, Params};
                {error, _} -> abort(unavailable)
            end;
        Statement -> {Statement, Params}
    end.

-spec release(epgsql:connection(), binary()) -> ok.
release(Connection, Id) ->
    {ok, _} = query(Connection, "DELETE FROM call_participants WHERE call_id = $1", [Id]),
    {ok, 1} = query(Connection,
        "UPDATE call_capacity SET active_calls = active_calls - 1 WHERE id = 1 AND active_calls > 0", []),
    ok.

-spec optional_binary(binary()) -> binary() | undefined.
optional_binary(<<>>) -> undefined;
optional_binary(Value) -> Value.

-spec optional_role(binary()) -> none | caller | callee.
optional_role(<<>>) -> none;
optional_role(<<"caller">>) -> caller;
optional_role(<<"callee">>) -> callee.

-spec nullable_role(none | caller | callee) -> null | caller | callee.
nullable_role(none) -> null;
nullable_role(Role) -> Role.

-spec connected_roles(boolean(), boolean()) -> [caller | callee].
connected_roles(Caller, Callee) ->
    [callee || Callee] ++ [caller || Caller].

-spec state_from_binary(binary()) -> atom().
state_from_binary(<<"ringing">>) -> ringing;
state_from_binary(<<"connecting">>) -> connecting;
state_from_binary(<<"active">>) -> active;
state_from_binary(<<"ended">>) -> ended;
state_from_binary(<<"caller">>) -> caller;
state_from_binary(<<"callee">>) -> callee.

-spec create_transaction(epgsql:connection(), tuple()) -> {ok, map()}.
create_transaction(Connection, {Id, Room, Caller, Device, Callee, CommandId, Fingerprint}) ->
    [_, Replay] = batch(Connection, [
        {"SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))", [Device, CommandId]},
        {"SELECT fingerprint, response FROM call_commands WHERE device = $1 AND command_id = $2", [Device, CommandId]}]),
    case Replay of
        {ok, [{Fingerprint, Response}]} ->
            {ok, json:decode(Response)};
        {ok, [{_, _}]} ->
            abort(command_id_reused);
        {ok, []} ->
            insert_participants(Connection, Id, Caller, Callee),
            {ok, _, [{Active, Limit}]} = query(Connection,
                "SELECT active_calls, capacity_limit FROM call_capacity WHERE id = 1 FOR UPDATE", []),
            Active < Limit orelse abort(capacity),
            Body = #{<<"call_id">> => Id, <<"state">> => <<"ringing">>},
            Encoded = iolist_to_binary(json:encode(Body)),
            [{ok, 1}, {ok, 1}, {ok, 1}] = batch(Connection, [
                {"INSERT INTO calls (id, room_id, caller_id, caller_device, callee_id) VALUES ($1, $2, $3, $4, $5)",
                 [Id, Room, Caller, Device, Callee]},
                {"INSERT INTO call_commands (device, command_id, call_id, fingerprint, response) "
                 "VALUES ($1, $2, $3, $4, $5)", [Device, CommandId, Id, Fingerprint, Encoded]},
                {"UPDATE call_capacity SET active_calls = active_calls + 1 WHERE id = 1", []}]),
            {ok, Body}
    end.

-spec insert_participants(epgsql:connection(), binary(), binary(), binary()) -> ok.
insert_participants(Connection, Id, Caller, Callee) ->
    [insert_participant(Connection, Id, User) || User <- lists:sort([Caller, Callee])],
    ok.

-spec insert_participant(epgsql:connection(), binary(), binary()) -> ok.
insert_participant(Connection, Id, User) ->
    case epgsql:equery(Connection, "INSERT INTO call_participants (user_id, call_id) VALUES ($1, $2)", [User, Id]) of
        {ok, 1} -> ok;
        {error, #error{code = <<"23505">>}} -> abort(busy);
        {error, _} -> abort(unavailable)
    end.

-spec query(epgsql:connection(), iodata(), list()) -> term().
query(Connection, Sql, Params) ->
    case epgsql:equery(Connection, Sql, Params) of
        {error, _} -> abort(unavailable);
        Result -> Result
    end.

-spec abort(atom()) -> no_return().
abort(Reason) ->
    throw({abort, Reason}).

-spec request(gen_server:server_ref(), term(), timeout()) -> term().
request(Store, Request, Timeout) ->
    try gen_server:call(Store, Request, Timeout)
    catch exit:_ -> {error, unavailable}
    end.

-spec migrate_database(epgsql:connection()) -> ok | {error, unavailable}.
migrate_database(Connection) ->
    try runtime_role_mode() of
        managed -> migrate_schema(Connection);
        preprovisioned ->
            case epgsql:with_transaction(Connection, fun(C) ->
                ok = validate_preprovisioned_runtime(C, ?RUNTIME_DATABASE, ?RUNTIME_OWNER, ?RUNTIME_ROLE),
                ok = migrate_schema(C),
                ok
            end, #{ensure_committed => true, reraise => false}) of
                ok -> ok;
                _ -> {error, unavailable}
            end
    catch
        _:_ -> {error, unavailable}
    end.

-spec migrate_schema(epgsql:connection()) -> ok | {error, unavailable}.
migrate_schema(Connection) ->
    Path = filename:join(code:priv_dir(vault_calls), "migrations/0001_init.sql"),
    case file:read_file(Path) of
        {ok, Sql} ->
            case check_results(epgsql:squery(Connection, Sql)) of
                ok -> provision_runtime(Connection);
                Error -> Error
            end;
        {error, _} -> {error, unavailable}
    end.

-spec check_results(term()) -> ok | {error, unavailable}.
check_results(Results) when is_list(Results) ->
    case lists:all(fun(Result) -> check_results(Result) =:= ok end, Results) of
        true -> ok;
        false -> {error, unavailable}
    end;
check_results({error, _}) -> {error, unavailable};
check_results(_) -> ok.

-spec provision_runtime(epgsql:connection()) -> ok | {error, unavailable}.
provision_runtime(Connection) ->
    try runtime_role_mode() of
        managed -> provision_managed_runtime(Connection);
        preprovisioned -> provision_preprovisioned_runtime(Connection)
    catch
        _:_ -> {error, unavailable}
    end.

-spec runtime_role_mode() -> managed | preprovisioned.
runtime_role_mode() ->
    case application:get_env(vault_calls, runtime_role_mode, managed) of
        managed -> managed;
        preprovisioned -> preprovisioned;
        _ -> error(invalid_runtime_role_mode)
    end.

-spec provision_managed_runtime(epgsql:connection()) -> ok | {error, unavailable}.
provision_managed_runtime(Connection) ->
    case application:get_env(vault_calls, runtime_password, undefined) of
        undefined -> ok;
        Password when is_binary(Password), byte_size(Password) > 0 ->
            try provision_role(Connection, Password) of
                ok -> ok
            catch
                _:_ -> {error, unavailable}
            end;
        _ -> {error, unavailable}
    end.

-spec provision_preprovisioned_runtime(epgsql:connection()) -> ok | {error, unavailable}.
provision_preprovisioned_runtime(Connection) ->
    try
        provision_preprovisioned_runtime(Connection, ?RUNTIME_DATABASE, ?RUNTIME_OWNER, ?RUNTIME_ROLE)
    catch
        _:_ -> {error, unavailable}
    end.

-spec provision_preprovisioned_runtime(epgsql:connection(), binary(), binary(), binary()) -> ok.
provision_preprovisioned_runtime(Connection, Database, Owner, Role) ->
    validate_preprovisioned_runtime(Connection, Database, Owner, Role),
    grant_runtime_permissions(Connection, Role).

-spec validate_preprovisioned_runtime(epgsql:connection(), binary(), binary(), binary()) -> ok.
validate_preprovisioned_runtime(Connection, Database, Owner, Role) ->
    {ok, _, [{CurrentDatabase, CurrentUser, SessionUser}]} = provision_query(
        preprovisioned_identity, Connection, "SELECT current_database(), current_user, session_user", []),
    CurrentDatabase =:= Database orelse error(unexpected_database),
    CurrentUser =:= Owner orelse error(unexpected_current_user),
    SessionUser =:= Owner orelse error(unexpected_session_user),
    {ok, _, [{OwnerLogin, OwnerSuper, OwnerCreateDb, OwnerCreateRole, OwnerRepl, OwnerBypass}]} = provision_query(
        preprovisioned_owner, Connection,
        "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
        "FROM pg_roles WHERE rolname = current_user", []),
    (OwnerLogin =:= true andalso OwnerSuper =:= false andalso OwnerCreateDb =:= false andalso
     OwnerCreateRole =:= false andalso OwnerRepl =:= false andalso OwnerBypass =:= false)
        orelse error(unsafe_owner_role),
    {ok, _, [{RuntimeLogin, RuntimeSuper, RuntimeCreateDb, RuntimeCreateRole, RuntimeRepl, RuntimeBypass}]} =
        provision_query(preprovisioned_runtime_role, Connection,
            "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
            "FROM pg_roles WHERE rolname = $1", [Role]),
    (RuntimeLogin =:= true andalso RuntimeSuper =:= false andalso RuntimeCreateDb =:= false andalso
     RuntimeCreateRole =:= false andalso RuntimeRepl =:= false andalso RuntimeBypass =:= false)
        orelse error(unsafe_runtime_role),
    {ok, _, [{OwnsDatabase}]} = provision_query(preprovisioned_database_owner, Connection,
        "SELECT EXISTS (SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba "
        "WHERE d.datname=current_database() AND r.rolname=$1)", [Owner]),
    OwnsDatabase =:= true orelse error(migration_database_ownership),
    lists:foreach(fun(Identity) ->
        {ok, _, [{HasMembership}]} = provision_query(preprovisioned_membership, Connection,
            "SELECT EXISTS (SELECT 1 FROM pg_auth_members m "
            "JOIN pg_roles member ON member.oid=m.member JOIN pg_roles parent ON parent.oid=m.roleid "
            "WHERE member.rolname=$1 OR parent.rolname=$1)", [Identity]),
        HasMembership =:= false orelse error(runtime_role_membership),
        {ok, _, [{CrossDatabase}]} = provision_query(preprovisioned_cross_database, Connection,
            "SELECT EXISTS (SELECT 1 FROM pg_database d "
            "WHERE d.datname IN ('auth_db','chat_db','media_db','calls_db') AND d.datname<>current_database() "
            "AND has_database_privilege($1,d.oid,'CONNECT'))", [Identity]),
        CrossDatabase =:= false orelse error(cross_database_grant)
    end, [Owner, Role]),
    {ok, _, [{OwnsObjects}]} = provision_query(
        preprovisioned_ownership, Connection,
        "SELECT EXISTS (SELECT 1 FROM pg_shdepend s JOIN pg_roles r ON r.oid = s.refobjid "
        "WHERE s.refclassid = 'pg_authid'::regclass AND s.deptype = 'o' AND r.rolname = $1) "
        "OR EXISTS (SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE r.rolname = $1) "
        "OR EXISTS (SELECT 1 FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE r.rolname = $1) "
        "OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner WHERE r.rolname = $1) "
        "OR EXISTS (SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE r.rolname = $1) "
        "OR EXISTS (SELECT 1 FROM pg_type t JOIN pg_roles r ON r.oid = t.typowner WHERE r.rolname = $1) "
        "OR EXISTS (SELECT 1 FROM pg_extension e JOIN pg_roles r ON r.oid = e.extowner WHERE r.rolname = $1)",
        [Role]),
    OwnsObjects =:= false orelse error(runtime_role_ownership),
    ok.

-spec provision_role(epgsql:connection(), binary()) -> ok.
provision_role(Connection, Password) ->
    {ok, _, [{Exists}]} = provision_query(check_role, Connection, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'calls_app')", []),
    _ = case Exists of
        false -> {ok, _, _} = provision_query(create_role, Connection, "CREATE ROLE calls_app", []);
        true -> ok
    end,
    {ok, _, [{Statement}]} = provision_query(format_role, Connection,
        "SELECT format('ALTER ROLE calls_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', $1::text)",
        [Password]),
    {ok, _, _} = provision_query(alter_role, Connection, Statement, []),
    grant_runtime_permissions(Connection, <<"calls_app">>).

-spec grant_runtime_permissions(epgsql:connection(), binary()) -> ok.
grant_runtime_permissions(Connection, Role) ->
    {ok, _, [{Database}]} = provision_query(database_name, Connection, "SELECT current_database()", []),
    {ok, _, [{RevokeDatabase}]} = provision_query(format_revoke, Connection,
        "SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', $1::text)", [Database]),
    {ok, _, _} = provision_query(revoke_database, Connection, RevokeDatabase, []),
    {ok, _, [{GrantDatabase}]} = provision_query(format_grant, Connection,
        "SELECT format('GRANT CONNECT ON DATABASE %I TO %I', $1::text, $2::text)", [Database, Role]),
    {ok, _, _} = provision_query(grant_database, Connection, GrantDatabase, []),
    {ok, _, _} = provision_query(table_grants, Connection, "REVOKE CREATE ON SCHEMA public FROM PUBLIC", []),
    _ = [ok = grant_role_table(Connection, Format, Role) || Format <- [
        "SELECT format('GRANT USAGE ON SCHEMA public TO %I', $1::text)",
        "SELECT format('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO %I', $1::text)",
        "SELECT format('GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', $1::text)"
    ]],
    %% Calls currently uses an idempotent SQL script without a schema history
    %% table. If a future migration adds one, never expose it to the runtime.
    {ok, _, [{HasHistory}]} = provision_query(migration_history, Connection,
        "SELECT to_regclass('public.schema_migrations') IS NOT NULL", []),
    case HasHistory of
        true -> grant_role_table(Connection,
            "SELECT format('REVOKE ALL ON TABLE public.schema_migrations FROM %I', $1::text)", Role);
        false -> ok
    end.

-spec grant_role_table(epgsql:connection(), iodata(), binary()) -> ok.
grant_role_table(Connection, Format, Role) ->
    {ok, _, [{Statement}]} = provision_query(format_table_grant, Connection, Format, [Role]),
    {ok, _, _} = provision_query(table_grants, Connection, Statement, []),
    ok.

-spec provision_query(atom(), epgsql:connection(), iodata(), list()) -> term().
provision_query(Step, Connection, Sql, Params) ->
    put(calls_provision_step, Step),
    query(Connection, Sql, Params).

-spec connection_options(binary()) -> {ok, map()} | error.
connection_options(Url) ->
    try uri_string:parse(Url) of
        #{scheme := <<"postgres">>, host := Host, userinfo := Userinfo, path := <<$/, Database/binary>>} = Parsed
          when is_binary(Host), Host =/= <<>>, is_binary(Userinfo), is_binary(Database), Database =/= <<>> ->
            case maps:is_key(fragment, Parsed) orelse binary:match(Database, <<"/">>) =/= nomatch of
                true -> error;
                false ->
                    case {binary:split(Userinfo, <<":">>), maps:get(query, Parsed, <<>>), valid_host(Host)} of
                        {[Username, Password], <<"sslmode=disable">>, true} when Username =/= <<>> ->
                            {ok, (base_options(Host, Username, Password, Database, Parsed))#{ssl => false}};
                        {[Username, Password], ?DB_SSL_QUERY, true} when Username =/= <<>> ->
                            HostString = binary_to_list(Host),
                            {ok, (base_options(Host, Username, Password, Database, Parsed))#{
                                ssl => required,
                                ssl_opts => [
                                    {verify, verify_peer},
                                    {cacertfile, ?DB_CA_FILE},
                                    {server_name_indication, HostString}
                                ]
                            }};
                        _ -> error
                    end
            end;
        _ -> error
    catch
        error:_ -> error
    end.

-spec base_options(binary(), binary(), binary(), binary(), map()) -> map().
base_options(Host, Username, Password, Database, Parsed) ->
    #{host => binary_to_list(Host),
      username => binary_to_list(Username),
      password => Password,
      database => binary_to_list(Database),
      port => maps:get(port, Parsed, 5432),
      timeout => 2000,
      socket_active => 128}.

-spec valid_host(binary()) -> boolean().
valid_host(Host) when is_binary(Host), byte_size(Host) > 0, byte_size(Host) =< 253 ->
    case inet:parse_address(binary_to_list(Host)) of
        {ok, _Address} -> true;
        {error, _} -> valid_dns_name(Host)
    end;
valid_host(_Host) -> false.

-spec valid_dns_name(binary()) -> boolean().
valid_dns_name(Host) ->
    Labels = binary:split(Host, <<".">>, [global]),
    length(Labels) =< 127 andalso lists:all(fun valid_dns_label/1, Labels).

-spec valid_dns_label(binary()) -> boolean().
valid_dns_label(Label) when byte_size(Label) >= 1, byte_size(Label) =< 63 ->
    case re:run(Label, <<"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$">>, [{capture, none}]) of
        match -> true;
        nomatch -> false
    end;
valid_dns_label(_Label) -> false.

-spec close(epgsql:connection()) -> ok.
close(Connection) ->
    _ = epgsql:close(Connection),
    ok.
