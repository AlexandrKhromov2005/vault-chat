-module(vault_calls_events).
-moduledoc """
Bounded local admission and best-effort delivery of committed Calls changes.

Each publication is synchronously admitted into a bounded in-memory queue with
a finite deadline; Redis publication remains asynchronous in a separate worker.
Every failed, timed-out, rejected or unavailable admission increments a shared
monotonic loss counter, including when no event server is running. The counters
survive an event-process restart within the same VM and record the lost
outstanding events and the restart identity. A drain freezes admission first,
then waits for the previously admitted queue to finish without treating a late,
lost or ambiguous acceptance as success. A VM restart still loses in-memory
counters and queued events; database/REST reconciliation remains authoritative.
""".
-behaviour(gen_server).

-export([start_link/0, start_link/1, call_changed/1, signal/2, counts/0, stats/0,
         drain/0, drain/1, stop/0]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-define(MAX_QUEUE, 1024).
-define(STATS_TABLE, vault_calls_events_stats).
-define(DRAIN_CALL_MARGIN, 100).
-define(ADMIT_TIMEOUT, 100).
-define(ADMIT_REPLY_MARGIN, 50).
-define(ACCOUNTING_KEY, {?MODULE, accounting}).
-define(C_PUBLISHED, 1).
-define(C_FAILED, 2).
-define(C_DROPPED, 3).
-define(C_OUTSTANDING, 4).
-define(C_ADMISSION_TIMEOUT, 5).
-define(C_ADMISSION_UNAVAILABLE, 6).
-define(C_ADMISSION_REJECTED, 7).
-define(C_COUNTERS, 7).

-type event() :: map().
-type state() :: map().
-type publish_result() :: ok | {error, term()}.
-type stats() :: #{available := boolean(), published := non_neg_integer(),
                   failed := non_neg_integer(), dropped := non_neg_integer(),
                   queued := non_neg_integer(), publishing := boolean(),
                   published_during_drain := non_neg_integer(),
                   failed_during_drain := non_neg_integer(),
                   dropped_during_drain := non_neg_integer(),
                   generation := non_neg_integer(),
                   restarts := non_neg_integer(),
                   restart_lost := non_neg_integer(),
                   frozen := boolean(),
                   admission_timeout := non_neg_integer(),
                   admission_unavailable := non_neg_integer(),
                   admission_rejected := non_neg_integer(),
                   outstanding := non_neg_integer()}.
-type drain_result() :: {ok, stats()} |
                        {error, timeout | failed | unavailable, stats()}.
-type accounting() :: map().

-spec start_link() -> gen_server:start_ret().
start_link() -> start_link(#{}).

-spec start_link(map()) -> gen_server:start_ret().
start_link(Options) ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, Options, []).

-spec call_changed(map()) -> ok.
call_changed(Data) ->
    Type = case maps:get(state, Data) of
        ringing -> <<"call.created">>;
        connecting -> <<"call.accepted">>;
        active -> <<"call.connected">>;
        ended -> <<"call.ended">>
    end,
    Event = #{type => Type, call_id => maps:get(id, Data), room_id => maps:get(room_id, Data),
              state => atom_to_binary(maps:get(state, Data)), state_version => maps:get(state_version, Data)},
    publish([maps:get(caller, Data), maps:get(callee, Data)], Event),
    case maps:get(state, Data) of
        ringing ->
            Payload = iolist_to_binary(json:encode(#{room_id => maps:get(room_id, Data),
                user_ids => [maps:get(callee, Data)]})),
            publish_to(<<"push:signal:v1">>, Payload);
        _ -> ok
    end.

-spec signal(map(), map()) -> ok.
signal(Data, Signal) ->
    Event = #{type => <<"call.signal">>, call_id => maps:get(id, Data), room_id => maps:get(room_id, Data),
              signal => #{signal_seq => maps:get(signal_seq, Signal), sender_seq => maps:get(sender_seq, Signal),
                          kind => kind_binary(maps:get(kind, Signal)), payload => maps:get(payload, Signal)}},
    publish([maps:get(caller, Data), maps:get(callee, Data)], Event).

-spec counts() -> {non_neg_integer(), non_neg_integer(), non_neg_integer()}.
counts() ->
    case whereis(?MODULE) of
        undefined -> {0, 0, 0};
        _ -> gen_server:call(?MODULE, counts, 1000)
    end.

-spec stats() -> {ok, stats()} | {error, unavailable}.
stats() ->
    case whereis(?MODULE) of
        undefined -> {error, unavailable};
        _ ->
            try gen_server:call(?MODULE, stats, 1000)
            catch exit:_ -> {error, unavailable}
            end
    end.

-spec drain() -> drain_result().
drain() -> drain(9000).

-spec drain(non_neg_integer()) -> drain_result().
drain(Timeout) when is_integer(Timeout), Timeout >= 0 ->
    case whereis(?MODULE) of
        undefined -> {error, unavailable, unavailable_stats()};
        _ ->
            Deadline = erlang:monotonic_time(millisecond) + Timeout,
            try gen_server:call(?MODULE, {drain, Deadline}, Timeout + ?DRAIN_CALL_MARGIN) of
                {ok, Stats} -> {ok, Stats};
                {error, Reason, Stats} when Reason =:= timeout; Reason =:= failed;
                                                Reason =:= unavailable ->
                    {error, Reason, Stats};
                _ -> {error, unavailable, unavailable_stats()}
            catch
                exit:{timeout, _} -> {error, timeout, snapshot_stats()};
                exit:_ -> {error, unavailable, unavailable_stats()}
            end
    end.

-spec stop() -> ok.
stop() ->
    case whereis(?MODULE) of
        undefined -> ok;
        _ ->
            _ = try gen_server:stop(?MODULE) catch _:_ -> ok end,
            ok
    end,
    reset_accounting(),
    ok.

-spec init(map()) -> {ok, state()}.
init(Options) ->
    process_flag(trap_exit, true),
    Info = start_accounting(),
    Base = base_state(Info),
    case Options of
        #{publisher := Publisher} ->
            {ok, new_state(Base#{publisher := Publisher})};
        _ ->
            {Host, Port} = application:get_env(vault_calls, redis_endpoint, undefined),
            Password = application:get_env(vault_calls, redis_password, ""),
            %% A real Redis connection is opened and owned only by the async
            %% publisher worker. The gen_server never blocks on a socket.
            {ok, new_state(Base#{publisher := {redis, Host, Port, Password}})}
    end.

-spec handle_call(term(), gen_server:from(), state()) ->
    {reply, term(), state()} | {noreply, state()}.
handle_call(counts, _From, State) ->
    Counters = maps:get(counters, State),
    Reply = {counters:get(Counters, ?C_PUBLISHED),
             counters:get(Counters, ?C_DROPPED),
             queue:len(maps:get(queue, State))},
    {reply, Reply, State};
handle_call(stats, _From, State) ->
    sync_stats(State),
    {reply, {ok, stats_map(State, 0, 0, 0)}, State};
handle_call({drain, _Deadline}, _From, #{drainer := Existing} = State)
  when Existing =/= undefined ->
    {reply, {error, unavailable, stats_map(State, 0, 0, 0)}, State};
handle_call({drain, Deadline}, From, State0) ->
    State1 = freeze_state(State0),
    Ref = make_ref(),
    Now = erlang:monotonic_time(millisecond),
    Timer = erlang:send_after(max(0, Deadline - Now), self(), {drain_timeout, Ref}),
    Drain = #{from => From, deadline => Deadline, ref => Ref, timer => Timer,
              baseline => baseline(State1)},
    State2 = State1#{drainer := Drain},
    sync_stats(State2),
    Next = maybe_complete_drain(State2),
    {noreply, Next};
handle_call({admit, Owner, Deadline, Channel, Payload}, _From, State) ->
    Now = erlang:monotonic_time(millisecond),
    Frozen = maps:get(frozen, State),
    if
        Now >= Deadline ->
            State1 = account_expired_owner(Owner, State),
            Next = maybe_complete_drain(State1),
            {reply, {error, expired}, Next};
        Frozen =:= true ->
            State1 = record_loss(State, rejected, 1),
            Next = maybe_complete_drain(State1),
            {reply, {error, frozen}, Next};
        true ->
            Queue = maps:get(queue, State),
            case queue:len(Queue) < ?MAX_QUEUE of
                false ->
                    State1 = record_loss(State, rejected, 1),
                    Next = maybe_complete_drain(State1),
                    {reply, {error, full}, Next};
                true ->
                    Counters = maps:get(counters, State),
                    counters:add(Counters, ?C_OUTSTANDING, 1),
                    State1 = State#{queue := queue:in({Channel, Payload}, Queue)},
                    Next0 = start_delivery(State1),
                    sync_stats(Next0),
                    {reply, ok, Next0}
            end
    end;
handle_call(_Request, _From, State) -> {reply, {error, badarg}, State}.

-spec handle_cast(term(), state()) -> {noreply, state()}.
handle_cast(_Request, State) ->
    {noreply, State}.

-spec handle_info(term(), state()) -> {noreply, state()}.
handle_info({publish_done, Ref, Result}, State) ->
    case maps:get(in_flight, State) of
        Ref ->
            %% The owning server accounts the result exactly once. The worker
            %% cannot decrement outstanding before a possible DOWN signal.
            Counters = maps:get(counters, State),
            case Result of
                ok -> counters:add(Counters, ?C_PUBLISHED, 1);
                {error, _} -> counters:add(Counters, ?C_FAILED, 1)
            end,
            counters:add(Counters, ?C_OUTSTANDING, -1),
            State1 = State#{in_flight := undefined},
            State2 = start_delivery(State1),
            sync_stats(State2),
            {noreply, maybe_complete_drain(State2)};
        _ -> {noreply, State}
    end;
handle_info({'DOWN', MonRef, process, _Pid, _Reason}, State) ->
    case maps:get(worker, State) of
        {_WorkerPid, MonRef} ->
            State1 = worker_down(State),
            State2 = start_delivery(State1),
            sync_stats(State2),
            {noreply, maybe_complete_drain(State2)};
        _ -> {noreply, State}
    end;
handle_info({drain_timeout, Ref}, State) ->
    case maps:get(drainer, State) of
        #{ref := Ref, from := From, baseline := Base} ->
            Stats = drain_stats(State, Base),
            gen_server:reply(From, {error, timeout, Stats}),
            Next = State#{drainer := undefined},
            sync_stats(Next),
            {noreply, Next};
        _ -> {noreply, State}
    end;
handle_info(publish, State) ->
    State1 = start_delivery(State),
    sync_stats(State1),
    {noreply, maybe_complete_drain(State1)};
handle_info(_Message, State) -> {noreply, State}.

-spec terminate(term(), state()) -> ok.
terminate(_Reason, State) ->
    Counters = maps:get(counters, State),
    Pending = queue:len(maps:get(queue, State)),
    Outstanding = counters:get(Counters, ?C_OUTSTANDING),
    case Pending > 0 orelse Outstanding > 0 of
        true ->
            logger:warning("Calls events terminated with ~p queued and ~p unfinished events",
                           [Pending, Outstanding]),
            counters:add(Counters, ?C_DROPPED, Outstanding),
            counters:put(Counters, ?C_OUTSTANDING, 0);
        false -> ok
    end,
    case maps:get(worker, State, undefined) of
        {WorkerPid, _Monitor} when is_pid(WorkerPid) -> exit(WorkerPid, kill);
        _ -> ok
    end,
    ok.

-spec connect_redis(term(), term(), string()) -> {ok, gen_tcp:socket()} | {error, unavailable}.
connect_redis(Host, Port, Password) ->
    %% One bounded attempt; no reconnect timers and no retry of an ambiguous
    %% PUBLISH. Reconnect for the next new event, never replay the old one.
    try gen_tcp:connect(Host, Port, [binary, {packet, line}, {packet_size, 128},
                      {active, false}, {send_timeout, 1000},
                      {send_timeout_close, true}], 1000) of
        {ok, Socket} ->
            case authenticate(Socket, Password) of
                ok -> {ok, Socket};
                {error, _} -> _ = gen_tcp:close(Socket), {error, unavailable}
            end;
        {error, _} -> {error, unavailable}
    catch error:badarg -> {error, unavailable}
    end.

-spec authenticate(gen_tcp:socket(), string()) -> ok | {error, unavailable}.
authenticate(_Socket, "") -> ok;
authenticate(Socket, Password) ->
    case redis_command(Socket, ["AUTH", Password]) of
        {ok, <<"+OK\r\n">>} -> ok;
        _ -> {error, unavailable}
    end.

-spec redis_command(gen_tcp:socket(), [term()]) -> {ok, binary()} | {error, unavailable}.
redis_command(Socket, Parts) ->
    Command = [<<$*>>, integer_to_binary(length(Parts)), <<"\r\n">>,
               [[<<$$>>, integer_to_binary(byte_size(iolist_to_binary([Part]))), <<"\r\n">>, Part, <<"\r\n">>] || Part <- Parts]],
    case gen_tcp:send(Socket, Command) of
        ok ->
            case gen_tcp:recv(Socket, 0, 1000) of
                {ok, <<$-, _/binary>>} -> {error, unavailable};
                {ok, Response} -> {ok, Response};
                {error, _} -> {error, unavailable}
            end;
        {error, _} -> {error, unavailable}
    end.

-spec publish([binary()], event()) -> ok.
publish(Users, Event) ->
    Payload = iolist_to_binary(json:encode(Event)),
    [publish_one(User, Payload) || User <- lists:usort(Users)],
    ok.

-spec publish_one(binary(), binary()) -> ok.
publish_one(User, Payload) -> publish_to(<<"chat:user:", User/binary>>, Payload).

-spec publish_to(binary(), binary()) -> ok.
publish_to(Channel, Payload) ->
    case whereis(?MODULE) of
        undefined ->
            record_loss_external(unavailable, 1),
            logger:warning("Calls event not admitted: publisher is not running"),
            ok;
        _ ->
            Deadline = erlang:monotonic_time(millisecond) + ?ADMIT_TIMEOUT,
            Request = {admit, self(), Deadline, Channel, Payload},
            try gen_server:call(?MODULE, Request, ?ADMIT_TIMEOUT + ?ADMIT_REPLY_MARGIN) of
                ok -> ok;
                {error, expired} ->
                    record_loss_external(timeout, 1),
                    logger:warning("Calls event not admitted: bounded admission timed out"),
                    ok;
                {error, full} -> ok;
                {error, frozen} -> ok;
                {error, _} ->
                    record_loss_external(unavailable, 1),
                    logger:warning("Calls event not admitted: admission failed"),
                    ok;
                _ ->
                    record_loss_external(unavailable, 1),
                    logger:warning("Calls event not admitted: unexpected admission response"),
                    ok
            catch
                exit:{timeout, _} ->
                    record_loss_external(timeout, 1),
                    logger:warning("Calls event not admitted: bounded admission timed out"),
                    ok;
                exit:_ ->
                    record_loss_external(unavailable, 1),
                    logger:warning("Calls event not admitted: publisher is unavailable"),
                    ok
            end
    end.

-spec kind_binary(atom()) -> binary().
kind_binary(end_of_candidates) -> <<"end-of-candidates">>;
kind_binary(Kind) -> atom_to_binary(Kind).

-spec base_state(accounting()) -> state().
base_state(Info) ->
    #{publisher => undefined, queue => queue:new(),
      worker => undefined, in_flight => undefined, frozen => maps:get(frozen, Info, false),
      drainer => undefined, counters => maps:get(counters, Info),
      generation => maps:get(generation, Info), restarts => maps:get(restarts, Info),
      restart_lost => maps:get(restart_lost, Info)}.

-spec new_state(state()) -> state().
new_state(State) ->
    ensure_stats_table(),
    State1 = ensure_worker(State),
    sync_stats(State1),
    State1.

-spec ensure_worker(state()) -> state().
ensure_worker(State) ->
    case maps:get(worker, State) of
        {Pid, _Monitor} when is_pid(Pid) ->
            case is_process_alive(Pid) of
                true -> State;
                false -> spawn_worker(State)
            end;
        _ -> spawn_worker(State)
    end.

-spec spawn_worker(state()) -> state().
spawn_worker(State) ->
    Publisher = maps:get(publisher, State),
    {Pid, Monitor} = spawn_opt(fun() -> worker_loop(Publisher, undefined) end, [link, monitor]),
    State#{worker := {Pid, Monitor}}.

-spec worker_loop(term(), gen_tcp:socket() | undefined) -> no_return().
worker_loop(Publisher, Socket) ->
    receive
        {deliver, Server, Ref, Channel, Payload} ->
            {Result, Next} = worker_publish(Publisher, Socket, Channel, Payload),
            Server ! {publish_done, Ref, Result},
            worker_loop(Publisher, Next)
    end.

-spec worker_publish(term(), gen_tcp:socket() | undefined, binary(), binary()) ->
    {publish_result(), gen_tcp:socket() | undefined}.
worker_publish({redis, Host, Port, Password}, undefined, Channel, Payload) ->
    case connect_redis(Host, Port, Password) of
        {ok, Socket} -> redis_publish(Socket, Channel, Payload);
        {error, _} ->
            logger:warning("Calls Redis connection or authentication failed"),
            {{error, unavailable}, undefined}
    end;
worker_publish({redis, _, _, _}, Socket, Channel, Payload) ->
    redis_publish(Socket, Channel, Payload);
worker_publish(Publisher, undefined, Channel, Payload) ->
    {invoke_publisher(Publisher, Channel, Payload), undefined}.

-spec redis_publish(gen_tcp:socket(), binary(), binary()) ->
    {publish_result(), gen_tcp:socket() | undefined}.
redis_publish(Socket, Channel, Payload) ->
    Result = redis_command(Socket, ["PUBLISH", Channel, Payload]),
    case Result of
        {ok, Response} ->
            %% Require the complete RESP integer line, not merely a leading
            %% colon received from an incomplete or invalid reply.
            case re:run(Response, <<"^:[0-9]+\\r\\n$">>, [{capture, none}]) of
                match -> {ok, Socket};
                nomatch -> redis_failed(Socket)
            end;
        {error, _} -> redis_failed(Socket)
    end.

-spec redis_failed(gen_tcp:socket()) -> {{error, unavailable}, undefined}.
redis_failed(Socket) ->
    _ = gen_tcp:close(Socket),
    logger:warning("Calls Redis publish failed or returned an invalid response"),
    {{error, unavailable}, undefined}.

-spec start_delivery(state()) -> state().
start_delivery(#{in_flight := Ref} = State) when Ref =/= undefined ->
    State;
start_delivery(State) ->
    Queue = maps:get(queue, State),
    case queue:out(Queue) of
        {empty, _} -> State;
        {{value, {Channel, Payload}}, Rest} ->
            State1 = ensure_worker(State),
            {WorkerPid, _Monitor} = maps:get(worker, State1),
            Ref = make_ref(),
            WorkerPid ! {deliver, self(), Ref, Channel, Payload},
            State1#{queue := Rest, in_flight := Ref}
    end.

-spec worker_down(state()) -> state().
worker_down(State) ->
    State1 = State#{worker := undefined},
    case maps:get(in_flight, State1) of
        undefined -> State1;
        _Ref ->
            Counters = maps:get(counters, State1),
            counters:add(Counters, ?C_FAILED, 1),
            counters:add(Counters, ?C_OUTSTANDING, -1),
            State1#{in_flight := undefined}
    end.

-spec freeze_state(state()) -> state().
freeze_state(#{frozen := true} = State) -> State;
freeze_state(State) ->
    freeze_accounting(),
    State#{frozen := true}.

-spec baseline(state()) -> map().
baseline(State) ->
    Counters = maps:get(counters, State),
    #{published => counters:get(Counters, ?C_PUBLISHED),
      failed => counters:get(Counters, ?C_FAILED),
      dropped => counters:get(Counters, ?C_DROPPED)}.

-spec drain_stats(state(), map()) -> stats().
drain_stats(State, #{published := Published0, failed := Failed0, dropped := Dropped0}) ->
    Counters = maps:get(counters, State),
    stats_map(State,
              counters:get(Counters, ?C_PUBLISHED) - Published0,
              counters:get(Counters, ?C_FAILED) - Failed0,
              counters:get(Counters, ?C_DROPPED) - Dropped0).

-spec maybe_complete_drain(state()) -> state().
maybe_complete_drain(State) ->
    case maps:get(drainer, State) of
        undefined -> State;
        #{from := From, deadline := Deadline, timer := Timer, baseline := Base} ->
            case queue:len(maps:get(queue, State)) =:= 0 andalso
                 maps:get(in_flight, State) =:= undefined of
                false -> State;
                true ->
                    _ = erlang:cancel_timer(Timer),
                    Stats = drain_stats(State, Base),
                    Reply = drain_reply(State, Base, Stats, Deadline),
                    Next = State#{drainer := undefined},
                    sync_stats(Next),
                    gen_server:reply(From, Reply),
                    Next
            end
    end.

-spec drain_reply(state(), map(), stats(), integer()) ->
    {ok, stats()} | {error, timeout | failed, stats()}.
drain_reply(State, Base, Stats, Deadline) ->
    Now = erlang:monotonic_time(millisecond),
    Counters = maps:get(counters, State),
    FailedDelta = maps:get(failed, Stats) - maps:get(failed, Base),
    DroppedDelta = maps:get(dropped, Stats) - maps:get(dropped, Base),
    CumulativeLost = counters:get(Counters, ?C_FAILED) > 0 orelse
                     counters:get(Counters, ?C_DROPPED) > 0 orelse
                     maps:get(restart_lost, State) > 0,
    case Now > Deadline of
        true -> {error, timeout, Stats};
        false ->
            case FailedDelta > 0 orelse DroppedDelta > 0 orelse CumulativeLost of
                true -> {error, failed, Stats};
                false -> {ok, Stats}
            end
    end.

-spec account_expired_owner(pid(), state()) -> state().
account_expired_owner(Owner, State) ->
    case is_process_alive(Owner) of
        true -> State;
        false -> record_loss(State, timeout, 1)
    end.

-spec record_loss(state(), timeout | unavailable | rejected, pos_integer()) -> state().
record_loss(State, Kind, Count) ->
    Counters = maps:get(counters, State),
    counters:add(Counters, ?C_DROPPED, Count),
    add_loss_kind(Counters, Kind, Count),
    sync_stats(State),
    State.

-spec record_loss_external(timeout | unavailable | rejected, pos_integer()) -> ok.
record_loss_external(Kind, Count) ->
    try
        Info = ensure_accounting(),
        Counters = maps:get(counters, Info),
        counters:add(Counters, ?C_DROPPED, Count),
        add_loss_kind(Counters, Kind, Count),
        ok
    catch
        _:_ -> ok
    end.

-spec add_loss_kind(term(), timeout | unavailable | rejected, pos_integer()) -> ok.
add_loss_kind(Counters, timeout, Count) ->
    counters:add(Counters, ?C_ADMISSION_TIMEOUT, Count);
add_loss_kind(Counters, unavailable, Count) ->
    counters:add(Counters, ?C_ADMISSION_UNAVAILABLE, Count);
add_loss_kind(Counters, rejected, Count) ->
    counters:add(Counters, ?C_ADMISSION_REJECTED, Count).

-spec invoke_publisher(fun((binary(), binary()) -> term()), binary(), binary()) -> publish_result().
invoke_publisher(Publisher, Channel, Payload) ->
    try Publisher(Channel, Payload) of
        ok -> ok;
        {error, _} = Error -> Error;
        _ -> {error, unexpected}
    catch
        _:_ -> {error, exception}
    end.

-spec stats_map(state(), non_neg_integer(), non_neg_integer(), non_neg_integer()) -> stats().
stats_map(State, PublishedDuring, FailedDuring, DroppedDuring) ->
    Counters = maps:get(counters, State),
    #{available => true,
      published => counters:get(Counters, ?C_PUBLISHED),
      failed => counters:get(Counters, ?C_FAILED),
      dropped => counters:get(Counters, ?C_DROPPED),
      queued => queue:len(maps:get(queue, State)),
      publishing => maps:get(in_flight, State) =/= undefined,
      published_during_drain => PublishedDuring,
      failed_during_drain => FailedDuring,
      dropped_during_drain => DroppedDuring,
      generation => maps:get(generation, State),
      restarts => maps:get(restarts, State),
      restart_lost => maps:get(restart_lost, State),
      frozen => maps:get(frozen, State),
      admission_timeout => counters:get(Counters, ?C_ADMISSION_TIMEOUT),
      admission_unavailable => counters:get(Counters, ?C_ADMISSION_UNAVAILABLE),
      admission_rejected => counters:get(Counters, ?C_ADMISSION_REJECTED),
      outstanding => counters:get(Counters, ?C_OUTSTANDING)}.

-spec unavailable_stats() -> stats().
unavailable_stats() ->
    #{available => false, published => 0, failed => 0, dropped => 0, queued => 0,
      publishing => false, published_during_drain => 0,
      failed_during_drain => 0, dropped_during_drain => 0,
      generation => 0, restarts => 0, restart_lost => 0, frozen => false,
      admission_timeout => 0, admission_unavailable => 0, admission_rejected => 0,
      outstanding => 0}.

-spec snapshot_stats() -> stats().
snapshot_stats() ->
    try
        [{snapshot, Stats}] = ets:lookup(?STATS_TABLE, snapshot),
        Stats
    catch
        _:_ -> unavailable_stats()
    end.

-spec ensure_stats_table() -> ok.
ensure_stats_table() ->
    case ets:whereis(?STATS_TABLE) of
        undefined ->
            try ets:new(?STATS_TABLE, [named_table, protected, set,
                                       {write_concurrency, true}, {read_concurrency, true}]) of
                _ -> ok
            catch error:badarg -> ok
            end;
        _ -> ok
    end.

-spec sync_stats(state()) -> ok.
sync_stats(State) ->
    try
        true = ets:insert(?STATS_TABLE, {snapshot, stats_map(State, 0, 0, 0)}),
        ok
    catch
        error:badarg -> ok
    end.

-spec ensure_accounting() -> accounting().
ensure_accounting() ->
    case persistent_term:get(?ACCOUNTING_KEY, undefined) of
        undefined ->
            global:trans({{?MODULE, accounting_init}, self()}, fun() ->
                case persistent_term:get(?ACCOUNTING_KEY, undefined) of
                    undefined ->
                        Info = #{counters => counters:new(?C_COUNTERS, [write_concurrency]),
                                 generation => 0, started => false, frozen => false,
                                 restarts => 0, restart_lost => 0},
                        persistent_term:put(?ACCOUNTING_KEY, Info),
                        Info;
                    Existing -> Existing
                end
            end);
        Info -> Info
    end.

-spec start_accounting() -> accounting().
start_accounting() ->
    Info0 = ensure_accounting(),
    Counters = maps:get(counters, Info0),
    Started = maps:get(started, Info0, false),
    Outstanding = counters:get(Counters, ?C_OUTSTANDING),
    {Generation, Restarts, RestartLost} = case Started of
        false ->
            {maps:get(generation, Info0, 0) + 1,
             maps:get(restarts, Info0, 0),
             maps:get(restart_lost, Info0, 0)};
        true ->
            counters:add(Counters, ?C_DROPPED, Outstanding),
            counters:put(Counters, ?C_OUTSTANDING, 0),
            {maps:get(generation, Info0, 0) + 1,
             maps:get(restarts, Info0, 0) + 1,
             maps:get(restart_lost, Info0, 0) + Outstanding}
    end,
    Info = Info0#{generation := Generation, started := true,
                  restarts := Restarts, restart_lost := RestartLost},
    persistent_term:put(?ACCOUNTING_KEY, Info),
    Info.

-spec freeze_accounting() -> ok.
freeze_accounting() ->
    Info = ensure_accounting(),
    persistent_term:put(?ACCOUNTING_KEY, Info#{frozen => true}),
    ok.

-spec reset_accounting() -> ok.
reset_accounting() ->
    _ = persistent_term:erase(?ACCOUNTING_KEY),
    ok.
