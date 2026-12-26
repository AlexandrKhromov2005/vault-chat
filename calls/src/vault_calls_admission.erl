-module(vault_calls_admission).
-moduledoc """
Bounded admission gate for new Calls producers.

The gate is open until `close/0`. Every gRPC and HTTP create request acquires
an opaque lease before authorization, database work and event publication, and
releases it only after that work returns. Leases are owned by the calling
process and monitored; an unreleased owner death removes the lease but invalidates
proof because the command may have committed before publishing its event. State stores
only opaque references, caller pids and monitor references; it never stores
tokens, identities, SDP, candidates or other request data.
""".
-behaviour(gen_server).

-export([start_link/0, acquire/0, release/1, close/0, status/0, wait_for_zero/1]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-define(MAX_IN_FLIGHT, 256).
-define(CALL_TIMEOUT, 1000).
-define(POLL_MS, 20).

-type lease() :: reference().
-type leases() :: #{lease() => {pid(), reference()}}.
-type state() :: #{closed := boolean(), trustworthy := boolean(), leases := leases()}.
-type status_map() :: #{available := boolean(), closed := boolean(),
                        in_flight := non_neg_integer() | null,
                        verified := boolean(), timed_out := boolean(),
                        max_in_flight := non_neg_integer()}.
-export_type([lease/0]).

-spec start_link() -> gen_server:start_ret().
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec acquire() -> {ok, lease()} | {error, closed | capacity | unavailable}.
acquire() ->
    try gen_server:call(?MODULE, acquire, ?CALL_TIMEOUT) of
        {ok, Lease} -> {ok, Lease};
        {error, Reason} when Reason =:= closed; Reason =:= capacity; Reason =:= unavailable ->
            {error, Reason};
        _ -> {error, unavailable}
    catch
        exit:_ -> {error, unavailable}
    end.

-spec release(lease()) -> ok.
release(Lease) ->
    try gen_server:call(?MODULE, {release, Lease}, ?CALL_TIMEOUT) of
        _ -> ok
    catch
        exit:_ -> ok
    end.

-spec close() -> {ok, map()} | {error, unavailable}.
close() ->
    Reply = try gen_server:call(?MODULE, close, ?CALL_TIMEOUT) of
        Result -> Result
    catch
        exit:_ -> {error, unavailable}
    end,
    _ = application:set_env(vault_calls, admission_closed, true),
    case Reply of
        {ok, Evidence} when is_map(Evidence) -> {ok, Evidence};
        _ -> {error, unavailable}
    end.

-spec status() -> {ok, map()} | {error, unavailable}.
status() ->
    status_call(?CALL_TIMEOUT).

-spec wait_for_zero(timeout()) -> {ok, status_map()} |
                                 {error, timeout | unavailable, status_map()}.
wait_for_zero(Timeout) when is_integer(Timeout), Timeout >= 0 ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_loop(Deadline);
wait_for_zero(_Timeout) ->
    {error, unavailable, unavailable_status()}.

-spec init([]) -> {ok, state()}.
init([]) ->
    Started = application:get_env(vault_calls, admission_started, false) =:= true,
    ok = application:set_env(vault_calls, admission_started, true),
    Closed = Started orelse application:get_env(vault_calls, admission_closed, false) =:= true,
    case Started of
        true ->
            %% A restarted gate cannot reconstruct leases from the previous process.
            %% Fail closed and require a fresh application instance for valid proof.
            ok = application:set_env(vault_calls, admission_closed, true),
            ok = application:set_env(vault_calls, draining, true);
        false -> ok
    end,
    {ok, #{closed => Closed, trustworthy => not Started, leases => #{}}}.

-spec handle_call(term(), gen_server:from(), state()) -> {reply, term(), state()}.
handle_call(acquire, _From, #{closed := true} = State) ->
    {reply, {error, closed}, State};
handle_call(acquire, _From, #{leases := Leases} = State) when map_size(Leases) >= ?MAX_IN_FLIGHT ->
    {reply, {error, capacity}, State};
handle_call(acquire, {Pid, _Tag}, #{leases := Leases} = State) ->
    Monitor = erlang:monitor(process, Pid),
    Lease = make_ref(),
    Next = State#{leases := Leases#{Lease => {Pid, Monitor}}},
    {reply, {ok, Lease}, Next};
handle_call({release, Lease}, {Pid, _Tag}, #{leases := Leases} = State) ->
    NextLeases = case maps:find(Lease, Leases) of
        {ok, {Pid, Monitor}} ->
            erlang:demonitor(Monitor, [flush]),
            maps:remove(Lease, Leases);
        _ -> Leases
    end,
    {reply, ok, State#{leases := NextLeases}};
handle_call(close, _From, State) ->
    ok = application:set_env(vault_calls, admission_closed, true),
    Next = State#{closed := true},
    {reply, {ok, snapshot(Next)}, Next};
handle_call(status, _From, State) ->
    {reply, {ok, snapshot(State)}, State};
handle_call(_Request, _From, State) ->
    {reply, {error, badarg}, State}.

-spec handle_cast(term(), state()) -> {noreply, state()}.
handle_cast(_Request, State) ->
    {noreply, State}.

-spec handle_info(term(), state()) -> {noreply, state()}.
handle_info({'DOWN', Monitor, process, Pid, _Reason}, #{leases := Leases, trustworthy := Trustworthy} = State) ->
    Remaining = maps:filter(fun(_Lease, {Owner, Ref}) ->
        not (Owner =:= Pid andalso Ref =:= Monitor)
    end, Leases),
    %% Removing a dead owner restores capacity but cannot prove whether its
    %% operation committed or published an event before dying. Do not silently
    %% turn that uncertainty into a clean zero at shutdown.
    {noreply, State#{leases := Remaining,
                    trustworthy := Trustworthy andalso map_size(Remaining) =:= map_size(Leases)}};
handle_info(_Message, State) ->
    {noreply, State}.

-spec terminate(term(), state()) -> ok.
terminate(_Reason, _State) ->
    ok.

-spec status_call(non_neg_integer()) -> {ok, status_map()} | {error, unavailable}.
status_call(Timeout) ->
    Effective = max(1, Timeout),
    try gen_server:call(?MODULE, status, Effective) of
        {ok, Evidence} when is_map(Evidence) -> normalize_status(Evidence);
        _ -> {error, unavailable}
    catch
        exit:_ -> {error, unavailable}
    end.

-spec normalize_status(map()) -> {ok, status_map()} | {error, unavailable}.
normalize_status(#{available := true, closed := Closed, in_flight := InFlight,
                   verified := Reported, trustworthy := Trustworthy} = Evidence)
  when is_boolean(Closed), is_integer(InFlight), InFlight >= 0, is_boolean(Reported), is_boolean(Trustworthy) ->
    Verified = Reported andalso Trustworthy andalso Closed andalso InFlight =:= 0,
    {ok, #{available => true, closed => Closed, in_flight => InFlight,
           verified => Verified, timed_out => false,
           max_in_flight => maps:get(max_in_flight, Evidence, ?MAX_IN_FLIGHT)}};
normalize_status(_Evidence) ->
    {error, unavailable}.

-spec wait_loop(integer()) -> {ok, status_map()} |
                              {error, timeout | unavailable, status_map()}.
wait_loop(Deadline) ->
    Now = erlang:monotonic_time(millisecond),
    Remaining = max(0, Deadline - Now),
    case status_call(Remaining) of
        {ok, Evidence} ->
            case maps:get(verified, Evidence, false) of
                true ->
                    {ok, Evidence#{timed_out => false}};
                false ->
                    case Now >= Deadline of
                        true ->
                            {error, timeout, Evidence#{verified => false, timed_out => true}};
                        false ->
                            timer:sleep(min(?POLL_MS, Deadline - Now)),
                            wait_loop(Deadline)
                    end
            end;
        {error, unavailable} ->
            {error, unavailable, unavailable_status()}
    end.

-spec snapshot(state()) -> map().
snapshot(#{closed := Closed, trustworthy := Trustworthy, leases := Leases}) ->
    #{available => true,
      closed => Closed,
      in_flight => map_size(Leases),
      trustworthy => Trustworthy,
      verified => Trustworthy andalso Closed andalso map_size(Leases) =:= 0,
      timed_out => false,
      max_in_flight => ?MAX_IN_FLIGHT}.

-spec unavailable_status() -> status_map().
unavailable_status() ->
    #{available => false,
      closed => false,
      in_flight => null,
      verified => false,
      timed_out => false,
      max_in_flight => ?MAX_IN_FLIGHT}.
