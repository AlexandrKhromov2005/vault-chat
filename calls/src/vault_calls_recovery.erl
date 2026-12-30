-module(vault_calls_recovery).
-moduledoc "Starts every unfinished database-backed call during application startup.".
-behaviour(gen_server).

-export([start_link/0, ready/0, ready/1]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

-spec start_link() -> gen_server:start_ret().
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec ready() -> ok | {error, timeout | unavailable}.
ready() ->
    ready(1000).

-spec ready(non_neg_integer()) -> ok | {error, timeout | unavailable}.
ready(Timeout) when is_integer(Timeout), Timeout >= 0 ->
    try gen_server:call(?MODULE, ready, Timeout) of
        ok -> ok;
        _ -> {error, unavailable}
    catch
        exit:{timeout, _} -> {error, timeout};
        exit:_ -> {error, unavailable}
    end;
ready(_Timeout) ->
    {error, unavailable}.

-spec init([]) -> {ok, [] | sealed}.
init([]) ->
    case application:get_env(vault_calls, draining, false) of
        true -> {ok, sealed};
        false -> recover()
    end.

-spec recover() -> {ok, []}.
recover() ->
    {ok, Ids} = vault_calls_store:list_active(vault_calls_store),
    _ = [{ok, _} = vault_call_sup:start_existing(#{id => Id}) || Id <- Ids],
    _ = vault_calls_store:purge_expired(vault_calls_store),
    _ = timer:send_interval(3600000, purge_expired),
    {ok, []}.

-spec handle_call(term(), gen_server:from(), [] | sealed) -> {reply, ok | {error, badarg | unavailable}, [] | sealed}.
handle_call(ready, _From, []) -> {reply, ok, []};
handle_call(ready, _From, sealed) -> {reply, {error, unavailable}, sealed};
handle_call(_Request, _From, State) ->
    {reply, {error, badarg}, State}.

-spec handle_cast(term(), [] | sealed) -> {noreply, [] | sealed}.
handle_cast(_Request, State) ->
    {noreply, State}.

-spec handle_info(term(), [] | sealed) -> {noreply, [] | sealed}.
handle_info(purge_expired, [] = State) ->
    _ = vault_calls_store:purge_expired(vault_calls_store),
    {noreply, State};
handle_info(_Message, State) ->
    {noreply, State}.
