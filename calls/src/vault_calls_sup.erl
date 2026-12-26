-module(vault_calls_sup).
-moduledoc """
Top supervisor: the registry of calls and the supervisor of call processes.
The registry starts first, so a call can always register; if it dies, every
call restarts with it (rest_for_one), since their names are gone.
""".
-behaviour(supervisor).

-export([start_link/0, init/1]).

-spec start_link() -> supervisor:startlink_ret().
start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

-spec init([]) -> {ok, {supervisor:sup_flags(), [supervisor:child_spec()]}}.
init([]) ->
    Flags = #{strategy => rest_for_one, intensity => 5, period => 10},
    Children = [#{id => vault_calls_metrics, start => {vault_calls_metrics, start_link, []}}] ++
        vault_calls_config:channel_specs() ++ vault_calls_config:event_specs() ++ [
        #{id => vault_calls_registry, start => {vault_calls_registry, start_link, []}},
        #{id => vault_calls_store, start => {vault_calls_store, start_link, []}},
        #{id => vault_calls_admission, start => {vault_calls_admission, start_link, []}},
        #{id => vault_call_sup, start => {vault_call_sup, start_link, []}, type => supervisor},
        #{id => vault_calls_recovery, start => {vault_calls_recovery, start_link, []}},
        #{id => vault_calls_http, start => {vault_calls_http, start_link, []}}
    ] ++ vault_calls_config:monitor_specs() ++ vault_calls_config:grpc_specs(),
    {ok, {Flags, Children}}.
