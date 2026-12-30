-module(vault_calls_config_tests).
-moduledoc "Calls runtime role mode configuration checks.".

-include_lib("eunit/include/eunit.hrl").

runtime_role_mode_test_() ->
    {foreach, fun setup/0, fun cleanup/1, [
        fun(Case) -> ?_test(default_is_managed(Case)) end,
        fun(Case) -> ?_test(explicit_managed(Case)) end,
        fun(Case) -> ?_test(explicit_preprovisioned(Case)) end,
        fun(Case) -> ?_test(unknown_responses_are_rejected(Case)) end
    ]}.

setup() ->
    _ = application:load(vault_calls),
    {os:getenv("CALLS_RUNTIME_ROLE_MODE"), application:get_env(vault_calls, runtime_role_mode)}.

cleanup({OldEnvironment, OldApplication}) ->
    case OldEnvironment of
        false -> _ = os:unsetenv("CALLS_RUNTIME_ROLE_MODE");
        Value -> _ = os:putenv("CALLS_RUNTIME_ROLE_MODE", Value)
    end,
    case OldApplication of
        undefined -> _ = application:unset_env(vault_calls, runtime_role_mode);
        {ok, Mode} -> ok = application:set_env(vault_calls, runtime_role_mode, Mode)
    end,
    ok.

default_is_managed(_) ->
    _ = os:unsetenv("CALLS_RUNTIME_ROLE_MODE"),
    ok = vault_calls_config:load(),
    ?assertEqual({ok, managed}, application:get_env(vault_calls, runtime_role_mode)).

explicit_managed(_) ->
    _ = os:putenv("CALLS_RUNTIME_ROLE_MODE", "managed"),
    ok = vault_calls_config:load(),
    ?assertEqual({ok, managed}, application:get_env(vault_calls, runtime_role_mode)).

explicit_preprovisioned(_) ->
    _ = os:putenv("CALLS_RUNTIME_ROLE_MODE", "preprovisioned"),
    ok = vault_calls_config:load(),
    ?assertEqual({ok, preprovisioned}, application:get_env(vault_calls, runtime_role_mode)).

unknown_responses_are_rejected(_) ->
    lists:foreach(fun(Value) ->
        _ = os:putenv("CALLS_RUNTIME_ROLE_MODE", Value),
        ?assertError(invalid_runtime_role_mode, vault_calls_config:load())
    end, ["", "disabled", "PREPROVISIONED"]).
