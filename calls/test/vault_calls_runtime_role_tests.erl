-module(vault_calls_runtime_role_tests).
-moduledoc "Preprovisioned Calls runtime role checks against disposable PostgreSQL.".

-include_lib("eunit/include/eunit.hrl").

preprovisioned_runtime_role_test_() ->
    case os:getenv("VAULT_CHAT_TEST_CALLS_DATABASE_URL") of
        false -> [];
        _ ->
            {foreach, fun preprovision_setup/0, fun preprovision_cleanup/1,
             [fun(Case) -> {timeout, 120, ?_test(preprovisioned_runtime_role(Case))} end]}
    end.

preprovision_setup() ->
    Url = unicode:characters_to_binary(os:getenv("VAULT_CHAT_TEST_CALLS_DATABASE_URL")),
    Parsed = parse_url(Url),
    _ = application:load(vault_calls),
    {ok, Admin} = vault_calls_store:connect(Url),
    case is_superuser(Admin) of
        false ->
            ok = epgsql:close(Admin),
            skip;
        true ->
            Base = "vault_preprov_" ++ binary_to_list(binary:encode_hex(crypto:strong_rand_bytes(8), lowercase)),
            Owner = list_to_binary(Base ++ "_owner"),
            Runtime = list_to_binary(Base ++ "_app"),
            Database = list_to_binary(Base ++ "_db"),
            OwnerPassword = binary:encode_hex(crypto:strong_rand_bytes(24), lowercase),
            RuntimePassword = binary:encode_hex(crypto:strong_rand_bytes(24), lowercase),
            ok = sql_ok(Admin, role_sql(Owner, OwnerPassword)),
            ok = sql_ok(Admin, role_sql(Runtime, RuntimePassword)),
            ok = sql_ok(Admin, <<"CREATE DATABASE ", Database/binary, " OWNER ", Owner/binary>>),
            #{admin => Admin, owner => Owner, runtime => Runtime, database => Database,
              owner_url => make_url(Parsed, Owner, OwnerPassword, Database),
              runtime_url => make_url(Parsed, Runtime, RuntimePassword, Database),
              admin_url => make_url(Parsed, maps:get(username, Parsed),
                                    maps:get(password, Parsed), Database),
              old_mode => application:get_env(vault_calls, runtime_role_mode),
              old_password => application:get_env(vault_calls, runtime_password)}
    end.

preprovision_cleanup(skip) ->
    ok;
preprovision_cleanup(Case) ->
    #{admin := Admin, owner := Owner, runtime := Runtime, database := Database,
      old_mode := OldMode, old_password := OldPassword} = Case,
    restore_env(runtime_role_mode, OldMode),
    restore_env(runtime_password, OldPassword),
    _ = sql_result(Admin, <<"DROP DATABASE IF EXISTS ", Database/binary, " WITH (FORCE)">>),
    _ = sql_result(Admin, <<"REVOKE ", Owner/binary, " FROM ", Runtime/binary>>),
    _ = sql_result(Admin, <<"DROP ROLE IF EXISTS ", Runtime/binary>>),
    _ = sql_result(Admin, <<"DROP ROLE IF EXISTS ", Owner/binary>>),
    _ = epgsql:close(Admin),
    ok.

preprovisioned_runtime_role(skip) ->
    ok;
preprovisioned_runtime_role(#{admin := Admin, owner := Owner, runtime := Runtime,
                              database := Database, owner_url := OwnerUrl,
                              runtime_url := RuntimeUrl, admin_url := AdminUrl}) ->
    ok = application:set_env(vault_calls, runtime_role_mode, preprovisioned),
    ok = application:unset_env(vault_calls, runtime_password),
    {error, unavailable} = with_store(OwnerUrl, fun(Store) -> vault_calls_store:migrate(Store) end),
    {ok, OwnerConnection} = vault_calls_store:connect(OwnerUrl),
    try
        {ok, _, [{null}]} = epgsql:squery(OwnerConnection, "SELECT to_regclass('public.calls')"),
        ok = apply_init_sql(OwnerConnection),
        %% Exercise the future migration-history case even though the current
        %% Calls schema intentionally has no schema_migrations table.
        ok = sql_ok(OwnerConnection, "CREATE TABLE public.schema_migrations (version text)"),
        ?assertException(error, _, vault_calls_store:provision_preprovisioned_runtime(
            OwnerConnection, <<"wrong_db">>, Owner, Runtime)),
        ?assertException(error, _, vault_calls_store:provision_preprovisioned_runtime(
            OwnerConnection, Database, <<"wrong_owner">>, Runtime)),
        ok = sql_ok(Admin, <<"ALTER ROLE ", Runtime/binary, " CREATEDB">>),
        ?assertException(error, _, vault_calls_store:provision_preprovisioned_runtime(
            OwnerConnection, Database, Owner, Runtime)),
        ok = sql_ok(Admin, <<"ALTER ROLE ", Runtime/binary, " NOCREATEDB">>),
        ok = sql_ok(Admin, <<"GRANT ", Owner/binary, " TO ", Runtime/binary>>),
        ?assertException(error, _, vault_calls_store:provision_preprovisioned_runtime(
            OwnerConnection, Database, Owner, Runtime)),
        ok = sql_ok(Admin, <<"REVOKE ", Owner/binary, " FROM ", Runtime/binary>>),
        {ok, AdminDb} = vault_calls_store:connect(AdminUrl),
        try
            ok = sql_ok(AdminDb, <<"CREATE SCHEMA owned_by_runtime AUTHORIZATION ", Runtime/binary>>),
            ?assertException(error, _, vault_calls_store:provision_preprovisioned_runtime(
                OwnerConnection, Database, Owner, Runtime)),
            ok = sql_ok(AdminDb, "DROP SCHEMA owned_by_runtime")
        after
            _ = epgsql:close(AdminDb)
        end,
        ok = sql_ok(Admin, <<"ALTER ROLE ", Owner/binary, " CREATEDB">>),
        ?assertException(error, _, vault_calls_store:provision_preprovisioned_runtime(
            OwnerConnection, Database, Owner, Runtime)),
        ok = sql_ok(Admin, <<"ALTER ROLE ", Owner/binary, " NOCREATEDB">>),
        ok = sql_ok(Admin, <<"GRANT pg_read_all_data TO ", Owner/binary>>),
        ?assertException(error, _, vault_calls_store:provision_preprovisioned_runtime(OwnerConnection, Database, Owner, Runtime)),
        ok = sql_ok(Admin, <<"REVOKE pg_read_all_data FROM ", Owner/binary>>),
        ok = vault_calls_store:provision_preprovisioned_runtime(OwnerConnection, Database, Owner, Runtime),
        {ok, RuntimeConnection} = vault_calls_store:connect(RuntimeUrl),
        try
            {ok, _, [{Count}]} = epgsql:squery(RuntimeConnection, "SELECT count(*) FROM calls"),
            _ = Count,
            {ok, _, [{Flag}]} = epgsql:squery(RuntimeConnection,
                "SELECT count(*) FROM pg_roles WHERE rolname = current_user AND "
                "rolsuper = false AND rolcreatedb = false AND rolcreaterole = false AND "
                "rolreplication = false AND rolbypassrls = false"),
            ?assertEqual(1, to_int(Flag)),
            {error, _} = epgsql:squery(RuntimeConnection, "CREATE TABLE forbidden (id int)"),
            {error, _} = epgsql:squery(RuntimeConnection, "DROP TABLE calls"),
            {error, _} = epgsql:squery(RuntimeConnection, "ALTER TABLE calls ADD COLUMN forbidden int"),
            {error, _} = epgsql:squery(RuntimeConnection, "SELECT * FROM public.schema_migrations"),
            {error, _} = epgsql:squery(RuntimeConnection, "INSERT INTO public.schema_migrations VALUES ('forbidden')"),
            ok
        after
            _ = epgsql:close(RuntimeConnection)
        end
    after
        ok = epgsql:close(OwnerConnection)
    end,
    ok.

with_store(Url, Fun) ->
    {ok, Store} = vault_calls_store:start_link(Url),
    try Fun(Store) after _ = vault_calls_store:stop(Store) end.

apply_init_sql(Connection) ->
    {ok, Sql} = file:read_file(filename:join(code:priv_dir(vault_calls), "migrations/0001_init.sql")),
    script_ok(epgsql:squery(Connection, Sql)).

script_ok(Results) when is_list(Results) ->
    true = lists:all(fun result_ok/1, Results),
    ok;
script_ok(Result) ->
    true = result_ok(Result),
    ok.

result_ok({ok, _, _}) -> true;
result_ok({ok, _}) -> true;
result_ok(_) -> false.

parse_url(Url) ->
    Parsed = uri_string:parse(Url),
    #{host := Host, userinfo := Userinfo, path := <<"/", Database/binary>>} = Parsed,
    [Username, Password] = binary:split(Userinfo, <<":">>),
    #{host => Host, username => Username, password => Password,
      database => Database, port => maps:get(port, Parsed, 5432)}.

make_url(Parsed, Username, Password, Database) ->
    Host = maps:get(host, Parsed),
    Port = integer_to_binary(maps:get(port, Parsed)),
    <<"postgres://", Username/binary, ":", Password/binary, "@", Host/binary, ":", Port/binary,
      "/", Database/binary, "?sslmode=disable">>.

role_sql(Name, Password) ->
    <<"CREATE ROLE ", Name/binary, " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
      "NOREPLICATION NOBYPASSRLS PASSWORD '", Password/binary, "'">>.

is_superuser(Connection) ->
    {ok, _, [{Count}]} = epgsql:squery(Connection,
        "SELECT count(*) FROM pg_roles WHERE rolname = current_user AND rolsuper"),
    to_int(Count) =:= 1.

to_int(Value) when is_binary(Value) -> binary_to_integer(Value);
to_int(Value) when is_integer(Value) -> Value.

sql_ok(Connection, Sql) ->
    case sql_result(Connection, Sql) of
        {ok, _, _} -> ok;
        {ok, _} -> ok;
        Error -> Error
    end.

sql_result(Connection, Sql) ->
    epgsql:squery(Connection, Sql).

restore_env(Key, undefined) -> application:unset_env(vault_calls, Key);
restore_env(Key, {ok, Value}) -> application:set_env(vault_calls, Key, Value).
