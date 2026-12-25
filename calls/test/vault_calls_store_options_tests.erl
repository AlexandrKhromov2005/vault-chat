-module(vault_calls_store_options_tests).
-moduledoc "Pure connection-option parser checks; live CNPG TLS acceptance remains pending.".

%% These tests exercise parser and option construction only. They do not claim
%% OTP runtime certificate/hostname verification. A future integration test
%% must use a disposable PostgreSQL endpoint with a CA-signed server certificate
%% and prove: correct CA/hostname succeeds through epgsql; wrong CA fails;
%% wrong hostname fails; and a plaintext endpoint is refused through epgsql.

-include_lib("eunit/include/eunit.hrl").

-define(HOST, "calls-postgres-ha-rw.vault-cnpg-calls.svc.cluster.local").
-define(VERIFY_URL,
    <<"postgres://calls_app:secret@calls-postgres-ha-rw.vault-cnpg-calls.svc.cluster.local:5432/"
      "calls_db?sslmode=verify-full&sslrootcert=/etc/vault-db-ca/ca.crt">>).

verify_full_options_test() ->
    {ok, Options} = vault_calls_store:connection_options(?VERIFY_URL),
    ?assertEqual(?HOST, maps:get(host, Options)),
    ?assertEqual("calls_app", maps:get(username, Options)),
    ?assertEqual(<<"secret">>, maps:get(password, Options)),
    ?assertEqual("calls_db", maps:get(database, Options)),
    ?assertEqual(5432, maps:get(port, Options)),
    ?assertEqual(2000, maps:get(timeout, Options)),
    ?assertEqual(128, maps:get(socket_active, Options)),
    ?assertEqual(required, maps:get(ssl, Options)),
    ?assertEqual([
        {verify, verify_peer},
        {cacertfile, "/etc/vault-db-ca/ca.crt"},
        {server_name_indication, ?HOST}
    ], maps:get(ssl_opts, Options)),
    ?assertEqual(false, lists:keymember(verify_fun, 1, maps:get(ssl_opts, Options))).

standalone_disable_options_remain_compatible_test() ->
    {ok, Options} = vault_calls_store:connection_options(
        <<"postgres://calls:calls_secret@calls-postgres:5432/calls_db?sslmode=disable">>),
    ?assertEqual(#{host => "calls-postgres",
                   username => "calls",
                   password => <<"calls_secret">>,
                   database => "calls_db",
                   port => 5432,
                   timeout => 2000,
                   ssl => false,
                   socket_active => 128}, Options),
    ?assertEqual(false, maps:is_key(ssl_opts, Options)).

custom_port_and_colon_password_are_preserved_test() ->
    {ok, Options} = vault_calls_store:connection_options(
        <<"postgres://calls_app:a:b@db.example:15432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/vault-db-ca/ca.crt">>),
    ?assertEqual("db.example", maps:get(host, Options)),
    ?assertEqual(<<"a:b">>, maps:get(password, Options)),
    ?assertEqual(15432, maps:get(port, Options)),
    ?assertEqual(required, maps:get(ssl, Options)).

invalid_urls_test_() ->
    Invalid = [
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=require">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=prefer">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-ca">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-full">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/other/ca.crt">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslrootcert=/etc/vault-db-ca/ca.crt&"
          "sslmode=verify-full">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/vault-db-ca/ca.crt&sslmode=verify-full">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/vault-db-ca/ca.crt&foo=bar">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=disable&"
          "sslrootcert=/etc/vault-db-ca/ca.crt">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=disable&foo=bar">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/vault-db-ca/ca.crt%20">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/vault-db-ca/ca.crt#fragment">>,
        <<"postgres://calls_app:secret@/calls_db?sslmode=disable">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/?sslmode=disable">>,
        <<"postgres://calls_app@calls-postgres:5432/calls_db?sslmode=disable">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db/extra?sslmode=disable">>,
        <<"postgres://calls_app:secret@bad host:5432/calls_db?sslmode=disable">>,
        <<"postgres://calls_app:secret@-bad.example:5432/calls_db?sslmode=disable">>,
        <<"postgres://calls_app:secret@127.0.0.1:5432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/vault-db-ca/ca.crt%00">>,
        <<"mysql://calls_app:secret@calls-postgres:5432/calls_db?sslmode=disable">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=Disable">>,
        <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=verify-full&"
          "sslrootcert=/etc/vault-db-ca/ca.crt&sslmode=verify-full">>,
        <<"not a url">>,
        <<>>
    ],
    [?_assertEqual(error, vault_calls_store:connection_options(Url)) || Url <- Invalid].

invalid_connect_fails_closed_without_credentials_test() ->
    Url = <<"postgres://calls_app:secret@calls-postgres:5432/calls_db?sslmode=require">>,
    ?assertEqual({error, badarg}, vault_calls_store:connect(Url)).
