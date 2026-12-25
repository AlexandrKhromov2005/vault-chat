# Preprovisioned runtime roles (opt-in)

This mode is source-only and disabled by default. Existing deployment manifests
do not set it, and it is not activated in production. The default `managed`
mode retains the existing behavior: the migration job creates/alters the
runtime role, sets its password, removes its parent memberships and grants
object privileges.

## Modes

The Go migration job reads `MIGRATION_RUNTIME_MODE`; the Calls migration job
reads `CALLS_RUNTIME_ROLE_MODE`. Values are case-sensitive:

- unset: `managed` (default);
- `managed`: existing standalone behavior;
- `preprovisioned`: verify operator-precreated roles and only apply object
  grants/revokes.

An explicitly empty or unknown value is rejected. There is no fallback from
`preprovisioned` to `managed`. In preprovisioned mode no runtime password is
required, and a supplied `MIGRATION_RUNTIME_PASSWORD` or
`CALLS_RUNTIME_DB_PASSWORD` is not used or changed. Missing passwords in
managed mode keep the existing Go error and Calls behavior. Preprovisioned
Calls does not take the managed mode's absent-password early return: it always
validates and applies grants.

## Domain identities

Each migration job must connect as its owner login to its own logical database:

| Service | Database | Owner login | Runtime role |
| --- | --- | --- | --- |
| Auth | `auth_db` | `auth` | `auth_app` |
| Chat | `chat_db` | `chat` | `chat_app` |
| Media | `media_db` | `media` | `media_app` |
| Calls | `calls_db` | `calls` | `calls_app` |

## Operator preprovisioning

Run these steps as a cluster administrator, not from the application
containers. Keep passwords in the operator's secret store and set them through
a secure interactive channel (for example `\password` in `psql`); do not commit
credentials or put them in deployment manifests.

1. Create each owner login with a login password and
   `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`.
2. Create each runtime role separately with `LOGIN NOSUPERUSER NOCREATEDB
   NOCREATEROLE NOREPLICATION NOBYPASSRLS` and a separate password. Grant it no
   roles or memberships and give it ownership of no database, schema, table,
   sequence, function, type or extension.
3. Create each logical database owned by its owner login (or assign ownership
   to it). The owner login must be able to connect to and run DDL/migrations in
   that database, but must not be able to create or manage global roles.
4. Neither owner nor runtime role may have any role memberships, in either
   direction. Do not make the runtime role an object or database owner. The
   migration verifies memberships in both directions and runtime ownership using
   `pg_shdepend` plus database, schema, relation, routine, type and extension
   catalog ownership.
5. Before running any migration, revoke public CONNECT on **all four** logical
   databases, and grant CONNECT only to the matching owner and runtime. Verify
   neither role has CONNECT on the other service databases.

Illustrative role/database SQL (passwords are deliberately not literal):

```sql
CREATE ROLE auth LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE auth_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE auth_db OWNER auth;
REVOKE ALL ON DATABASE auth_db FROM PUBLIC;
GRANT CONNECT ON DATABASE auth_db TO auth, auth_app;
-- Repeat separately for chat/chat_app/chat_db, media/media_app/media_db,
-- and calls/calls_app/calls_db. Set passwords interactively with \password.
```

## Preprovisioned checks and grants

Every preprovisioned migration fails closed unless all checks pass:

- `current_database()` and `current_user`/`session_user` match the expected
  domain row above;
- the owner login exists, can log in and has none of the elevated role flags;
- the exact runtime role exists with `LOGIN` and
  `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`;
- the migration login owns its database, both logins lack role memberships
  and CONNECT privileges on other service databases, and the runtime role
  owns no database objects.

The Go job validates this identity and role safety before applying migrations,
then revalidates inside the provisioning transaction. Calls validates before
DDL and revalidates before grants, within an enclosing transaction. No code path creates, alters, resets the password of, or revokes
memberships from the runtime role.

Only object privileges are adjusted, matching managed provisioning: database
connect, schema usage, table DML, sequence usage/select, plus the public
database/schema hardening. The Go migration history table `schema_migrations` is revoked from the runtime
role; Calls currently has no such table and conditionally revokes access if
it exists in a future schema. For Auth, `DELETE` remains revoked on `devices`, `device_trust_states`
and `mls_key_packages` to preserve tombstone protections.

## Failure behavior and activation

Wrong database/user, a missing runtime role, an unsafe role flag, a membership
or owned object, and an explicit empty/unknown mode all fail the migration.
Go returns an error before applying migrations for the prevalidation failure
and before grants for the transactional recheck; Calls returns
`{error, unavailable}`. The job never falls back to managed role creation.

Before enabling, an operator must precreate and verify all four role pairs,
audit ownership/memberships, and run the migration job with the mode variable
on a disposable or staged cluster first. Keep the mode unset until that check
is complete; the committed Compose and Kubernetes manifests remain unchanged.
