# Staged four-domain application and backup adapters (unactivated)

The cutover adapter takes the exact reviewed Kustomize application and job
objects, requires only the expected four Deployments and four migration Jobs,
checks fixed role/Secret references and namespace/labels, and returns narrow
strategic merge DSN patches plus preprovisioned migration Job objects. The
runtime keeps its own domain runtime secret; owner-only migration Jobs no
longer receive the runtime password in preprovisioned mode. Existing
standalone DBs and PVCs are untouched by this source-only module.

The future executor must freeze writers, verify authenticated primary and
schema ownership, copy and compare data, provision exact separate owner/runtime
roles, then execute migration Jobs and switch application URLs in a controlled
maintenance window. The adapter does not validate data or authorize cutover.

The separate short-lived backup client is a restricted, non-root, read-only
PostgreSQL Pod using the one expected owner Secret in the application
namespace, matching only its domain migration policy. It never becomes a
ready Service endpoint and uses a bounded unique per-run name. The argv
builders provide the fixed psql observation (actual authenticated identity
and server address) and pg_dump / pg_restore commands; no password or
shell command appears in the argument list. The runtime must obtain trusted
fresh observations, verify routes and the exact client UID, maintain a
consistent quiesce barrier, require an empty verified target for restoration,
stream encrypted backups without plaintext on disk, compare fingerprints,
and recheck the same primary after each transfer. Database TLS is not claimed
by this adapter; the existing internal transport mode is unchanged. No
production caller, marker, deployment, backup/restore or rollback is
activated here.
