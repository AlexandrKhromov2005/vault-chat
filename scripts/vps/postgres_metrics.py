"""VPS-only PostgreSQL native metrics credentials and role reconciliation.

The module has no imports from the monitoring renderer and performs no I/O by
itself: callers pass the parsed ``.env.vps`` values and, for role
reconciliation, the existing owner/local ``psql`` wrapper.  Errors never include
passwords, SQL or command lines.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
import re
from typing import Any

DOMAINS = ('auth', 'chat', 'media', 'calls')
ROLE = 'vaultmetrics'
SECRET_SUFFIX = '-postgres-metrics'
USER_KEY = 'user'
PASSWORD_KEY = 'password'
DATABASE = 'postgres'
MAX_SQL_BYTES = 4096

_PASSWORD_RE = re.compile(r'[A-Za-z0-9_-]{24,128}\Z')
_GENERIC_RECONCILE_ERROR = 'could not reconcile PostgreSQL monitoring role'


def password_env_key(domain: str) -> str:
    if domain not in DOMAINS:
        raise ValueError('unknown PostgreSQL domain')
    return f'{domain.upper()}_DB_MONITOR_PASSWORD'


def secret_name(domain: str) -> str:
    if domain not in DOMAINS:
        raise ValueError('unknown PostgreSQL domain')
    return f'{domain}{SECRET_SUFFIX}'


def _validated_password(domain: str, value: Any) -> str:
    key = password_env_key(domain)
    if not isinstance(value, str) or not _PASSWORD_RE.fullmatch(value):
        raise RuntimeError(f'{key} is invalid in .env.vps')
    return value


def monitor_passwords(values: Mapping[str, Any]) -> dict[str, str]:
    """Return the four validated domain monitor passwords without logging them."""
    if not isinstance(values, Mapping):
        raise RuntimeError('.env.vps values must be a mapping')
    missing = [password_env_key(domain) for domain in DOMAINS if not values.get(password_env_key(domain))]
    if missing:
        names = ', '.join(missing)
        raise RuntimeError(
            f'{names} is missing in .env.vps; run the idempotent '
            '`scripts/vps.sh init PUBLIC_IP VAULT_IMAGE_TAG` with the existing public IP '
            'and image tag before upgrading to add it without replacing existing credentials'
        )
    passwords = {
        domain: _validated_password(domain, values.get(password_env_key(domain)))
        for domain in DOMAINS
    }
    app_passwords = {values.get(f'{domain.upper()}_{suffix}') for domain in DOMAINS
                     for suffix in ('DB_PASSWORD', 'RUNTIME_DB_PASSWORD')}
    if len(set(passwords.values())) != len(DOMAINS) or set(passwords.values()) & app_passwords:
        raise RuntimeError('PostgreSQL monitor credentials must be distinct from each other and application credentials')
    return passwords


def secret_entries(values: Mapping[str, Any]) -> dict[str, dict[str, bytes]]:
    """Build only the dedicated monitor-only Secret payloads for the four domains."""
    passwords = monitor_passwords(values)
    return {
        secret_name(domain): {
            USER_KEY: ROLE.encode('utf-8'),
            PASSWORD_KEY: passwords[domain].encode('utf-8'),
        }
        for domain in DOMAINS
    }


def reconcile_sql(domain: str, password: str) -> str:
    """Return bounded psql stdin SQL that creates or reconciles only vaultmetrics."""
    if domain not in DOMAINS:
        raise ValueError('unknown PostgreSQL domain')
    validated = _validated_password(domain, password)
    sql = (
        "SET log_statement = 'none';\n"
        "SET log_min_error_statement = 'panic';\n"
        "SET password_encryption = 'scram-sha-256';\n"
        'DO $vault$\n'
        'DECLARE\n'
        '  role_oid oid;\n'
        '  unexpected text;\n'
        'BEGIN\n'
        '  SELECT oid INTO role_oid FROM pg_catalog.pg_roles WHERE rolname = \'vaultmetrics\';\n'
        '  IF role_oid IS NOT NULL THEN\n'
        '    SELECT string_agg(r.rolname, \', \' ORDER BY r.rolname) INTO unexpected\n'
        '      FROM pg_catalog.pg_auth_members m\n'
        '      JOIN pg_catalog.pg_roles r ON r.oid = m.roleid\n'
        '     WHERE m.member = role_oid AND r.rolname <> \'pg_read_all_stats\';\n'
        '    IF unexpected IS NOT NULL THEN\n'
        '      RAISE EXCEPTION \'unexpected role membership\';\n'
        '    END IF;\n'
        '    SELECT string_agg(r.rolname, \', \' ORDER BY r.rolname) INTO unexpected\n'
        '      FROM pg_catalog.pg_auth_members m\n'
        '      JOIN pg_catalog.pg_roles r ON r.oid = m.member\n'
        '     WHERE m.roleid = role_oid;\n'
        '    IF unexpected IS NOT NULL THEN\n'
        '      RAISE EXCEPTION \'unexpected role membership\';\n'
        '    END IF;\n'
        '  END IF;\n'
        '  IF role_oid IS NULL THEN\n'
        f'    EXECUTE format(\'CREATE ROLE vaultmetrics LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
        f'NOREPLICATION NOBYPASSRLS INHERIT PASSWORD %L\', \'{validated}\');\n'
        '  ELSE\n'
        f'    EXECUTE format(\'ALTER ROLE vaultmetrics WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
        f'NOREPLICATION NOBYPASSRLS INHERIT PASSWORD %L\', \'{validated}\');\n'
        '  END IF;\n'
        '  EXECUTE \'GRANT pg_read_all_stats TO vaultmetrics\';\n'
        'END\n'
        '$vault$;\n'
    )
    if len(sql.encode('utf-8')) > MAX_SQL_BYTES:
        raise RuntimeError('PostgreSQL monitor role statement exceeds the input bound')
    return sql



# Reject a pre-existing monitoring identity with direct grants as well as
# unexpected memberships. Do not silently revoke permissions on an existing
# database: require an operator to resolve inconsistent state before rollout.
VERIFY_APP_PRIVILEGES_SQL = """
DO $vault$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_%'
          AND ((c.relkind IN ('r', 'p', 'v', 'm', 'f') AND
                has_table_privilege('vaultmetrics', c.oid,
                    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) OR
               (c.relkind = 'S' AND has_sequence_privilege('vaultmetrics', c.oid,
                    'USAGE,SELECT,UPDATE')))
    ) OR EXISTS (
        SELECT 1 FROM pg_namespace n
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_%'
          AND has_schema_privilege('vaultmetrics', n.oid, 'CREATE')
    ) THEN
        RAISE EXCEPTION 'monitor role has unexpected application privileges';
    END IF;
END
$vault$;
"""

def reconcile(values: Mapping[str, Any], run_psql: Callable[[str, str, str], Any]) -> None:
    """Reconcile the monitor role after each database has become ready.

    ``run_psql`` is the existing owner/local psql wrapper and receives
    ``(service, database, sql)``.  Any failure is replaced by a generic error so
    a secret, SQL text or command line can never leak through the exception.
    """
    if not callable(run_psql):
        raise TypeError('run_psql must be callable')
    passwords = monitor_passwords(values)
    for domain in DOMAINS:
        failed = False
        try:
            sql = reconcile_sql(domain, passwords[domain])
            run_psql(domain, DATABASE, sql)
            run_psql(domain, f"{domain}_db", VERIFY_APP_PRIVILEGES_SQL)
        except Exception:
            failed = True
        if failed:
            raise RuntimeError(_GENERIC_RECONCILE_ERROR)


def read_env_values(path: str | Path) -> dict[str, str]:
    try:
        text = Path(path).read_text(encoding='utf-8')
    except (OSError, UnicodeError):
        raise RuntimeError('.env.vps is missing or unreadable') from None
    values: dict[str, str] = {}
    for line in text.splitlines():
        if line and not line.startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            values[key] = value
    return values


def check_env_file(path: str | Path) -> None:
    monitor_passwords(read_env_values(path))


def main(argv: list[str] | None = None) -> int:
    import sys
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 2 or arguments[0] not in ('check-env', 'preflight'):
        sys.stderr.write('Usage: postgres_metrics.py check-env .env.vps\n')
        return 2
    try:
        check_env_file(arguments[1])
    except Exception as error:
        sys.stderr.write(f'{error}\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())


__all__ = [
    'DATABASE',
    'DOMAINS',
    'MAX_SQL_BYTES',
    'PASSWORD_KEY',
    'ROLE',
    'SECRET_SUFFIX',
    'USER_KEY',
    'check_env_file',
    'main',
    'monitor_passwords',
    'password_env_key',
    'read_env_values',
    'reconcile',
    'reconcile_sql',
    'secret_entries',
    'secret_name',
]
