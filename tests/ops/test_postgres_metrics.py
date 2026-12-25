"""PostgreSQL monitoring role stays separate and fails without leaking input."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.vps import postgres_metrics as m


class PostgresMetrics(unittest.TestCase):
    def values(self):
        return {f'{d.upper()}_{suffix}': f'synthetic-{d}-{suffix.lower()}-unique'
                for d in m.DOMAINS for suffix in ('DB_PASSWORD', 'RUNTIME_DB_PASSWORD', 'DB_MONITOR_PASSWORD')}

    def test_passwords_fail_closed(self):
        v = self.values()
        for invalid in ('', 'short', 'a' * 24 + "'", v['CHAT_DB_MONITOR_PASSWORD'], v['AUTH_DB_PASSWORD']):
            with self.subTest(invalid_type=len(invalid)), self.assertRaises(RuntimeError) as err:
                m.monitor_passwords({**v, 'AUTH_DB_MONITOR_PASSWORD': invalid})
            if invalid:
                self.assertNotIn(invalid, str(err.exception))

    def test_role_sql_is_bounded_and_only_specific_privileges(self):
        v = self.values()
        sql = m.reconcile_sql('auth', v['AUTH_DB_MONITOR_PASSWORD'])
        self.assertIn("SET log_statement = 'none';", sql)
        self.assertIn("SET log_min_error_statement = 'panic';", sql)
        self.assertIn('NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', sql)
        self.assertIn('GRANT pg_read_all_stats TO vaultmetrics', sql)
        self.assertNotIn('GRANT pg_monitor', sql)
        self.assertIn('unexpected role membership', sql)
        self.assertLessEqual(len(sql.encode()), m.MAX_SQL_BYTES)
        self.assertIn('has_table_privilege', m.VERIFY_APP_PRIVILEGES_SQL)
        self.assertIn('has_sequence_privilege', m.VERIFY_APP_PRIVILEGES_SQL)
        self.assertIn('has_schema_privilege', m.VERIFY_APP_PRIVILEGES_SQL)

    def test_reconcile_sanitizes_errors_and_uses_four_domains(self):
        v = self.values()
        calls = []
        m.reconcile(v, lambda domain, db, sql: calls.append((domain, db, sql)))
        self.assertEqual([(domain, db) for domain, db, _ in calls], [(d, database) for d in m.DOMAINS for database in ('postgres', f'{d}_db')])
        def fail(domain, database, sql):
            raise RuntimeError(sql)
        with self.assertRaisesRegex(RuntimeError, '^could not reconcile PostgreSQL monitoring role$') as err:
            m.reconcile(v, fail)
        self.assertIsNone(err.exception.__cause__)
        for d in m.DOMAINS:
            self.assertNotIn(v[m.password_env_key(d)], str(err.exception))
