"""A green result must refer to the committed source actually tested."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('verification', ROOT / 'scripts/dev/verification.py')
TOOLS = {'tools': 'pinned', 'docker_endpoint': 'unix:///tmp/vault-fixture.sock'}
verification = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verification)


class Verification(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.logs = tempfile.TemporaryDirectory()
        self.addCleanup(self.logs.cleanup)
        self.root = Path(self.temporary.name)
        self.git('init', '-q', '-b', 'feature/test')
        self.git('config', 'user.name', 'Test')
        self.git('config', 'user.email', 'test@example.invalid')
        (self.root / 'source').write_text('original\n')
        self.commit()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True).strip()

    def commit(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'test: source')

    def run_checks(self, action=None, code=0, profile=verification.FULL):
        make_directory = tempfile.mkdtemp
        def check(snapshot, environment, log, actual_profile=verification.FULL):
            self.assertEqual(actual_profile, profile)
            self.assertEqual((snapshot / 'source').read_text(), 'original\n')
            self.assertFalse((snapshot / '.env').exists())
            self.assertNotIn('GH_TOKEN', environment)
            if action:
                action(snapshot)
            return code
        with patch.dict(os.environ, {'GH_TOKEN': 'do-not-copy'}), \
                patch.object(verification, 'inventory', return_value=TOOLS), \
                patch.object(verification.tempfile, 'mkdtemp', side_effect=lambda **kw: make_directory(dir=self.logs.name, **kw)), \
                patch.object(verification, 'execute_checks', side_effect=check):
            return verification.verify(self.root, profile)

    def test_snapshot_does_not_include_working_secrets(self):
        (self.root / '.gitignore').write_text('.env\n')
        self.commit()
        (self.root / '.env').write_text('private configuration')
        receipt = self.run_checks()
        self.assertEqual(receipt['commit'], self.git('rev-parse', 'HEAD'))
        verification.require_receipt(self.root, receipt['commit'], TOOLS)

    def test_private_snapshot_tracks_executable_modes_under_restrictive_umask(self):
        (self.root / '.gitignore').write_text('.env\n')
        executable = self.root / 'entrypoint.sh'
        executable.write_text('#!/bin/sh\nexit 0\n')
        executable.chmod(0o700)
        self.commit()
        (self.root / '.env').write_text('private configuration')
        def check(snapshot):
            self.assertEqual(snapshot.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual((snapshot / 'entrypoint.sh').stat().st_mode & 0o777, 0o755)
            self.assertEqual((snapshot / 'source').stat().st_mode & 0o777, 0o644)
            self.assertFalse((snapshot / '.env').exists())
        previous = os.umask(0o077)
        try:
            self.run_checks(check)
            # The verifier must not change its caller's process umask.
            self.assertEqual(os.umask(0o077), 0o077)
        finally:
            os.umask(previous)
        self.assertEqual(executable.stat().st_mode & 0o777, 0o700)

    def test_source_change_during_checks_cannot_receive_a_green_receipt(self):
        def edit(_):
            (self.root / 'source').write_text('untested\n')
        with self.assertRaisesRegex(ValueError, 'changed|dirty'):
            self.run_checks(edit)
        self.assertFalse(list((self.root / '.git/vault-verification').glob('*.json')))

    def test_snapshot_change_also_invalidates_the_result(self):
        def edit(snapshot):
            (snapshot / 'source').write_text('changed by a check')
        with self.assertRaisesRegex(ValueError, 'snapshot|dirty'):
            self.run_checks(edit)

    def test_failed_rerun_removes_an_old_success(self):
        receipt = self.run_checks()
        with self.assertRaisesRegex(ValueError, 'failed'):
            self.run_checks(code=1)
        with self.assertRaisesRegex(ValueError, 'verification'):
            verification.require_receipt(self.root, receipt['commit'], TOOLS)

    def test_fast_receipt_never_authorizes_full_or_default_push(self):
        receipt = self.run_checks(profile=verification.FAST)
        sha = receipt['commit']
        self.assertEqual(receipt['profile'], verification.FAST)
        self.assertEqual(receipt['fuzz'], 'seed-corpus-replay-only')
        self.assertTrue(any('mutation fuzzing' in x for x in receipt['excluded']))
        verification.require_receipt(self.root, sha, TOOLS, verification.FAST)
        self.assertNotEqual(verification.receipt_path(self.root, sha), verification.receipt_path(self.root, sha, verification.FAST))
        with self.assertRaises(ValueError):
            verification.require_receipt(self.root, sha, TOOLS)
        line = f'refs/heads/test {sha} refs/heads/test {"0"*40}\n'
        with self.assertRaises(ValueError):
            verification.verify_push(self.root, [line], TOOLS)
        verification.receipt_path(self.root, sha).write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, 'profile differs'):
            verification.require_receipt(self.root, sha, TOOLS)

    def test_full_scope_is_explicit_and_never_uses_fast_receipt_path(self):
        receipt = self.run_checks()
        sha = receipt['commit']
        self.assertEqual(receipt['profile'], verification.FULL)
        self.assertEqual(receipt['fuzz'], '10s-per-target')
        self.assertFalse(any('mutation fuzzing' in x for x in receipt['excluded']))
        verification.require_receipt(self.root, sha, TOOLS)
        with self.assertRaises(ValueError):
            verification.require_receipt(self.root, sha, TOOLS, verification.FAST)

    def test_overlapping_rerun_invalidates_both_previous_success_receipts(self):
        sha = self.run_checks()['commit']
        self.run_checks(profile=verification.FAST)
        # A non-fuzz-only result never revives older full evidence. Both logs
        # remain available for benchmarking, but only the latest profile is green.
        with self.assertRaises(ValueError):
            verification.require_receipt(self.root, sha, TOOLS)
        with self.assertRaisesRegex(ValueError, 'failed'):
            self.run_checks(code=1)
        for profile in (verification.FULL, verification.FAST):
            with self.assertRaises(ValueError):
                verification.require_receipt(self.root, sha, TOOLS, profile)
        self.run_checks()
        with self.assertRaisesRegex(ValueError, 'failed'):
            self.run_checks(code=1, profile=verification.FAST)
        for profile in (verification.FULL, verification.FAST):
            with self.assertRaises(ValueError):
                verification.require_receipt(self.root, sha, TOOLS, profile)

    def test_fast_publish_is_only_fast_status_default_publish_and_merge_refuse(self):
        sha = self.run_checks(profile=verification.FAST)['commit']
        actual_output = verification.output
        def output(args, *extra, **kw):
            if args == ['git', 'rev-parse', '--show-toplevel']:
                return str(self.root)
            if args[0] == 'gh':
                self.assertEqual(args[1:3], ['repo', 'view'])
                return 'fixture/repository'
            return actual_output(args, *extra, **kw)
        actual_run = verification.subprocess.run
        gh_calls = []
        def run(args, *extra, **kw):
            if args[0] == 'gh':
                gh_calls.append(args)
                return subprocess.CompletedProcess(args, 0)
            return actual_run(args, *extra, **kw)
        with patch.dict(os.environ, {}), patch.object(verification, 'output', side_effect=output), \
                patch.object(verification, 'inventory', return_value=TOOLS), \
                patch.object(verification.subprocess, 'run', side_effect=run):
            with patch.object(sys, 'argv', ['verification.py', 'publish-fast']):
                verification.main()
            self.assertEqual(len(gh_calls), 1)
            args = gh_calls.pop()
            self.assertIn(f'repos/fixture/repository/statuses/{sha}', args)
            self.assertIn('context=vault/local-ci-fast', args)
            self.assertNotIn('context=vault/local-ci', args)
            for argv in (['publish'], ['merge', '123']):
                with patch.object(sys, 'argv', ['verification.py', *argv]), self.assertRaises(ValueError):
                    verification.main()
            self.assertEqual(gh_calls, [])

    def test_unknown_profile_refused_before_any_fixture_or_receipt(self):
        with patch.object(verification.subprocess, 'check_output') as observe, \
                patch.object(verification, 'run_process') as mutate:
            with self.assertRaisesRegex(ValueError, 'unknown verification profile'):
                verification.execute_checks(self.root, {}, io.StringIO(), 'unknown')
            observe.assert_not_called();mutate.assert_not_called()

    def test_fast_command_selects_only_fast_checks_and_propagates_failure(self):
        calls = []
        def run(args, **kw):
            calls.append(args)
            return subprocess.CompletedProcess(args, 7 if args == ['xmake', 'ci-checks-fast'] else 0)
        def capture(args, **kw):
            return '127.0.0.1:12345' if 'port' in args else ''
        with patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process', side_effect=run):
            self.assertEqual(verification.execute_checks(self.root, {}, io.StringIO(), verification.FAST), 7)
        self.assertIn(['xmake', 'ci-checks-fast'], calls)
        self.assertNotIn(['xmake', 'ci-checks'], calls)
        self.assertIn('down', calls[-2])

    def test_another_commit_or_tool_change_is_not_covered(self):
        receipt = self.run_checks()
        with self.assertRaisesRegex(ValueError, 'tools'):
            verification.require_receipt(self.root, receipt['commit'], {'tools': 'changed'})
        (self.root / 'source').write_text('next\n')
        self.commit()
        with self.assertRaisesRegex(ValueError, 'verification'):
            verification.require_receipt(self.root, self.git('rev-parse', 'HEAD'), TOOLS)

    def test_expired_receipts_are_rejected(self):
        receipt = self.run_checks()
        receipt['completed_at'] = 0
        verification.receipt_path(self.root, receipt['commit']).write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, 'expired'):
            verification.require_receipt(self.root, receipt['commit'], TOOLS)

    def test_changed_log_cannot_be_published_as_evidence(self):
        receipt = self.run_checks()
        Path(receipt['log']).write_text('replaced evidence')
        with self.assertRaisesRegex(ValueError, 'log'):
            verification.require_receipt(self.root, receipt['commit'], TOOLS)

    def test_dirty_checkout_is_rejected_before_checks(self):
        (self.root / 'source').write_text('uncommitted')
        with patch.object(verification, 'execute_checks') as check:
            with self.assertRaisesRegex(ValueError, 'dirty'):
                verification.verify(self.root)
            check.assert_not_called()

    def test_parallel_checks_cannot_overwrite_each_others_result(self):
        def second_run(_):
            with self.assertRaisesRegex(ValueError, 'already running'):
                verification.verify(self.root)
        self.run_checks(second_run)

    def test_push_requires_receipts_for_every_pushed_tip(self):
        receipt = self.run_checks()
        sha = receipt['commit']
        line = f'refs/heads/test {sha} refs/heads/test {"0"*40}\n'
        verification.verify_push(self.root, [line], TOOLS)
        with self.assertRaisesRegex(ValueError, 'tools'):
            verification.verify_push(self.root, [line], {'tools': 'changed'})
        verification.verify_push(self.root, [f'delete {"0"*40} refs/heads/test {sha}\n'], {})

    def test_merge_requires_current_head_and_independent_approval(self):
        base = {'state': 'OPEN', 'isDraft': False, 'reviewDecision': 'APPROVED', 'headRefOid': 'a'*40}
        verification.merge_policy(base, 'a'*40)
        for change in ({'reviewDecision': ''}, {'isDraft': True}, {'headRefOid': 'b'*40}):
            with self.assertRaises(ValueError):
                verification.merge_policy(dict(base, **change), 'a'*40)

    def test_environment_drops_production_and_external_test_endpoints(self):
        with patch.dict(os.environ, {'AWS_SECRET_ACCESS_KEY': 'secret', 'AUTH_DATABASE_URL': 'production',
                                   'VAULT_CHAT_TEST_DATABASE_URL': 'external', 'GOFLAGS': '-unsafe',
                                   'CI_POSTGRES_PASSWORD': 'fixed'}):
            env = verification.check_environment()
        for name in ('AWS_SECRET_ACCESS_KEY', 'AUTH_DATABASE_URL', 'VAULT_CHAT_TEST_DATABASE_URL',
                     'GOFLAGS', 'CI_POSTGRES_PASSWORD'):
            self.assertNotIn(name, env)

    def test_receipt_bound_local_vulndb_reaches_the_isolated_checks(self):
        tools = dict(TOOLS, govulndb={'url': 'file:///tmp/official-vulndb', 'sha256': 'snapshot'})
        env = verification.check_environment(tools)
        self.assertEqual(env['GOVULNDB'], 'file:///tmp/official-vulndb')

    def test_existing_docker_namespace_is_never_started_or_cleaned(self):
        with patch.object(verification.subprocess, 'check_output', return_value='existing'), \
                patch.object(verification, 'run_process') as mutate:
            with self.assertRaisesRegex(ValueError, 'already exists'):
                verification.execute_checks(self.root, {}, io.StringIO())
            mutate.assert_not_called()

    def test_partial_fixture_start_failure_still_cleans_only_owned_project(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            if 'up' in args:
                raise subprocess.CalledProcessError(1, args)
        with patch.object(verification.subprocess, 'check_output', return_value=''), \
                patch.object(verification, 'run_process', side_effect=run):
            with self.assertRaises(subprocess.CalledProcessError):
                verification.execute_checks(self.root, {}, io.StringIO())
        self.assertEqual(len(calls), 4)
        self.assertIn('down', calls[-2])
        self.assertEqual(calls[-1], ['docker', 'image', 'rm', 'vault-chat/ci-minio:' + calls[0][3]])
        self.assertEqual(calls[0][3], calls[1][3])
        self.assertTrue(calls[1][3].startswith('vault-ci-'))

    def test_existing_image_tag_is_never_reused_or_removed(self):
        def capture(args, **kwargs):
            if args[:3] == ['docker', 'image', 'ls']:
                return 'sha256:existing'
            return '127.0.0.1:12345' if 'port' in args else ''
        with patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process') as mutate:
            with self.assertRaisesRegex(ValueError, 'already exists'):
                verification.execute_checks(self.root, {}, io.StringIO())
            mutate.assert_not_called()

    def test_checks_remove_their_own_minio_image_and_nothing_else(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0)
        def capture(args, **kwargs):
            return '127.0.0.1:12345' if 'port' in args else ''
        with patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process', side_effect=run):
            self.assertEqual(verification.execute_checks(self.root, {}, io.StringIO()), 0)
        project = calls[0][3]
        self.assertIn('down', calls[-2])
        self.assertNotIn('--rmi', calls[-2])
        self.assertEqual(calls[-1], ['docker', 'image', 'rm', 'vault-chat/ci-minio:' + project])
        self.assertEqual(sum(args[:2] == ['docker', 'image'] for args in calls), 1)

    def test_image_removal_failure_does_not_change_the_check_result(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 1 if args[:3] == ['docker', 'image', 'rm'] else 0)
        def capture(args, **kwargs):
            return '127.0.0.1:12345' if 'port' in args else ''
        with patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process', side_effect=run):
            self.assertEqual(verification.execute_checks(self.root, {}, io.StringIO()), 0)
        self.assertEqual(calls[-1][:3], ['docker', 'image', 'rm'])

    def test_failed_fixture_cleanup_still_removes_the_image(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            if 'down' in args:
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)
        def capture(args, **kwargs):
            return '127.0.0.1:12345' if 'port' in args else ''
        with patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process', side_effect=run):
            with self.assertRaises(subprocess.CalledProcessError):
                verification.execute_checks(self.root, {}, io.StringIO())
        self.assertEqual(calls[-1], ['docker', 'image', 'rm', 'vault-chat/ci-minio:' + calls[0][3]])

    def test_removed_image_is_the_one_compose_builds(self):
        compose = (ROOT / 'deployments/docker-compose.ci.yml').read_text()
        self.assertEqual(compose.count('image: ' + verification.CI_MINIO_IMAGE + ':${CI_IMAGE_TAG:?'), 2)

    def test_ci_compose_requires_a_generated_postgres_password(self):
        compose = (ROOT / 'deployments/docker-compose.ci.yml').read_text()
        self.assertIn('POSTGRES_PASSWORD: ${CI_POSTGRES_PASSWORD:?', compose)
        self.assertNotIn('${CI_POSTGRES_PASSWORD:-', compose)
        self.assertNotIn('POSTGRES_PASSWORD: auth', compose)
        self.assertNotIn('auth:auth@', compose)
        self.assertNotIn('auth:auth@', (ROOT / 'scripts/dev/verification.py').read_text())

    def test_generated_postgres_password_scopes_compose_and_test_environment(self):
        password = '0123456789abcdef' * 3
        calls = []

        def token_hex(size):
            self.assertIn(size, (8, 24))
            return 'fixtureproject' if size == 8 else password

        def capture(args, **kwargs):
            calls.append((args, kwargs['env']))
            if 'port' not in args:
                return ''
            return '127.0.0.1:9000' if 'minio' in args else '127.0.0.1:12345'

        def run(args, **kwargs):
            calls.append((args, kwargs['env']))
            return subprocess.CompletedProcess(args, 0)

        inherited = {'CI_POSTGRES_PASSWORD': 'stale', 'CI_IMAGE_TAG': 'stale',
                     'VAULT_CHAT_TEST_DATABASE_URL': 'external', 'PATH': '/usr/bin'}
        log = io.StringIO()
        with patch.object(verification.secrets, 'token_hex', side_effect=token_hex), \
                patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process', side_effect=run):
            self.assertEqual(verification.execute_checks(self.root, inherited, log), 0)
        self.assertNotIn(password, log.getvalue())
        self.assertEqual(inherited['CI_POSTGRES_PASSWORD'], 'stale')
        self.assertEqual(inherited['VAULT_CHAT_TEST_DATABASE_URL'], 'external')
        for args, env in calls:
            self.assertNotIn(password, ' '.join(args))
            if 'compose' in args:
                self.assertEqual(env['CI_POSTGRES_PASSWORD'], password)
                self.assertEqual(env['CI_IMAGE_TAG'], 'vault-ci-fixtureproject')
                self.assertNotIn('VAULT_CHAT_TEST_DATABASE_URL', env)
            else:
                self.assertNotIn('CI_POSTGRES_PASSWORD', env)
        checks_env = next(env for args, env in calls if args[:2] == ['xmake', 'ci-checks'])
        self.assertNotIn('CI_POSTGRES_PASSWORD', checks_env)
        for variable, database in [('DATABASE', 'auth_test'), ('CHAT_DATABASE', 'chat_test'),
                                   ('MEDIA_DATABASE', 'media_test'), ('CALLS_DATABASE', 'calls_test')]:
            self.assertEqual(
                checks_env['VAULT_CHAT_TEST_' + variable + '_URL'],
                f'postgres://auth:{password}@127.0.0.1:12345/{database}?sslmode=disable')
        self.assertEqual(checks_env['VAULT_CHAT_TEST_MEDIA_S3_ENDPOINT'], '127.0.0.1:9000')
        self.assertEqual(checks_env['VAULT_CHAT_TEST_SCOPED_S3'], '1')
        down_env = next(env for args, env in calls if 'down' in args)
        self.assertEqual(down_env['CI_POSTGRES_PASSWORD'], password)
        self.assertNotIn('VAULT_CHAT_TEST_DATABASE_URL', down_env)
        self.assertEqual(next(args for args, _ in calls if args[:2] == ['docker', 'image'] and args[2] == 'rm'),
                         ['docker', 'image', 'rm', 'vault-chat/ci-minio:vault-ci-fixtureproject'])

    def test_each_run_generates_a_fresh_postgres_password(self):
        passwords = iter(['a' * 48, 'b' * 48])
        seen = set()

        def token_hex(size):
            return 'fixtureproject' if size == 8 else next(passwords)

        def capture(args, **kwargs):
            return '127.0.0.1:12345' if 'port' in args else ''

        def run(args, **kwargs):
            if kwargs['env'].get('CI_POSTGRES_PASSWORD'):
                seen.add(kwargs['env']['CI_POSTGRES_PASSWORD'])
            return subprocess.CompletedProcess(args, 0)

        with patch.object(verification.secrets, 'token_hex', side_effect=token_hex), \
                patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process', side_effect=run):
            for _ in range(2):
                self.assertEqual(verification.execute_checks(self.root, {}, io.StringIO()), 0)
        self.assertEqual(seen, {'a' * 48, 'b' * 48})

    def test_deadline_stops_descendants_before_fixture_cleanup(self):
        pidfile = Path(self.logs.name) / 'child.pid'
        program = '''import pathlib, signal, subprocess, sys, time
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
def stop(*_):
    child.wait(timeout=5)
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
pathlib.Path(sys.argv[1]).write_text(str(child.pid))
time.sleep(60)
'''
        with self.assertRaises(subprocess.TimeoutExpired):
            verification.run_process([sys.executable, '-c', program, str(pidfile)], timeout=1)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pidfile.read_text()), 0)

    def test_one_shot_provisioner_is_not_waited_on_as_a_running_service(self):
        def capture(args, **kwargs):
            return '127.0.0.1:12345' if 'port' in args else ''
        with patch.object(verification.subprocess, 'check_output', side_effect=capture), \
                patch.object(verification, 'run_process', return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(verification.execute_checks(self.root, {}, io.StringIO()), 0)
        commands = [call.args[0] for call in run.call_args_list]
        up = next(args for args in commands if 'up' in args)
        self.assertEqual(up[-2:], ['postgres', 'minio'])
        self.assertTrue(any(args[-4:] == ['run', '--rm', '--no-deps', 's3-init'] for args in commands))


if __name__ == '__main__':
    unittest.main()
