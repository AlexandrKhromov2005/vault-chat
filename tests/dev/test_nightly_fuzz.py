"""Pure synthetic tests: no Go, network, or actual fuzz run."""
import importlib.util
import os
import stat
from types import SimpleNamespace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('nightly_fuzz', ROOT / 'scripts/dev/nightly_fuzz.py')
nightly = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = nightly
SPEC.loader.exec_module(nightly)


class DiscoveryTests(unittest.TestCase):
    def test_exact_xmake_pattern_and_both_test_file_lists(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            package = root / 'internal' / 'example'
            package.mkdir(parents=True)
            (package / 'a_test.go').write_text('package example\nfunc FuzzOne(f *testing.F) {}\nfunc TestOther(t *testing.T) {}\n')
            (package / 'b_test.go').write_text('package example_test\nfunc FuzzTwo_2(f *testing.F) {}\n')
            listing = f'module/internal/example|{package}|a_test.go,b_test.go'
            found = nightly.discover(root, listing)
            self.assertEqual([(t.package, t.name) for t in found],
                             [('module/internal/example', 'FuzzOne'), ('module/internal/example', 'FuzzTwo_2')])
            self.assertEqual(nightly.command('go', found[0],root/'private-cache'), ['go', 'test', '-p=2', 'module/internal/example', '-run', '^$',
                '-fuzz', '^FuzzOne$', '-fuzztime', '10m', '-parallel', '2', '-timeout', '20m',
                '-args', '-test.fuzzcachedir='+str(root/'private-cache')])

    def test_symlink_duplicate_and_empty_inventory_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'a_test.go'
            source.write_text('package x\nfunc FuzzOne(f *testing.F) {}\n')
            (root / 'symlink_test.go').symlink_to(source)
            for names in ('symlink_test.go', 'a_test.go,a_test.go', ''):
                with self.subTest(names=names), self.assertRaises(ValueError):
                    nightly.discover(root, f'module|{root}|{names}')


class GoPinTests(unittest.TestCase):
    def fixture(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        binary = root / 'bin' / 'go'
        binary.parent.mkdir(mode=0o700)
        binary.write_bytes(b'local synthetic executable, never run')
        binary.chmod(0o500)
        # Tests may live below world-writable /tmp; normalize only the
        # synthetic fixture's ancestors. Actual path/file metadata below its
        # private root, symlinks, executable permissions and fstat remain real.
        original = Path.lstat
        parents = set(root.parents)
        def lstat(path):
            info = original(path)
            if path in parents:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)
            return info
        patcher = patch.object(Path, 'lstat', new=lstat)
        patcher.start()
        self.addCleanup(patcher.stop)
        return binary

    def test_exact_absolute_hash_and_file_identity_rechecked(self):
        binary = self.fixture()
        pin = nightly.pin_go(binary, nightly.digest(binary))
        self.assertEqual(pin.path, binary)
        nightly.verify_go(pin, full=True)
        binary.chmod(0o700)
        binary.write_bytes(b'changed synthetic executable')
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            nightly.verify_go(pin)

    def test_relative_symlink_wrong_hash_and_writable_path_refused(self):
        binary = self.fixture(); expected = nightly.digest(binary)
        with self.assertRaisesRegex(ValueError, 'absolute non-symlink'):
            nightly.pin_go('go', expected)
        alias = binary.parent / 'alias'; alias.symlink_to(binary)
        with self.assertRaisesRegex(ValueError, 'absolute non-symlink'):
            nightly.pin_go(alias, expected)
        with self.assertRaisesRegex(ValueError, 'SHA256 mismatch'):
            nightly.pin_go(binary, '0' * 64)
        with self.assertRaisesRegex(ValueError, 'SHA256 pin required'):
            nightly.pin_go(binary, 'not-a-pin')
        binary.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'not trusted'):
            nightly.pin_go(binary, expected)
        binary.chmod(0o500); binary.parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'writable ancestor'):
            nightly.pin_go(binary, expected)
        binary.parent.chmod(0o700)


class InventoryTests(unittest.TestCase):
    def inventory(self):
        go = GoPinTests.fixture(self)
        root = go.parent.parent
        directory = root / 'pkg' / 'tool' / 'linux_amd64'
        directory.mkdir(parents=True)
        for name in ('asm', 'cgo', 'compile', 'cover', 'link', 'vet'):
            path = directory / name
            path.write_bytes(name.encode())
            path.chmod(0o500)
        compilers = tuple(root / name for name in ('gcc', 'g++'))
        for path in compilers:
            path.write_bytes(path.name.encode())
            path.chmod(0o500)
        patcher = patch.object(nightly, 'SYSTEM_COMPILERS', compilers)
        patcher.start()
        self.addCleanup(patcher.stop)
        go_pin = nightly.pin_go(go, nightly.digest(go))
        _, records = nightly.inventory_records(root)
        expected = nightly.inventory_digest(records)
        return go_pin, root, directory, expected

    def test_inventory_hash_membership_and_mutation(self):
        go_pin, root, directory, expected = self.inventory()
        with self.assertRaisesRegex(ValueError, 'inventory SHA256 mismatch'):
            nightly.pin_inventory(go_pin, '0' * 64)
        pin = nightly.pin_inventory(go_pin, expected)
        self.assertEqual(len(pin.records), 8)
        nightly.verify_inventory(pin, full=True)
        extra = directory / 'unexpected'
        extra.write_bytes(b'unknown')
        extra.chmod(0o500)
        with self.assertRaisesRegex(ValueError, 'membership changed'):
            nightly.verify_inventory(pin)
        extra.unlink()
        compiler = directory / 'compile'
        compiler.chmod(0o700)
        compiler.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            nightly.verify_inventory(pin)

    def test_inventory_rejects_missing_or_symlink_tool(self):
        go_pin, _, directory, expected = self.inventory()
        compiler = directory / 'compile'
        compiler.unlink()
        with self.assertRaisesRegex(ValueError, 'inventory incomplete'):
            nightly.pin_inventory(go_pin, expected)
        compiler.symlink_to(directory / 'link')
        with self.assertRaisesRegex(ValueError, 'absolute non-symlink'):
            nightly.pin_inventory(go_pin, expected)


class CgroupTests(unittest.TestCase):
    mount = '1 0 0:30 / /sys/fs/cgroup ro - cgroup2 cgroup2 rw'

    def fixture(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        parent = root / 'slice'
        leaf = parent / 'job'
        leaf.mkdir(parents=True)
        for path, limit, current in ((parent, '1000', '700'), (leaf, '900', '100')):
            (path / 'memory.max').write_text(limit)
            (path / 'memory.current').write_text(current)
        return root, parent, leaf

    def test_nested_parent_is_effective_cap(self):
        root, parent, leaf = self.fixture()
        self.assertEqual(nightly.cgroup_memory_headroom('0::/slice/job', self.mount, root), 300)
        (parent / 'memory.max').write_text('max')
        self.assertEqual(nightly.cgroup_memory_headroom('0::/slice/job', self.mount, root), 800)
        (leaf / 'memory.max').write_text('max')
        self.assertIsNone(nightly.cgroup_memory_headroom('0::/slice/job', self.mount, root))

    def test_finite_root_limit_also_enforced(self):
        root, parent, leaf = self.fixture()
        (root / 'memory.max').write_text('200')
        (root / 'memory.current').write_text('180')
        self.assertEqual(nightly.cgroup_memory_headroom('0::/slice/job', self.mount, root), 20)

    def test_bad_path_mount_missing_or_malformed_never_falls_back(self):
        root, parent, leaf = self.fixture()
        for path, mount in (('0::/slice/../job', self.mount),
                            ('0::/slice/job', self.mount.replace(' / /sys', ' /slice /sys')),
                            ('1:memory:/slice/job', self.mount),
                            ('0::/missing', self.mount)):
            with self.subTest(path=path, mount=mount), self.assertRaises(ValueError):
                nightly.cgroup_memory_headroom(path, mount, root)
        (leaf / 'memory.max').write_text('-1')
        with self.assertRaisesRegex(ValueError, 'invalid cgroup'):
            nightly.cgroup_memory_headroom('0::/slice/job', self.mount, root)
        (leaf / 'memory.max').unlink()
        with self.assertRaises(OSError):
            nightly.cgroup_memory_headroom('0::/slice/job', self.mount, root)


class IsolationTests(unittest.TestCase):
    def test_periodic_and_forced_recheck_without_every_tick(self):
        now = 0; checked = []
        guard = nightly.IsolationGuard(check=lambda: checked.append(now), now=lambda: now)
        guard.ensure()
        for now in (1, 2, 4):guard.ensure()
        self.assertEqual(checked, [0])
        now = 5; guard.ensure()
        now = 6; guard.ensure(force=True)
        self.assertEqual(checked, [0,5,6])

    def test_actual_fixed_isolation_parser_refuses_changed_links_or_routes(self):
        import json
        good = json.dumps([{'ifname':'lo','flags':['UP']}])
        loop = json.dumps([{'dev':'lo','dst':'127.0.0.0/8'}])
        with patch.object(nightly,'capture',side_effect=[good,loop,loop]) as read:
            nightly.isolated_network()
            self.assertTrue(all(call.kwargs['timeout']==5 for call in read.call_args_list))
        for replies in ([json.dumps([{'ifname':'lo','flags':['UP']},{'ifname':'eth0','flags':['UP']}])],
                        [good,json.dumps([{'dev':'lo','dst':'default'}])]):
            with patch.object(nightly,'capture',side_effect=replies),self.assertRaises(ValueError):
                nightly.isolated_network()


class BudgetTests(unittest.TestCase):
    def test_adaptive_worker_cap_and_insufficient_reserve(self):
        g = nightly.GIB
        self.assertEqual(nightly.choose_workers(24, 30*g, 20*g), 4)
        self.assertEqual(nightly.choose_workers(4, 30*g, 20*g), 2)
        self.assertEqual(nightly.choose_workers(24, 7*g, 20*g), 1)
        self.assertEqual(nightly.choose_workers(24, 30*g, 19_000_000_000), 4)
        self.assertEqual(nightly.choose_workers(24, 30*g, 20*g, 1), 1)
        for memory,disk in ((5*g,20*g),(30*g,18_999_999_999)):
            with self.assertRaises(ValueError):
                nightly.choose_workers(24,memory,disk)
        with self.assertRaises(ValueError):
            nightly.choose_workers(24,30*g,20*g,5)

    def test_actual_elapsed_progress_and_rc_all_required(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text('fuzz: elapsed: 0s, gathering baseline coverage\n'
                            'fuzz: elapsed: 9m59s, execs: 100\n'
                            'fuzz: elapsed: 10m0s, execs: 101, new interesting: 1\nPASS\n')
            duration, execs = nightly.progress(path)
            self.assertEqual((duration,execs),(600.0,101))
            self.assertEqual(nightly.verdict(0, 605, duration, execs), 'passed')
            for args in ((0,599,600,101),(0,605,599,101),(0,605,600,0)):
                self.assertEqual(nightly.verdict(*args),'incomplete-budget')
            self.assertEqual(nightly.verdict(1,605,600,101),'failed')
            self.assertEqual(nightly.verdict(0,605,600,101,'timeout'),'timeout')
            path.write_text('PASS\nok x 0.02s\n')
            self.assertEqual(nightly.progress(path),(0.0,0))


class SchedulerTests(unittest.TestCase):
    class Process:
        def __init__(self, ticks, rc):
            self.ticks = ticks
            self.returncode = None
            self.rc = rc
        def poll(self):
            self.ticks -= 1
            if self.ticks <= 0:
                self.returncode = self.rc
            return self.returncode

    def test_four_slots_no_retries_and_failure_does_not_skip_other_targets(self):
        launched, finished, stopped = [], [], []
        active, peak = 0, 0
        def launch(target):
            nonlocal active, peak
            active += 1
            peak = max(peak,active)
            launched.append(target)
            return nightly.Job(target,self.Process(2,1 if target == 2 else 0),0)
        def collect(job,rc,reason):
            nonlocal active
            active -= 1
            finished.append((job.target,rc,reason))
        nightly.schedule(range(9),4,launch,collect,lambda:None,now=lambda:0,sleep=lambda _:None,
                         stop=lambda proc: stopped.append(proc))
        self.assertEqual(launched,list(range(9)))
        self.assertEqual(peak,4)
        self.assertEqual(len(finished),9)
        self.assertIn((2,1,None),finished)
        self.assertEqual(len(stopped),1)

    def test_resource_abort_stops_all_owned_active_processes(self):
        checked, jobs, stopped = 0, [], []
        def resource():
            nonlocal checked
            checked += 1
            if checked == 5:
                raise ValueError('disk floor')
        def launch(target):
            job = nightly.Job(target,self.Process(99,0),0)
            jobs.append(job)
            return job
        with self.assertRaisesRegex(ValueError,'disk floor'):
            nightly.schedule(range(6),3,launch,lambda *_: self.fail('unexpected completion'),resource,
                             now=lambda:0,sleep=lambda _:None,stop=lambda proc: stopped.append(proc))
        self.assertEqual(len(jobs),3)
        self.assertEqual(stopped,[job.process for job in jobs])

    def test_isolation_drift_during_schedule_stops_only_owned_active_groups(self):
        now=0; checked=[]; jobs=[]; stopped=[]
        def isolation():
            checked.append(now)
            if now>=nightly.ISOLATION_RECHECK_SECONDS:raise ValueError('isolation changed')
        guard=nightly.IsolationGuard(check=isolation,now=lambda:now)
        def launch(target):
            job=nightly.Job(target,self.Process(99,0),now);jobs.append(job);return job
        def sleep(_):
            nonlocal now
            now=nightly.ISOLATION_RECHECK_SECONDS
        with self.assertRaisesRegex(ValueError,'isolation changed'):
            nightly.schedule(range(6),3,launch,lambda *_: self.fail('unexpected completion'),guard.ensure,
                             now=lambda:now,sleep=sleep,stop=lambda proc: stopped.append(proc))
        self.assertEqual([j.target for j in jobs],[0,1,2]);self.assertEqual(stopped,[j.process for j in jobs]);self.assertEqual(checked,[0,nightly.ISOLATION_RECHECK_SECONDS])

    def test_timeout_marks_target_once_without_retry(self):
        jobs, results = [], []
        def launch(target):
            job = nightly.Job(target,self.Process(99,0),0)
            jobs.append(job)
            return job
        def stop(proc):
            proc.returncode = -9
        nightly.schedule([1],1,launch,lambda job,rc,reason:results.append((job.target,rc,reason)),lambda:None,
                         now=lambda:nightly.TARGET_TIMEOUT,sleep=lambda _:None,stop=stop)
        self.assertEqual(results,[(1,-9,'timeout')])
        self.assertEqual(len(jobs),1)


class EvidenceTests(unittest.TestCase):
    def test_corpus_hash_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'corpus'
            source.mkdir()
            (source/'seed').write_bytes(b'synthetic')
            out = root/'evidence'
            # Pure copy test: fixture itself does not consume any meaningful disk.
            with patch.object(nightly,'DISK_ABORT',0):
                records = nightly.copy_corpus(source,out,root=root)
            self.assertEqual(records,[{'path':'seed','bytes':9,'sha256':nightly.digest(source/'seed')}])
            self.assertEqual((out/'seed').read_bytes(),b'synthetic')
            (source/'escape').symlink_to(source/'seed')
            with self.assertRaises(ValueError), patch.object(nightly,'DISK_ABORT',0):
                nightly.copy_corpus(source,root/'other',root=root)

    def test_environment_uses_explicit_shared_build_cache_not_inherited_untrusted_path(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.dict(os.environ, {'API_TOKEN':'synthetic','VAULT_CHAT_TEST_DB':'synthetic',
                                         'GOCACHE':'/shared/cache','GOFLAGS':'-something', 'PATH':'/synthetic', 'GOROOT':'/wrong', 'CC':'wrong', 'CXX':'wrong'}, clear=True):
                env = nightly.pinned_env(root,root/'preloaded-modules',root/'selected-shared-cache',root/'pinned-go')
            self.assertNotIn('API_TOKEN',env)
            self.assertNotIn('VAULT_CHAT_TEST_DB',env)
            self.assertEqual(env['GOCACHE'],str(root/'selected-shared-cache'))
            self.assertEqual(env['GOPROXY'],'off')
            self.assertEqual(env['GOTOOLCHAIN'],'local')
            self.assertEqual(env['GOFLAGS'],'-mod=readonly')
            self.assertEqual(env['GOMAXPROCS'],'2')
            self.assertEqual(env['PATH'],'/usr/bin')
            self.assertEqual(env['GOROOT'],str(root/'pinned-go'))
            self.assertEqual(env['CC'],'/usr/bin/gcc')
            self.assertEqual(env['CXX'],'/usr/bin/g++')

    def test_private_generated_corpus_in_place_no_unrelated_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            own = root/'owned-target'/'FuzzOne'
            other = root/'shared'/'FuzzTwo'
            own.mkdir(parents=True)
            other.mkdir(parents=True)
            (own/'new').write_bytes(b'local sample')
            (other/'unrelated').write_bytes(b'private')
            records = nightly.manifest_corpus(own,root=root)
            self.assertEqual(records,[{'path':'new','bytes':12,'sha256':nightly.digest(own/'new')}])
            self.assertEqual(list(own.iterdir()),[own/'new'])
            self.assertEqual(list(other.iterdir()),[other/'unrelated'])
            (own/'escape').symlink_to(other/'unrelated')
            with self.assertRaises(ValueError):
                nightly.manifest_corpus(own,root=root)

    def test_shared_compile_cache_absolute_owner_and_no_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cache = root/'.cache'/'go-build'
            cache.mkdir(parents=True)
            (cache/'existing').write_bytes(b'existing')
            with patch.object(Path,'home',return_value=root):
                self.assertEqual(nightly.shared_build_cache(),cache)
            self.assertEqual((cache/'existing').read_bytes(),b'existing')
            cache.rename(root/'actual-cache')
            cache.symlink_to(root/'actual-cache')
            with patch.object(Path,'home',return_value=root), self.assertRaises(ValueError):
                nightly.shared_build_cache()

    def test_only_exact_copied_untracked_files_allow_force_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = nightly.Target('module','FuzzOne',root)
            corpus = root/'testdata/fuzz/FuzzOne'
            corpus.mkdir(parents=True)
            crash = corpus/'crash'
            crash.write_bytes(b'local sample')
            known = str(crash.relative_to(root))
            rows = {target:{'corpus':[{'path':'crash','bytes':12,'sha256':nightly.digest(crash)}]}}
            state = {'tracked':'', 'untracked':known+'\0'}
            def git(_root,*args,**kwargs):
                if args[0]=='rev-parse':
                    return 'sha' if args[1]=='HEAD' else 'tree'
                if args[0]=='diff':
                    return state['tracked']
                self.assertEqual(args,('ls-files','--others','-z'))
                self.assertFalse(kwargs['strip'])
                return state['untracked']
            with patch.object(nightly,'git',side_effect=git):
                self.assertEqual(nightly.inspect_source(root,'sha','tree',[target],rows),(True,[known],[]))
                state['untracked'] += 'ignored arbitrary log\0'
                self.assertEqual(nightly.inspect_source(root,'sha','tree',[target],rows),(True,[known,'ignored arbitrary log'],['ignored arbitrary log']))
                state['untracked'] = known+'\0'
                crash.write_bytes(b'changed after copy')
                self.assertEqual(nightly.inspect_source(root,'sha','tree',[target],rows),(True,[known],[known]))
                state['tracked'] = 'tracked.go\0'
                self.assertFalse(nightly.inspect_source(root,'sha','tree',[target],rows)[0])

if __name__ == '__main__':
    unittest.main()
