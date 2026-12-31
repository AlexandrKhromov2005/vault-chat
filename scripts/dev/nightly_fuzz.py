#!/usr/bin/env python3
"""Bounded local nightly fuzzing of one pinned origin/main revision.

This produces its own evidence, never a fast/full CI or release receipt.
Run from an isolated loopback-only network namespace, with a preloaded pinned
Go toolchain and module cache. It never fetches a revision or dependencies.
"""
import argparse
from collections import deque
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

BUDGET = 600
FUZZTIME = '10m'
PARALLEL = 2
MAX_WORKERS = 4
TARGET_TIMEOUT = 25 * 60  # compilation, baseline and fixed fuzz budget
GIB = 1024 ** 3
DISK_RESERVE = 19_000_000_000  # decimal GB, same as Fedora CI gates
DISK_ABORT = 18_000_000_000
ISOLATION_RECHECK_SECONDS = 5
SYSTEM_PATH = '/usr/bin'
SYSTEM_COMPILERS = (Path('/usr/bin/gcc'), Path('/usr/bin/g++'))
MEMORY_RESERVE = 4 * GIB
LIST_FORMAT = '{{.ImportPath}}|{{.Dir}}|{{join .TestGoFiles ","}},{{join .XTestGoFiles ","}}'
# Exactly the same declaration pattern as scripts/xmake/tests.lua.
FUZZ_NAME = re.compile(r'\nfunc (Fuzz[A-Za-z0-9_]+)\(')
PROGRESS = re.compile(r'fuzz: elapsed:\s+((?:\d+h)?(?:\d+m)?\d+(?:\.\d+)?s),\s+execs:\s+([0-9]+)')
SHA = re.compile(r'[0-9a-f]{40}\Z')
SHA256 = re.compile(r'[0-9a-f]{64}\Z')


@dataclass(frozen=True)
class Target:
    package: str
    name: str
    directory: Path


@dataclass
class Job:
    target: Target
    process: object
    started: float
    log: object = None


def require(condition, message):
    if not condition:
        raise ValueError(message)


def stop_process(process):
    """Only process groups that this runner launched in new sessions."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    # The leader may exit before its workers. Kill only its own group.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def capture(args, *, cwd=None, env=None, timeout=180, strip=True):
    with subprocess.Popen(args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            out, err = process.communicate(timeout=timeout)
        except BaseException:
            stop_process(process)
            raise
        if process.returncode:
            raise RuntimeError(f'{args[0]} failed ({process.returncode}): {err.decode(errors="replace").strip()}')
        decoded = out.decode('utf-8')
        return decoded.strip() if strip else decoded


def git(root, *args, strip=True):
    env = {k: os.environ[k] for k in ('HOME', 'LANG', 'LC_ALL', 'TERM') if k in os.environ}
    env['PATH'] = SYSTEM_PATH
    return capture(['/usr/bin/git', '-C', str(root), *args], env=env, strip=strip)


def isolated_network():
    links = json.loads(capture(['/usr/bin/ip', '-j', 'link', 'show'], timeout=5))
    require(len(links) == 1 and links[0]['ifname'] == 'lo' and 'UP' in links[0]['flags'],
            'nightly fuzzing requires an isolated namespace with only loopback up')
    for family in ('-4', '-6'):
        routes = json.loads(capture(['/usr/bin/ip', family, '-j', 'route', 'show', 'table', 'all'], timeout=5))
        require(all(r.get('dev') == 'lo' and r.get('dst') != 'default' and not r.get('gateway') for r in routes),
                'nightly fuzzing must not have a non-loopback route')


class IsolationGuard:
    """Recheck during a long run without spawning ip every 0.2s tick."""
    def __init__(self, check=None, now=time.monotonic):
        self.check = isolated_network if check is None else check
        self.now = now
        self.last = None

    def ensure(self, *, force=False):
        if force or self.last is None or self.now() - self.last >= ISOLATION_RECHECK_SECONDS:
            self.check()
            self.last = self.now()


def safe_path(root, path):
    """Reject symlink traversal and anything outside our exact source/evidence root."""
    relative = path.relative_to(root)
    require('..' not in relative.parts, 'path escaped root')
    cursor = root
    require(not cursor.is_symlink(), 'root is a symlink')
    for part in relative.parts:
        cursor = cursor / part
        require(not cursor.is_symlink(), f'symlink path refused: {relative}')
    return path


@dataclass(frozen=True)
class GoPin:
    path: Path
    sha256: str
    identity: tuple


def _go_identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _go_metadata(path, *, system=False):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            'nightly Go requires an exact absolute non-symlink executable path')
    safe_path(Path(path.anchor), path)
    # System-owned ancestors may be mapped to overflow UID in the rootless
    # isolated network namespace. Reject writable ancestors rather than
    # pretending their namespace-mapped owner identifies the host owner.
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_IMODE(info.st_mode) & 0o022,
                'nightly Go executable path has a writable ancestor')
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and (system or info.st_uid in (0, os.geteuid())) and
            not stat.S_IMODE(info.st_mode) & 0o022 and os.access(path, os.X_OK),
            'nightly Go executable not trusted, owned or executable')
    return _go_identity(info)


def _go_digest(path, identity, *, system=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), 'rb') as binary:
        require(_go_identity(os.fstat(binary.fileno())) == identity, 'nightly Go executable changed during pin')
        value = hashlib.file_digest(binary, 'sha256').hexdigest()
        require(_go_identity(os.fstat(binary.fileno())) == identity, 'nightly Go executable changed during pin')
    require(_go_metadata(path, system=system) == identity, 'nightly Go executable changed during pin')
    return value


def pin_go(go, expected_sha256):
    require(type(expected_sha256) is str and SHA256.fullmatch(expected_sha256), 'nightly Go SHA256 pin required')
    path = Path(go)
    identity = _go_metadata(path)
    require(_go_digest(path, identity) == expected_sha256, 'nightly Go executable SHA256 mismatch')
    return GoPin(path, expected_sha256, identity)


def verify_go(pin, *, full=False):
    require(type(pin) is GoPin and _go_metadata(pin.path) == pin.identity, 'nightly Go executable identity changed')
    if full:
        require(_go_digest(pin.path, pin.identity) == pin.sha256, 'nightly Go executable digest changed')


@dataclass(frozen=True)
class ToolInventory:
    root: Path
    files: tuple
    sha256: str
    records: tuple


def tool_paths(root):
    # This runner is deliberately tied to the inspected Linux x86_64 Fedora
    # toolchain. Refuse an unreviewed host/target compiler layout.
    require(os.uname().sysname == 'Linux' and os.uname().machine == 'x86_64',
            'nightly tool inventory requires Linux x86_64')
    directory = safe_path(root, root / 'pkg' / 'tool' / 'linux_amd64')
    require(directory.is_dir(), 'pinned GOROOT compiler directory missing')
    paths = sorted(directory.iterdir())
    require({'asm', 'cgo', 'compile', 'cover', 'link', 'vet'} <= {p.name for p in paths},
            'pinned GOROOT compiler inventory incomplete')
    return tuple((p, False) for p in paths) + tuple((p, True) for p in SYSTEM_COMPILERS)


def inventory_records(root):
    files, records = [], []
    for path, system in tool_paths(root):
        identity = _go_metadata(path, system=system)
        files.append((path, system, identity))
        records.append((str(path if system else path.relative_to(root)),
                        _go_digest(path, identity, system=system)))
    return tuple(files), tuple(records)


def inventory_digest(records):
    return hashlib.sha256(json.dumps(records, separators=(',', ':')).encode()).hexdigest()


def pin_inventory(go_pin, expected_sha256):
    require(type(expected_sha256) is str and SHA256.fullmatch(expected_sha256),
            'nightly direct tool inventory SHA256 pin required')
    root = go_pin.path.parent.parent
    require(go_pin.path == root / 'bin' / 'go', 'nightly Go must use pinned GOROOT/bin/go')
    files, records = inventory_records(root)
    require(inventory_digest(records) == expected_sha256, 'nightly direct tool inventory SHA256 mismatch')
    return ToolInventory(root, files, expected_sha256, records)


def verify_inventory(pin, *, full=False):
    require(tuple((p, system) for p, system, _ in pin.files) == tool_paths(pin.root),
            'nightly direct tool inventory membership changed')
    for path, system, identity in pin.files:
        require(_go_metadata(path, system=system) == identity, 'nightly direct tool identity changed')
    if full:
        _, records = inventory_records(pin.root)
        require(records == pin.records and inventory_digest(records) == pin.sha256,
                'nightly direct tool inventory digest changed')


def discover(root, listing):
    targets, seen = [], set()
    for line in listing.splitlines():
        fields = line.split('|')
        require(len(fields) == 3, 'invalid go list output')
        package, directory, files = fields
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]*', package) is not None, 'invalid package path')
        directory = safe_path(root, Path(directory))
        require(directory.is_dir(), 'test package outside source tree')
        for name in filter(None, files.split(',')):
            require(Path(name).name == name and name.endswith('.go'), 'invalid test filename')
            source = safe_path(root, directory / name)
            require(source.is_file(), 'missing test source')
            for name in FUZZ_NAME.findall(source.read_text(encoding='utf-8')):
                key = (package, name)
                require(key not in seen, f'duplicate fuzz target {package}:{name}')
                seen.add(key)
                targets.append(Target(package, name, directory))
    require(targets, 'no fuzz targets found')
    return targets


def choose_workers(cpus, memory, disk, requested=MAX_WORKERS):
    require(1 <= requested <= MAX_WORKERS, 'worker cap must be 1..4')
    require(cpus > 0, 'no CPUs available')
    require(disk >= DISK_RESERVE, "insufficient disk reserve (19 GB) at start")
    slots = min(requested, max(1, cpus // PARALLEL),
                (memory - 4 * GIB) // (2 * GIB))
    require(slots >= 1, 'insufficient memory/disk reserve for a nightly worker')
    return slots


def cgroup_memory_headroom(cgroup_text, mountinfo, root=Path('/sys/fs/cgroup')):
    # The scheduler must supply a host-root cgroup-v2 view (no private cgroup
    # namespace hiding ancestors). Mount/path consistency alone cannot prove
    # absence of hidden ancestors. Do not silently
    # fall back to host MemAvailable if a nested limit cannot be established.
    mounts = [line.split(' - ', 1) for line in mountinfo.splitlines() if ' - cgroup2 ' in line]
    require(len(mounts) == 1, 'cannot establish unique cgroup-v2 mount')
    fields = mounts[0][0].split()
    require(len(fields) >= 5 and fields[3] == '/' and fields[4] == '/sys/fs/cgroup',
            'nightly requires host-root cgroup-v2 mount')
    entries = [line[3:] for line in cgroup_text.splitlines() if line.startswith('0::')]
    require(len(entries) == 1 and entries[0].startswith('/'), 'cannot establish current cgroup-v2 path')
    relative = Path(entries[0]).relative_to('/')
    require('..' not in relative.parts and str(Path(entries[0])) == entries[0],
            'invalid current cgroup-v2 path')
    leaf = safe_path(root, root / relative)
    require(leaf.is_dir(), 'current cgroup-v2 directory unavailable')
    headroom = None
    cursor = leaf
    while True:
        maximum, usage = cursor / 'memory.max', cursor / 'memory.current'
        # The actual hierarchy root has no parent memory controller. Any
        # absent interface below root is ambiguous; refuse unsupported views.
        if cursor == root and not maximum.exists() and not usage.exists():
            break
        limit, current = maximum.read_text().strip(), usage.read_text().strip()
        require(current.isascii() and current.isdecimal() and
                (limit == 'max' or (limit.isascii() and limit.isdecimal())),
                'invalid cgroup-v2 memory values')
        if limit != 'max':
            free = max(0, int(limit) - int(current))
            headroom = free if headroom is None else min(headroom, free)
        if cursor == root:
            break
        cursor = cursor.parent
    return headroom


def resources(*paths):
    match = re.search(r'^MemAvailable:\s+(\d+) kB$', Path('/proc/meminfo').read_text(), re.M)
    require(match is not None, 'cannot establish available memory')
    memory = int(match.group(1)) * 1024
    before = Path('/proc/self/cgroup').read_text()
    cap = cgroup_memory_headroom(before, Path('/proc/self/mountinfo').read_text())
    require(Path('/proc/self/cgroup').read_text() == before,
            'current cgroup changed during memory measurement')
    if cap is not None:
        memory = min(memory, cap)
    return {'cpus': len(os.sched_getaffinity(0)), 'memory_bytes': memory,
            'cgroup_memory_headroom_bytes': cap,
            'disk_bytes': min(shutil.disk_usage(path).free for path in paths)}


def command(go, target, private_fuzz_cache):
    # Pinned Go cmd/go supplies its default fuzz cache flag before user test
    # flags; the final flag selects this target's new, private corpus directory.
    # Shared GOCACHE remains compilation-only for this nightly.
    return [go, 'test', '-p=2', target.package, '-run', '^$', '-fuzz', '^' + target.name + '$',
            '-fuzztime', FUZZTIME, '-parallel', str(PARALLEL), '-timeout', '20m',
            '-args', '-test.fuzzcachedir=' + str(private_fuzz_cache)]



def elapsed_seconds(value):
    parts = re.fullmatch(r'(?:(\d+)h)?(?:(\d+)m)?(\d+(?:\.\d+)?)s', value)
    return int(parts[1] or 0) * 3600 + int(parts[2] or 0) * 60 + float(parts[3])


def progress(log):
    # Streaming read: do not load arbitrarily large target logs into memory.
    longest = 0.0
    executions = 0
    with log.open(encoding='utf-8', errors='replace') as stream:
        for line in stream:
            for duration, count in PROGRESS.findall(line):
                if int(count) > 0:
                    longest = max(longest, elapsed_seconds(duration))
                    executions = max(executions, int(count))
    return longest, executions


def verdict(rc, wall, fuzz_elapsed, executions, reason=None):
    if reason:
        return reason
    if rc != 0:
        return 'failed'
    # A skipped target or short successful process is not a nightly pass.
    if wall < BUDGET or fuzz_elapsed < BUDGET or executions <= 0:
        return 'incomplete-budget'
    return 'passed'


def schedule(targets, workers, launch, collect, check_resources, *, now=time.monotonic,
             sleep=time.sleep, stop=stop_process):
    """Every discovered target starts once; no retries or shortened budgets."""
    waiting = deque(targets)
    active = []
    try:
        while waiting or active:
            check_resources()
            while waiting and len(active) < workers:
                check_resources()
                active.append(launch(waiting.popleft()))
            for job in list(active):
                rc = job.process.poll()
                if rc is None and now() - job.started < TARGET_TIMEOUT:
                    continue
                if rc is None:
                    stop(job.process)
                    rc, reason = job.process.returncode, 'timeout'
                else:
                    reason = None
                    # A failed leader can leave workers in its owned group.
                    if rc != 0:
                        stop(job.process)
                active.remove(job)
                collect(job, rc, reason)
            if active:
                sleep(0.2)
    finally:
        # Stop every running group even if one cleanup itself fails.
        cleanup_error = None
        for job in active:
            try:
                stop(job.process)
            except BaseException as error:
                cleanup_error = cleanup_error or error
            finally:
                if job.log is not None:
                    job.log.close()
        if cleanup_error:
            raise cleanup_error


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def copy_corpus(source, destination, *, root):
    """Retain only generated/seed corpus files, not a compile cache or symlinks."""
    safe_path(root, source)
    if not source.exists():
        return []
    require(source.is_dir(), 'corpus is not a directory')
    records = []
    for parent, directories, files in os.walk(source, followlinks=False):
        for name in directories:
            safe_path(root, Path(parent) / name)
        for name in files:
            src = safe_path(root, Path(parent) / name)
            require(stat.S_ISREG(src.lstat().st_mode), 'non-regular corpus file')
            relative = src.relative_to(source)
            dest = destination / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            require(shutil.disk_usage(dest.parent).free - src.stat().st_size >= DISK_ABORT,
                    'not enough disk to copy corpus; retain original evidence')
            # Refuse symlinks at open as well as during enumeration.
            with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as inp, dest.open('xb') as out:
                shutil.copyfileobj(inp, out)
            records.append({'path': str(relative), 'bytes': dest.stat().st_size, 'sha256': digest(dest)})
    return sorted(records, key=lambda x: x['path'])


def manifest_corpus(source, *, root):
    """Hash only this run's private generated corpus; leave files in place."""
    safe_path(root, source)
    if not source.exists():
        return []
    require(source.is_dir(), 'corpus is not a directory')
    records = []
    for parent, directories, files in os.walk(source, followlinks=False):
        for name in directories:
            safe_path(root, Path(parent) / name)
        for name in files:
            path = safe_path(root, Path(parent) / name)
            require(stat.S_ISREG(path.lstat().st_mode), 'non-regular corpus file')
            records.append({'path': str(path.relative_to(source)), 'bytes': path.stat().st_size,
                            'sha256': digest(path)})
    return sorted(records, key=lambda x: x['path'])


def shared_build_cache():
    cache = Path.home() / '.cache' / 'go-build'
    safe_path(Path(cache.anchor), cache)
    require(cache.is_dir() and cache.stat().st_uid == os.geteuid(),
            'preloaded user-owned ~/.cache/go-build required')
    return cache


def inspect_source(source, sha, tree, targets, rows):
    """Only allow cleanup when every untracked path was copied and verified."""
    unchanged = (git(source, 'rev-parse', 'HEAD') == sha and
                 git(source, 'rev-parse', 'HEAD^{tree}') == tree and
                 not git(source, 'diff', '--name-only', '-z', strip=False) and
                 not git(source, 'diff', '--cached', '--name-only', '-z', strip=False))
    copied = {}
    for target in targets:
        corpus = target.directory / 'testdata' / 'fuzz' / target.name
        for record in rows[target].get('corpus', []):
            path = safe_path(source, corpus / record['path'])
            copied[str(path.relative_to(source))] = record
    # Deliberately include ignored paths: no --exclude-standard. NUL separation
    # avoids quoting or truncating filenames with whitespace.
    raw = git(source, 'ls-files', '--others', '-z', strip=False)
    untracked = [name for name in raw.split('\0') if name]
    unexpected = []
    for name in untracked:
        record = copied.get(name)
        if record is None:
            unexpected.append(name)
            continue
        path = safe_path(source, source / name)
        if (not path.is_file() or path.stat().st_size != record['bytes']
                or digest(path) != record['sha256']):
            unexpected.append(name)
    return unchanged, untracked, unexpected


def write_json(path, data):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    temp.replace(path)


def pinned_env(run, module_cache, build_cache, goroot):
    env = {k: os.environ[k] for k in ('LANG', 'LC_ALL', 'TERM') if k in os.environ}
    env.update(PATH=SYSTEM_PATH, GOROOT=str(goroot), CC=str(SYSTEM_COMPILERS[0]), CXX=str(SYSTEM_COMPILERS[1]))
    for name in ('home', 'tmp', 'cache', 'gopath'):
        (run / name).mkdir()
    env.update(HOME=str(run / 'home'), TMPDIR=str(run / 'tmp'), XDG_CACHE_HOME=str(run / 'cache'),
               GOCACHE=str(build_cache), GOPATH=str(run / 'gopath'), GOMODCACHE=str(module_cache),
               GOENV='off', GOWORK='off', GOTOOLCHAIN='local', GOPROXY='off',
               GOVCS='*:off', GOFLAGS='-mod=readonly', CGO_ENABLED='1', GOMAXPROCS='2')
    return env


def run_nightly(repo, sha, tree, evidence, module_cache, go, go_sha256, tool_inventory_sha256, max_workers):
    require(SHA.fullmatch(sha) and SHA.fullmatch(tree), 'full commit and tree SHA required')
    require(git(repo, 'rev-parse', '--verify', sha + '^{commit}') == sha, 'commit mismatch')
    require(git(repo, 'rev-parse', sha + '^{tree}') == tree, 'tree mismatch')
    require(git(repo, 'rev-parse', 'refs/remotes/origin/main') == sha, 'pin is not local origin/main; fetch and pin first')
    isolation = IsolationGuard()
    isolation.ensure(force=True)
    go_pin = pin_go(go, go_sha256)
    go = str(go_pin.path)
    tools = pin_inventory(go_pin, tool_inventory_sha256)
    safe_path(Path(evidence.anchor), evidence)
    require(evidence.is_dir(), 'private existing evidence directory required')
    require(evidence.stat().st_uid == os.geteuid() and stat.S_IMODE(evidence.stat().st_mode) & 0o077 == 0,
            'evidence directory must be owned and private (0700)')
    require(module_cache.is_dir(), 'preloaded Go module cache required')
    build_cache = shared_build_cache()
    facts = resources(evidence, build_cache, module_cache)
    run = Path(tempfile.mkdtemp(prefix=sha[:12] + '.nightly-fuzz-', dir=evidence))
    source = run / 'source'
    receipt = run / (sha + '.nightly-fuzz.json')
    result = {'profile': 'nightly-fuzz', 'version': 1, 'commit': sha, 'tree': tree, 'started_at': time.time(),
              'local_origin_main_at_start': sha, 'budget_seconds': BUDGET, 'parallel_per_target': PARALLEL,
              'workers': 0, 'resources_at_start': facts, 'build_cache': str(build_cache),
              'go_path': go, 'go_sha256': go_pin.sha256,
              'direct_tool_inventory': {'goroot': str(tools.root), 'sha256': tools.sha256, 'files': tools.records,
                                        'path': SYSTEM_PATH, 'cc': str(SYSTEM_COMPILERS[0]), 'cxx': str(SYSTEM_COMPILERS[1]),
                                        'scope': 'direct executables only; not stdlib, transitive system tools, libraries or cache attestation'}, 'targets': [], 'phase': 'preparing', 'passed': False}
    write_json(receipt, result)
    targets = []
    rows = {}
    registered = False
    safe_to_remove = True
    failure = None
    old_handlers = {}
    cancellation_requested = False
    def interrupted(_signum, _frame):
        # Do not raise between launching a child and registering its owned
        # process group. The scheduler notices cancellation at safe points.
        nonlocal cancellation_requested
        cancellation_requested = True
    for sig in (signal.SIGTERM, signal.SIGINT):
        old_handlers[sig] = signal.signal(sig, interrupted)
    try:
        workers = choose_workers(facts['cpus'], facts['memory_bytes'], facts['disk_bytes'], max_workers)
        result['workers'] = workers
        git(repo, 'worktree', 'add', '--detach', str(source), sha)
        registered = True
        require(git(source, 'rev-parse', 'HEAD') == sha and git(source, 'rev-parse', 'HEAD^{tree}') == tree,
                'detached checkout pin mismatch')
        require(not git(source, 'status', '--porcelain', '--untracked-files=all') and
                not git(source, 'ls-files', '--others', '-z', strip=False), 'nightly checkout not clean')
        env = pinned_env(run, module_cache, build_cache, tools.root)
        toolchain = re.search(r'^toolchain (go\S+)$', safe_path(source, source / 'go.mod').read_text(), re.M)
        require(toolchain is not None, 'source has no exact Go toolchain pin')
        isolation.ensure(force=True)
        verify_go(go_pin)
        verify_inventory(tools)
        go_version = capture([go, 'version'], cwd=source, env=env)
        require(go_version.split()[2] == toolchain.group(1), 'nightly Go toolchain mismatch')
        result['go_version'] = go_version
        verify_go(go_pin)
        verify_inventory(tools)
        targets = discover(source, capture([go, 'list', '-f', LIST_FORMAT, './...'], cwd=source, env=env))
        for index, target in enumerate(targets, 1):
            folder = run / 'targets' / f'{index:04d}-{target.name}'
            folder.mkdir(parents=True)
            private_fuzz_cache = folder / 'fuzz-cache'
            private_fuzz_cache.mkdir()
            row = {'package': target.package, 'target': target.name, 'directory': str(target.directory.relative_to(source)),
                   'command': command(go, target, private_fuzz_cache), 'state': 'not-run',
                   'fuzz_cache': str(private_fuzz_cache.relative_to(run)),
                   'log': str((folder / 'target.log').relative_to(run))}
            rows[target] = row
            result['targets'].append(row)
        result['phase'] = 'running'
        write_json(receipt, result)
        def launch(target):
            isolation.ensure(force=True)
            verify_go(go_pin)
            verify_inventory(tools)
            row = rows[target]
            log = (run / row['log']).open('xb')
            try:
                proc = subprocess.Popen(row['command'], cwd=source, env=env, stdout=log,
                                        stderr=subprocess.STDOUT, start_new_session=True)
            except BaseException:
                log.close()
                raise
            row['state'] = 'running'
            return Job(target, proc, time.monotonic(), log)
        def collect(job, rc, reason):
            job.log.close()
            row = rows[job.target]
            log = run / row['log']
            wall = time.monotonic() - job.started
            duration, execs = progress(log)
            row.update(rc=rc, wall_seconds=wall, fuzz_elapsed_seconds=duration, executions=execs,
                       state=verdict(rc, wall, duration, execs, reason), log_sha256=digest(log))
            write_json(receipt, result)
        def check_disk(*, force_isolation=False):
            if cancellation_requested:
                raise InterruptedError('nightly fuzzing interrupted')
            isolation.ensure(force=force_isolation)
            current = resources(run, build_cache, module_cache)
            require(current['memory_bytes'] >= MEMORY_RESERVE,
                    'available memory fell below 4 GiB hard floor; incomplete nightly')
            require(current['disk_bytes'] >= DISK_ABORT,
                    'disk reserve fell below 18 GB hard floor; incomplete nightly')
        schedule(targets, workers, launch, collect, check_disk)
        check_disk(force_isolation=True)
    except BaseException as error:
        failure = f'{type(error).__name__}: {error}'
    finally:
        for sig in old_handlers:
            signal.signal(sig, signal.SIG_IGN)
        try:
            # All worker groups have been stopped before copying evidence.
            for target in targets:
                row = rows[target]
                if row['state'] == 'running':
                    row['state'] = 'interrupted'
                log = run / row['log']
                if log.is_file() and 'log_sha256' not in row:
                    row['log_sha256'] = digest(log)
                corpus = target.directory / 'testdata' / 'fuzz' / target.name
                row['corpus'] = copy_corpus(corpus, log.parent / 'corpus', root=source)
                private_fuzz_cache = run / row['fuzz_cache']
                safe_path(run, private_fuzz_cache)
                require(all(entry.name == target.name and entry.is_dir() and not entry.is_symlink()
                            for entry in private_fuzz_cache.iterdir()), 'unexpected private fuzz cache entry')
                row['generated_corpus'] = manifest_corpus(private_fuzz_cache / target.name, root=run)
            corpus_manifest = run / 'corpus-manifest.json'
            write_json(corpus_manifest, {'targets': [
                {'package': row['package'], 'target': row['target'], 'files': row.get('corpus', []), 'generated_corpus': row.get('generated_corpus', []),
                 'fuzz_cache': row['fuzz_cache']}
                for row in result['targets']]})
            result['corpus_manifest_sha256'] = digest(corpus_manifest)
            if registered:
                unchanged, untracked, unexpected = inspect_source(source, sha, tree, targets, rows)
                result['source_unchanged'] = unchanged
                result['source_untracked'] = untracked
                result['unexpected_untracked'] = unexpected
                require(unchanged and not unexpected, 'source modified or unexpected untracked files; retained for inspection')
            isolation.ensure(force=True)
            verify_go(go_pin, full=True)
            verify_inventory(tools, full=True)
            result['local_origin_main_at_end'] = git(repo, 'rev-parse', 'refs/remotes/origin/main')
            result['historical'] = result['local_origin_main_at_end'] != sha
            result['resources_at_end'] = resources(run, build_cache, module_cache)
            result['disk_bytes_at_end'] = result['resources_at_end']['disk_bytes']
            require(result['resources_at_end']['memory_bytes'] >= MEMORY_RESERVE, 'memory reserve fell below 4 GiB hard floor')
            require(result['disk_bytes_at_end'] >= DISK_ABORT, 'disk reserve fell below 18 GB hard floor')
        except BaseException as error:
            failure = failure or f'evidence: {type(error).__name__}: {error}'
            safe_to_remove = False  # keep owned checkout if corpus could not be copied
        try:
            if safe_to_remove:
                if registered:
                    git(repo, 'worktree', 'remove', *(['--force'] if result.get('source_untracked') else []), str(source))
                elif source.exists():
                    # No prune or broad cleanup: a partial checkout stays for inspection.
                    raise RuntimeError('partial nightly worktree retained')
                require(shutil.rmtree.avoids_symlink_attacks, 'safe recursive cleanup unavailable')
                for name in ('cache', 'home', 'tmp', 'gopath'):
                    path = run / name
                    if path.exists():
                        require(not path.is_symlink(), 'refusing cleanup of symlink')
                        shutil.rmtree(path)
        except BaseException as error:
            failure = failure or f'cleanup: {type(error).__name__}: {error}'
        if cancellation_requested:
            failure = failure or 'nightly fuzzing interrupted'
        result['source_retained'] = source.exists()
        result['failure'] = failure
        result['complete'] = failure is None and not cancellation_requested and bool(targets) and all(row['state'] not in ('not-run', 'running', 'interrupted') for row in result['targets'])
        result['passed'] = bool(result['complete'] and failure is None and result.get('source_unchanged') and
                                all(row['state'] == 'passed' for row in result['targets']))
        result['phase'] = 'complete' if result['complete'] else 'incomplete'
        result['completed_at'] = time.time()
        write_json(receipt, result)
        for sig, old in old_handlers.items():
            signal.signal(sig, old)
    print(receipt, flush=True)
    return 0 if result['passed'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--sha', required=True)
    parser.add_argument('--tree', required=True)
    parser.add_argument('--evidence-dir', type=Path, required=True)
    parser.add_argument('--gomodcache', type=Path, required=True)
    parser.add_argument('--go', type=Path, required=True, help='Exact absolute trusted Go executable')
    parser.add_argument('--go-sha256', required=True, help='Expected Go executable SHA256 from accepted tool inventory')
    parser.add_argument('--tool-inventory-sha256', required=True, help='Accepted canonical direct Go/CC/CXX inventory SHA256')
    parser.add_argument('--max-workers', type=int, default=MAX_WORKERS)
    args = parser.parse_args()
    os.umask(0o077)
    return run_nightly(args.repo.resolve(strict=True), args.sha, args.tree,
                       args.evidence_dir.absolute(), args.gomodcache.resolve(strict=True), args.go, args.go_sha256, args.tool_inventory_sha256, args.max_workers)


if __name__ == '__main__':
    raise SystemExit(main())
