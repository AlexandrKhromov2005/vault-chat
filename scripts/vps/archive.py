"""Verify our backup format before any extraction as root."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile

FILES = {'auth.dump', 'chat.dump', 'media.dump', 'config.tar.gz', 'media-objects.tar.gz', 'images.txt'}
PREVIEW_MEMBERS = frozenset({
    '.env.preview',
    'deployments/docker-compose.preview.yml',
    'deployments/docker-compose.preview-media.yml',
})
CONFIG_FILES = frozenset({
    '.env.vps', '.env.monitoring', '.env.rpc', '.env.email', '.env.push',
    '.env.cnpg', '.env.nats_ha',
    'deployments/docker-compose.email.yml', 'deployments/docker-compose.mtls.yml',
    'deployments/docker-compose.push.yml', 'deployments/docker-compose.vps.yml',
    'deployments/monitoring/app.yml',
}) | PREVIEW_MEMBERS
MAX_PREVIEW_BYTES = 4096
NATS_HA_MARKER = '.env.nats_ha'
NATS_HA_MARKER_CONTENT = b'NATS_PROFILE=ha\n'
MAX_NATS_HA_MARKER_BYTES = 64
MAX_NATS_ROUTE_FILE_BYTES = 1024 * 1024
NATS_HA_ROUTE_PREFIX = ('secrets', 'nats-routes')
NATS_HA_ROUTE_DIRS = frozenset({
    'secrets/nats-routes',
    'secrets/nats-routes/ca',
    'secrets/nats-routes/peers',
    *(f'secrets/nats-routes/peers/{name}'
      for name in ('nats-ha-a', 'nats-ha-b', 'nats-ha-c')),
})
NATS_HA_ROUTE_FILES = frozenset({
    'secrets/nats-routes/ca/ca.key',
    'secrets/nats-routes/ca/ca.pem',
    *(f'secrets/nats-routes/peers/{name}/{key}'
      for name in ('nats-ha-a', 'nats-ha-b', 'nats-ha-c')
      for key in ('ca.pem', 'tls.crt', 'tls.key')),
})
_PREVIEW_KEYS = frozenset({'PREVIEW_IMAGE_TAG', 'PREVIEW_MEDIA_ENABLED'})
_PREVIEW_KEY_RE = re.compile(r'[A-Z][A-Z0-9_]*\Z')
_PREVIEW_TAG_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')
MAX_CNPG_MARKER_BYTES = 4096
_CNPG_KEYS = frozenset({
    'version',
    'postgres_image',
    'operator_image',
    'storage_profile',
    'nats_profile',
})
_CNPG_POSTGRES_IMAGE_RE = re.compile(
    r'ghcr\.io/cloudnative-pg/postgresql:16\.(?:0|[1-9][0-9]*)-system-trixie'
    r'@sha256:[0-9a-f]{64}\Z'
)
_CNPG_OPERATOR_IMAGE_RE = re.compile(
    r'ghcr\.io/cloudnative-pg/cloudnative-pg:1\.31\.0@sha256:[0-9a-f]{64}\Z'
)


def _cnpg_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def _cnpg_constant(_value):
    raise ValueError('non-finite number')


def parse_cnpg_marker(text):
    """Strictly validate .env.cnpg, matching scripts/vps/cnpg_active_profile.py."""
    if not isinstance(text, str):
        raise ValueError('CNPG active profile marker must be UTF-8 text')
    if not text.strip():
        raise ValueError('CNPG active profile marker is empty')
    if '\x00' in text or '\r' in text:
        raise ValueError('CNPG active profile marker contains control characters')
    try:
        encoded = text.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('CNPG active profile marker is not valid UTF-8') from None
    if len(encoded) > MAX_CNPG_MARKER_BYTES:
        raise ValueError('CNPG active profile marker exceeds the size budget')
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_cnpg_pairs,
            parse_constant=_cnpg_constant,
        )
    except (ValueError, RecursionError, UnicodeError):
        raise ValueError('CNPG active profile marker is not valid JSON') from None
    if not isinstance(parsed, dict) or set(parsed) != _CNPG_KEYS:
        raise ValueError('CNPG active profile marker has an invalid schema')
    if type(parsed['version']) is not int or parsed['version'] != 1:
        raise ValueError('CNPG active profile marker version must be 1')
    postgres = parsed['postgres_image']
    operator = parsed['operator_image']
    if not isinstance(postgres, str) or not _CNPG_POSTGRES_IMAGE_RE.fullmatch(postgres):
        raise ValueError('CNPG active profile marker has an invalid postgres image')
    if not isinstance(operator, str) or not _CNPG_OPERATOR_IMAGE_RE.fullmatch(operator):
        raise ValueError('CNPG active profile marker has an invalid operator image')
    if parsed['storage_profile'] != 'four-independent-strict-sync-3':
        raise ValueError('CNPG active profile marker has an invalid storage profile')
    if parsed['nats_profile'] != 'standalone':
        raise ValueError('CNPG active profile marker has an invalid NATS profile')
    return postgres, operator


def parse_preview_config(text):
    """Strictly parse the opt-in preview file, matching scripts/vps/preview.py."""
    if not isinstance(text, str):
        raise ValueError('invalid .env.preview: expected UTF-8 text')
    if '\x00' in text or '\r' in text:
        raise ValueError('invalid .env.preview: control characters are not allowed')
    lines = text.splitlines()
    if len(lines) != 2:
        raise ValueError(
            'invalid .env.preview: expected exactly PREVIEW_IMAGE_TAG and PREVIEW_MEDIA_ENABLED'
        )
    values = {}
    for line in lines:
        if not line or line != line.strip():
            raise ValueError('invalid .env.preview: malformed line')
        key, separator, value = line.partition('=')
        if (not separator or not _PREVIEW_KEY_RE.fullmatch(key)
                or key not in _PREVIEW_KEYS):
            raise ValueError('invalid .env.preview: unknown or malformed line')
        if key in values:
            raise ValueError(f'invalid .env.preview: duplicate {key}')
        values[key] = value
    if set(values) != _PREVIEW_KEYS:
        raise ValueError('invalid .env.preview: missing required key')
    tag = values['PREVIEW_IMAGE_TAG']
    if not _PREVIEW_TAG_RE.fullmatch(tag):
        raise ValueError('PREVIEW_IMAGE_TAG must be a valid Docker tag')
    flag = values['PREVIEW_MEDIA_ENABLED']
    if flag not in ('0', '1'):
        raise ValueError('invalid .env.preview: PREVIEW_MEDIA_ENABLED must be 0 or 1')
    return tag, flag == '1'


def _verify_nats_ha_config(archive, files, route_members):
    marker = files.get(NATS_HA_MARKER)
    if marker is not None:
        # Never accept a config-only HA archive as a recoverable broker state.
        # A later version must include independently verified stream/consumer
        # snapshot or an explicit authenticated empty-store drain receipt.
        raise ValueError('NATS HA restore requires verified JetStream backup/restore support')
    if route_members:
        for key, member in route_members.items():
            if key in NATS_HA_ROUTE_DIRS:
                if not member.isdir() or member.mode & 0o777 != 0o700:
                    raise ValueError('NATS HA route directory has invalid permissions in backup')
            elif key in NATS_HA_ROUTE_FILES:
                if not member.isfile() or member.mode & 0o777 != 0o600:
                    raise ValueError('NATS HA route material must be private regular files in backup')
                if member.size <= 0 or member.size > MAX_NATS_ROUTE_FILE_BYTES:
                    raise ValueError('NATS HA route material has an invalid size in backup')
            else:
                raise ValueError('Unexpected NATS HA route material path in backup')
        present = {key for key in route_members if key in NATS_HA_ROUTE_FILES}
        if present != NATS_HA_ROUTE_FILES:
            raise ValueError('Incomplete NATS HA route material in backup')


def _verify_config_archive(archive):
    seen = set()
    files = {}
    route_members = {}
    for member in archive:
        p = PurePosixPath(member.name)
        if p.is_absolute() or '..' in p.parts or not (member.isfile() or member.isdir()):
            raise ValueError('Unsafe archive member')
        key = p.as_posix()
        if key in seen:
            raise ValueError('Duplicate archive member')
        seen.add(key)
        if key in CONFIG_FILES:
            if not member.isfile():
                raise ValueError('Configuration member is not a regular file')
            files[key] = member
        elif p.parts[:1] != ('secrets',):
            raise ValueError('Unexpected configuration path')
        elif p.parts[:2] == NATS_HA_ROUTE_PREFIX:
            route_members[key] = member
    cnpg_pins = None
    cnpg_member = files.get('.env.cnpg')
    if cnpg_member is not None:
        if stat.S_IMODE(cnpg_member.mode) != 0o600:
            raise ValueError('CNPG active profile marker must have mode 0600 in backup')
        if cnpg_member.uid != 0 or cnpg_member.gid != 0:
            raise ValueError('CNPG active profile marker must be owned by root in backup')
        if cnpg_member.size > MAX_CNPG_MARKER_BYTES:
            raise ValueError('CNPG active profile marker exceeds the size budget')
        with archive.extractfile(cnpg_member) as stream:
            raw = stream.read(MAX_CNPG_MARKER_BYTES + 1)
        if len(raw) > MAX_CNPG_MARKER_BYTES:
            raise ValueError('CNPG active profile marker exceeds the size budget')
        try:
            marker_text = raw.decode('utf-8')
        except UnicodeDecodeError:
            raise ValueError('Invalid CNPG active profile marker in backup') from None
        try:
            cnpg_pins = parse_cnpg_marker(marker_text)
        except ValueError as error:
            raise ValueError(f'Invalid CNPG active profile marker in backup: {error}') from None
    present = PREVIEW_MEMBERS & set(files)
    if present and present != PREVIEW_MEMBERS:
        raise ValueError('Incomplete preview configuration in backup')
    _verify_nats_ha_config(archive, files, route_members)
    if not present:
        return cnpg_pins
    member = files['.env.preview']
    if member.size > MAX_PREVIEW_BYTES:
        raise ValueError('Preview configuration exceeds the size budget')
    with archive.extractfile(member) as stream:
        raw = stream.read(MAX_PREVIEW_BYTES + 1)
    if len(raw) > MAX_PREVIEW_BYTES:
        raise ValueError('Preview configuration exceeds the size budget')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('Invalid preview configuration in backup') from None
    try:
        parse_preview_config(text)
    except ValueError as error:
        raise ValueError(f'Invalid preview configuration in backup: {error}') from None
    return cnpg_pins


def checksum(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify(root):
    root = Path(root)
    version = (root / 'COMPLETE').read_text().strip()
    if version not in ('1', '2'):
        raise ValueError('Unsupported or incomplete backup')
    all_files = FILES | {'calls.dump'}
    required_files = FILES
    expected_files = all_files if version == '1' else {name + '.age' if name != 'images.txt' else name for name in all_files}
    required_files = required_files if version == '1' else {name + '.age' if name != 'images.txt' else name for name in required_files}
    entries = {}
    for line in (root / 'SHA256SUMS').read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([a-z.-]+)', line)
        if not match or match[2] not in expected_files or match[2] in entries:
            raise ValueError('Invalid checksum manifest')
        entries[match[2]] = match[1]
    if not required_files.issubset(entries) or not set(entries).issubset(expected_files):
        raise ValueError('Missing or unexpected backup files')
    for name, expected in entries.items():
        if (root / name).is_symlink():
            raise ValueError('Backup files must not be symbolic links')
        with (root / name).open('rb') as stream:
            actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if actual != expected:
            raise ValueError(f'Checksum mismatch: {name}')
    if version == '2':
        print('Encrypted backup checksums verified; decryption required before extraction')
        return
    cnpg_pins = None
    for name in ['config.tar.gz', 'media-objects.tar.gz']:
        with tarfile.open(root / name) as archive:
            if name == 'config.tar.gz':
                cnpg_pins = _verify_config_archive(archive)
                continue
            for member in archive:
                p = PurePosixPath(member.name)
                if p.is_absolute() or '..' in p.parts or not (member.isfile() or member.isdir()):
                    raise ValueError('Unsafe archive member')
    if cnpg_pins is not None:
        images = (root / 'images.txt').read_text().splitlines()
        for image in cnpg_pins:
            if image not in images:
                raise ValueError('CNPG active profile image reference is missing from images.txt')
    print('Backup checksums, format and archive paths verified')


def decrypt(root, destination, identity):
    root, destination = Path(root), Path(destination)
    verify(root)
    # Backups made before Calls existed have no dump of it.
    files = sorted(FILES | ({'calls.dump'} if 'calls.dump.age\n' in (root / 'SHA256SUMS').read_text() else set()))
    for name in files:
        target = destination / name
        if name == 'images.txt':
            target.write_bytes((root / name).read_bytes())
        else:
            subprocess.run(['age', '--decrypt', '--identity', identity, '--output', str(target), str(root / (name + '.age'))], check=True)
    (destination / 'COMPLETE').write_text('1\n')
    (destination / 'SHA256SUMS').write_text(''.join(checksum(destination / name) + '  ' + name + '\n' for name in files))
    verify(destination)


if __name__ == '__main__':
    if len(sys.argv) == 4:
        decrypt(sys.argv[1], sys.argv[2], sys.argv[3])
    else:
        verify(sys.argv[1])
