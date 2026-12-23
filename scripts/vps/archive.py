"""Verify our backup format before any extraction as root."""
import hashlib
from pathlib import Path, PurePosixPath
import re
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
    'deployments/docker-compose.email.yml', 'deployments/docker-compose.mtls.yml',
    'deployments/docker-compose.push.yml', 'deployments/docker-compose.vps.yml',
    'deployments/monitoring/app.yml',
}) | PREVIEW_MEMBERS
MAX_PREVIEW_BYTES = 4096
_PREVIEW_KEYS = frozenset({'PREVIEW_IMAGE_TAG', 'PREVIEW_MEDIA_ENABLED'})
_PREVIEW_KEY_RE = re.compile(r'[A-Z][A-Z0-9_]*\Z')
_PREVIEW_TAG_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')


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


def _verify_config_archive(archive):
    seen = set()
    files = {}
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
    present = PREVIEW_MEMBERS & set(files)
    if present and present != PREVIEW_MEMBERS:
        raise ValueError('Incomplete preview configuration in backup')
    if not present:
        return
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
    for name in ['config.tar.gz', 'media-objects.tar.gz']:
        with tarfile.open(root / name) as archive:
            if name == 'config.tar.gz':
                _verify_config_archive(archive)
                continue
            for member in archive:
                p = PurePosixPath(member.name)
                if p.is_absolute() or '..' in p.parts or not (member.isfile() or member.isdir()):
                    raise ValueError('Unsafe archive member')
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
