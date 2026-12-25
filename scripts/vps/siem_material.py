#!/usr/bin/env python3
"""Prepare private operator material for the opt-in single-VPS SIEM overlay.

This is a focused manual helper. It uses only local OpenSSL and htpasswd,
never contacts Kubernetes or the network, and never prints private keys,
passwords, hashes or credentials. It does not install, activate or rotate
anything. Existing complete material is validated and preserved unchanged.
"""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

CA_CN = 'vault-siem-ca'
NODE_CN = 'vault-siem-node'
ADMIN_CN = 'vault-siem-admin'
NODE_FQDN = 'opensearch.vault-siem.svc.cluster.local'
NODE_SANS = frozenset({'DNS:localhost', f'DNS:{NODE_FQDN}', 'IP:127.0.0.1'})
CA_DAYS = 3650
LEAF_DAYS = 180
MAX_FILE_BYTES = 1024 * 1024
BCRYPT_COST = 12
RESERVED_USERNAMES = frozenset({
    'admin', 'analyst', 'kibanaro', 'kibanaserver', 'logstash', 'readall',
    'securityadmin', 'snapshotrestore', 'writer',
})
ROLES = (
    ('vault_siem_writer', 'writer'),
    ('vault_siem_analyst', 'analyst'),
)
FILES = (
    'ca.crt',
    'ca.key',
    'node.crt',
    'node.key',
    'admin.crt',
    'admin.key',
    'internal_users.yml',
    'roles_mapping.yml',
    'credentials.json',
)
REQUIRED_FILES = frozenset(FILES)
SECRET_NODE_TLS = 'vault-siem-opensearch-tls'
SECRET_COLLECTOR_CA = 'vault-siem-opensearch-ca'
SECRET_WRITER = 'vault-siem-opensearch-credentials'


def _lstat(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _check_private_parent(root):
    parent = Path(os.path.abspath(root.parent))
    for component in reversed((parent, *parent.parents)):
        if component.is_symlink():
            raise ValueError('operator root parent must not contain a symlink')
    stat_result = _lstat(parent)
    if stat_result is None or not stat.S_ISDIR(stat_result.st_mode):
        raise ValueError('operator root parent must be a real directory')
    if stat_result.st_uid != os.geteuid() or stat.S_IMODE(stat_result.st_mode) & 0o022:
        raise ValueError('operator root parent must be operator-owned and not group- or world-writable')


def _check_root_directory(root):
    stat_result = _lstat(root)
    if stat_result is None:
        return None
    if stat.S_ISLNK(stat_result.st_mode) or not stat.S_ISDIR(stat_result.st_mode):
        raise ValueError('operator root must be a real directory, not a symlink or file')
    if stat.S_IMODE(stat_result.st_mode) != 0o700:
        raise ValueError('operator root must have mode 0700')
    if stat_result.st_uid != os.geteuid():
        raise ValueError('operator root must be owned by the current operator')
    return stat_result


def _check_private_file(path):
    stat_result = os.lstat(path)
    if stat.S_ISLNK(stat_result.st_mode) or not stat.S_ISREG(stat_result.st_mode):
        raise ValueError('operator material files must be regular files, not symlinks')
    if stat_result.st_nlink != 1:
        raise ValueError('operator material files must not be hard links')
    if stat_result.st_uid != os.geteuid():
        raise ValueError('operator material files must be owned by the current operator')
    if stat.S_IMODE(stat_result.st_mode) != 0o600:
        raise ValueError('operator material files must have mode 0600')
    return stat_result


def _read_material(root):
    _check_private_parent(root)
    if _check_root_directory(root) is None:
        raise ValueError('operator material root is missing')
    names = set(os.listdir(root))
    if names != REQUIRED_FILES:
        if REQUIRED_FILES - names:
            raise ValueError('incomplete operator material set')
        raise ValueError('unexpected entries in operator material root')
    files = {}
    for name in FILES:
        path = root / name
        inspected = _check_private_file(path)
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
            with os.fdopen(fd, 'rb') as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino) != (inspected.st_dev, inspected.st_ino) or not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid() or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600:
                    raise ValueError('operator material changed while reading')
                data = stream.read(MAX_FILE_BYTES + 1)
                if len(data) > MAX_FILE_BYTES:
                    raise ValueError('operator material file exceeds size bound')
                files[name] = data.decode('utf-8')
        except (OSError, UnicodeError):
            raise ValueError('operator material file is not readable UTF-8 PEM or YAML') from None
    return files


def _write_private(path, content):
    data = content.encode('utf-8')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(data)
    os.chmod(path, 0o600)


def _set_private(path):
    stat_result = os.lstat(path)
    if stat.S_ISLNK(stat_result.st_mode) or not stat.S_ISREG(stat_result.st_mode):
        raise ValueError('generated material must be a regular file')
    os.chmod(path, 0o600)


def _tool(name):
    executable = shutil.which(name)
    if not executable:
        raise ValueError(f'{name} is required in PATH')
    return executable


def _run(command, *, input_text=None, cwd=None):
    try:
        return subprocess.run(
            [str(part) for part in command],
            input=input_text,
            text=True,
            capture_output=True,
            timeout=60,
            cwd=cwd,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError('required local command failed to run') from None


def _openssl_result(*arguments, cwd=None):
    return _run([_tool('openssl'), *arguments], cwd=cwd)


def _openssl(*arguments, cwd=None):
    result = _openssl_result(*arguments, cwd=cwd)
    if result.returncode != 0:
        raise ValueError('OpenSSL operation failed')
    return result.stdout


def _openssl_verify(ca_path, leaf_path, purpose='any', expect_success=True):
    arguments = ['verify', '-CAfile', str(ca_path), '-purpose', purpose, str(leaf_path)]
    result = _openssl_result(*arguments)
    success = result.returncode == 0
    if expect_success and not success:
        raise ValueError('certificate trust verification failed')
    if not expect_success and success:
        raise ValueError('certificate extended key usage is broader than required')


def _certificate_text(text, label):
    stripped = text.strip()
    if (not stripped.startswith('-----BEGIN CERTIFICATE-----')
            or not stripped.endswith('-----END CERTIFICATE-----')
            or stripped.count('-----BEGIN CERTIFICATE-----') != 1):
        raise ValueError(f'{label} certificate must be a single PEM certificate')


def _pkcs8_key_text(text, label):
    stripped = text.strip()
    if (not stripped.startswith('-----BEGIN PRIVATE KEY-----')
            or not stripped.endswith('-----END PRIVATE KEY-----')
            or stripped.count('-----BEGIN PRIVATE KEY-----') != 1):
        raise ValueError(f'{label} key must be a PKCS8 private key')


def _cert_subject(path):
    output = _openssl('x509', '-in', str(path), '-noout', '-subject', '-nameopt', 'RFC2253')
    for line in output.splitlines():
        if line.strip().lower().startswith('subject='):
            subject = line.split('=', 1)[1].strip()
            return re.sub(r'\s*=\s*', '=', subject)
    raise ValueError('OpenSSL did not return a certificate subject')


def _cert_extension(path, name):
    result = _openssl_result('x509', '-in', str(path), '-noout', '-ext', name)
    if result.returncode != 0:
        return None
    lines = result.stdout.splitlines()
    if len(lines) < 2:
        return None
    body = []
    for line in lines[1:]:
        value = line.strip()
        if value and not value.lower().startswith('no extensions'):
            body.append(value)
    joined = ' '.join(body).strip()
    if not joined or joined.lower().startswith('no '):
        return None
    return joined


def _parse_sans(value):
    if value is None:
        return frozenset()
    result = set()
    for raw_token in value.split(','):
        token = raw_token.strip()
        if not token:
            continue
        if token.startswith('IP Address:'):
            token = 'IP:' + token.split(':', 1)[1].strip()
        result.add(token)
    return frozenset(result)


def _parse_ekus(value):
    if value is None:
        return frozenset()
    aliases = {
        'serverAuth': 'serverAuth',
        'clientAuth': 'clientAuth',
        'TLS Web Server Authentication': 'serverAuth',
        'TLS Web Client Authentication': 'clientAuth',
    }
    result = set()
    for raw_token in value.split(','):
        token = raw_token.strip()
        if not token:
            continue
        if token not in aliases:
            raise ValueError('unexpected certificate extended key usage')
        result.add(aliases[token])
    return frozenset(result)


def _is_ca_certificate(path):
    value = _cert_extension(path, 'basicConstraints')
    if value is None:
        raise ValueError('certificate basic constraints are missing')
    match = re.match(r'CA:(TRUE|FALSE)\b', value)
    if not match:
        raise ValueError('certificate basic constraints are invalid')
    return match.group(1) == 'TRUE'


def _public_key_from_key(path):
    return _openssl('pkey', '-in', str(path), '-pubout').strip()


def _public_key_from_cert(path):
    return _openssl('x509', '-in', str(path), '-noout', '-pubkey').strip()


def _internal_users_yaml(writer_user, writer_hash, analyst_user, analyst_hash):
    return (
        '_meta:\n'
        '  type: "internalusers"\n'
        '  config_version: 2\n'
        '\n'
        f'{writer_user}:\n'
        f'  hash: {json.dumps(writer_hash)}\n'
        '  reserved: false\n'
        '  backend_roles: []\n'
        '  description: "SIEM collector writer"\n'
        '\n'
        f'{analyst_user}:\n'
        f'  hash: {json.dumps(analyst_hash)}\n'
        '  reserved: false\n'
        '  backend_roles: []\n'
        '  description: "SIEM analyst"\n'
    )


def _roles_mapping_yaml(writer_user, analyst_user):
    return (
        '_meta:\n'
        '  type: "rolesmapping"\n'
        '  config_version: 2\n'
        '\n'
        'vault_siem_writer:\n'
        '  users:\n'
        f'    - {json.dumps(writer_user)}\n'
        '  backend_roles: []\n'
        '  hosts: []\n'
        '\n'
        'vault_siem_analyst:\n'
        '  users:\n'
        f'    - {json.dumps(analyst_user)}\n'
        '  backend_roles: []\n'
        '  hosts: []\n'
    )


def _validate_username(username, label):
    if not isinstance(username, str):
        raise ValueError(f'{label} username must be a string')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', username):
        raise ValueError(f'{label} username is not a valid security username')
    if username.casefold() in RESERVED_USERNAMES:
        raise ValueError(f'{label} username must not be a default or demo identity')


def _validate_password(password, label):
    if not isinstance(password, str):
        raise ValueError(f'{label} password must be a string')
    if not 32 <= len(password) <= 256 or not re.fullmatch(r'[A-Za-z0-9_-]+', password):
        raise ValueError(f'{label} password is not a strong random value')


def _parse_credentials(text):
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise ValueError('private credentials file is not valid JSON') from None
    if not isinstance(data, dict) or set(data) != {'writer', 'analyst'}:
        raise ValueError('private credentials file must contain writer and analyst only')
    credentials = {}
    for label in ('writer', 'analyst'):
        entry = data[label]
        if not isinstance(entry, dict) or set(entry) != {'username', 'password'}:
            raise ValueError('private credentials entry has unexpected fields')
        _validate_username(entry['username'], label)
        _validate_password(entry['password'], label)
        credentials[label] = {'username': entry['username'], 'password': entry['password']}
    if credentials['writer']['username'] == credentials['analyst']['username']:
        raise ValueError('writer and analyst usernames must be unique')
    if credentials['writer']['password'] == credentials['analyst']['password']:
        raise ValueError('writer and analyst passwords must be unique')
    return credentials


def _validate_security_files(root, files, credentials):
    writer_user = credentials['writer']['username']
    analyst_user = credentials['analyst']['username']
    internal_users = files['internal_users.yml']
    roles_mapping = files['roles_mapping.yml']
    for label in ('writer', 'analyst'):
        raw_password = credentials[label]['password']
        if raw_password in internal_users or raw_password in roles_mapping:
            raise ValueError('raw passwords must not appear in security YAML')
    hashes = re.findall(r'^  hash: "(\$2[aby]\$12\$[./A-Za-z0-9]{53})"$', internal_users, re.M)
    if len(hashes) != 2:
        raise ValueError('internal_users.yml must contain exactly two bcrypt cost-12 hashes')
    if hashes[0] == hashes[1]:
        raise ValueError('writer and analyst password hashes must be distinct')
    if internal_users != _internal_users_yaml(writer_user, hashes[0], analyst_user, hashes[1]):
        raise ValueError('internal_users.yml does not match private operator identities')
    if roles_mapping != _roles_mapping_yaml(writer_user, analyst_user):
        raise ValueError('roles_mapping.yml does not match reviewed SIEM roles')
    # Validate that the private password really matches the installed bcrypt
    # hash, not merely its format. htpasswd reads the password on stdin and
    # the mode-0600 scratch file contains hashes only.
    with tempfile.TemporaryDirectory(prefix='.siem-verify-', dir=root.parent) as temp:
        hash_file = Path(temp) / 'htpasswd'
        _write_private(hash_file, f'{writer_user}:{hashes[0]}\n{analyst_user}:{hashes[1]}\n')
        for label in ('writer', 'analyst'):
            entry = credentials[label]
            result = _run([_tool('htpasswd'), '-vi', hash_file, entry['username']],
                          input_text=entry['password'] + '\n')
            if result.returncode != 0:
                raise ValueError('private SIEM credentials do not match installed bcrypt hashes')



def _validate_material_contents(root, files):
    _pkcs8_key_text(files['ca.key'], 'CA')
    _pkcs8_key_text(files['node.key'], 'node')
    _pkcs8_key_text(files['admin.key'], 'admin')
    _certificate_text(files['ca.crt'], 'CA')
    _certificate_text(files['node.crt'], 'node')
    _certificate_text(files['admin.crt'], 'admin')

    ca_crt = root / 'ca.crt'
    node_crt = root / 'node.crt'
    admin_crt = root / 'admin.crt'
    if _cert_subject(ca_crt) != f'CN={CA_CN}':
        raise ValueError('CA distinguished name does not match reviewed configuration')
    if _cert_subject(node_crt) != f'CN={NODE_CN}':
        raise ValueError('node distinguished name does not match reviewed opensearch.yml')
    if _cert_subject(admin_crt) != f'CN={ADMIN_CN}':
        raise ValueError('admin distinguished name does not match reviewed opensearch.yml')

    if not _is_ca_certificate(ca_crt):
        raise ValueError('CA certificate must be a CA')
    if _is_ca_certificate(node_crt) or _is_ca_certificate(admin_crt):
        raise ValueError('leaf certificates must not be CAs')

    if _parse_sans(_cert_extension(node_crt, 'subjectAltName')) != NODE_SANS:
        raise ValueError('node certificate SANs do not match reviewed service names')
    if _parse_sans(_cert_extension(admin_crt, 'subjectAltName')):
        raise ValueError('admin client certificate must not contain SANs')
    if _parse_ekus(_cert_extension(node_crt, 'extendedKeyUsage')) != frozenset({'serverAuth', 'clientAuth'}):
        raise ValueError('node certificate must have explicit serverAuth and clientAuth EKUs')
    if _parse_ekus(_cert_extension(admin_crt, 'extendedKeyUsage')) != frozenset({'clientAuth'}):
        raise ValueError('admin certificate must have clientAuth EKU only')

    if _cert_extension(ca_crt, 'basicConstraints') != 'CA:TRUE, pathlen:0' or 'Certificate Sign' not in (_cert_extension(ca_crt, 'keyUsage') or ''):
        raise ValueError('dedicated CA signing constraints are invalid')
    _openssl('verify', '-check_ss_sig', '-CAfile', str(ca_crt), str(ca_crt))
    for leaf in (node_crt, admin_crt):
        _openssl_verify(ca_crt, leaf)
    _openssl_verify(ca_crt, node_crt, 'sslserver')
    _openssl_verify(ca_crt, node_crt, 'sslclient')
    _openssl_verify(ca_crt, admin_crt, 'sslclient')
    _openssl_verify(ca_crt, admin_crt, 'sslserver', expect_success=False)

    key_pairs = (('ca.key', ca_crt), ('node.key', node_crt), ('admin.key', admin_crt))
    public_keys = {}
    for key_name, cert_path in key_pairs:
        key_public = _public_key_from_key(root / key_name)
        if key_public != _public_key_from_cert(cert_path):
            raise ValueError('certificate and private key do not match')
        public_keys[key_name] = key_public
    if len(set(public_keys.values())) != len(key_pairs):
        raise ValueError('CA, node and admin keys must be distinct')

    credentials = _parse_credentials(files['credentials.json'])
    _validate_security_files(root, files, credentials)
    return credentials


def validate_material(root):
    """Validate a complete existing private material set without changing it."""
    root = Path(root)
    files = _read_material(root)
    _validate_material_contents(root, files)


def node_secret_mapping(root):
    """Return only the node TLS Secret keys from a validated material set."""
    return secret_mappings(root)[SECRET_NODE_TLS]


def collector_ca_secret_mapping(root):
    """Return only the collector CA Secret key from a validated material set."""
    return secret_mappings(root)[SECRET_COLLECTOR_CA]


def writer_credential_mapping(root):
    """Explicitly return only the writer collector credentials from operator storage."""
    root = Path(root)
    files = _read_material(root)
    credentials = _validate_material_contents(root, files)
    writer = credentials['writer']
    return {
        SECRET_WRITER: {
            'username': writer['username'],
            'password': writer['password'],
        },
    }


def secret_mappings(root, *, include_writer=False):
    """Return separate node TLS and collector CA Secret mappings.

    Writer credentials are omitted unless include_writer is explicitly true or
    writer_credential_mapping() is requested separately after security setup.
    """
    root = Path(root)
    files = _read_material(root)
    _validate_material_contents(root, files)
    mappings = {
        SECRET_NODE_TLS: {
            'ca.crt': files['ca.crt'],
            'node.crt': files['node.crt'],
            'node.key': files['node.key'],
        },
        SECRET_COLLECTOR_CA: {
            'ca.crt': files['ca.crt'],
        },
    }
    if include_writer:
        mappings.update(writer_credential_mapping(root))
    return mappings


def bcrypt_hash(username, password):
    """Create a bcrypt cost-12 hash with htpasswd -nBi, passing the password only on stdin."""
    htpasswd = _tool('htpasswd')
    result = _run([htpasswd, '-nBi', '-C', str(BCRYPT_COST), username], input_text=password + '\n')
    if result.returncode != 0:
        raise ValueError('htpasswd failed for a generated operator identity')
    prefix = username + ':'
    for line in result.stdout.splitlines():
        if line.startswith(prefix):
            value = line[len(prefix):].strip()
            if re.fullmatch(r'\$2[aby]\$12\$[./A-Za-z0-9]{53}', value):
                return value
    raise ValueError('htpasswd did not return a bcrypt cost-12 hash')


def _generate_into(directory):
    ca_key = directory / 'ca.key'
    ca_crt = directory / 'ca.crt'
    node_key = directory / 'node.key'
    node_crt = directory / 'node.crt'
    admin_key = directory / 'admin.key'
    admin_crt = directory / 'admin.crt'

    _openssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
             '-out', str(ca_key), cwd=directory)
    _set_private(ca_key)
    _openssl('req', '-x509', '-new', '-key', str(ca_key), '-sha256', '-days', str(CA_DAYS),
             '-subj', f'/CN={CA_CN}',
             '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
             '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
             '-out', str(ca_crt), cwd=directory)
    _set_private(ca_crt)

    _openssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
             '-out', str(node_key), cwd=directory)
    _set_private(node_key)
    node_csr = directory / 'node.csr'
    node_ext = directory / 'node.ext'
    _openssl('req', '-new', '-key', str(node_key), '-subj', f'/CN={NODE_CN}',
             '-out', str(node_csr), cwd=directory)
    _write_private(node_ext, (
        'basicConstraints=critical,CA:FALSE\n'
        'keyUsage=critical,digitalSignature,keyEncipherment\n'
        'extendedKeyUsage=serverAuth,clientAuth\n'
        f'subjectAltName=DNS:localhost,DNS:{NODE_FQDN},IP:127.0.0.1\n'
    ))
    _openssl('x509', '-req', '-in', str(node_csr), '-CA', str(ca_crt), '-CAkey', str(ca_key),
             '-set_serial', str(secrets.randbits(127) + 1), '-days', str(LEAF_DAYS), '-sha256',
             '-extfile', str(node_ext), '-out', str(node_crt), cwd=directory)
    _set_private(node_crt)
    node_csr.unlink()
    node_ext.unlink()

    _openssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
             '-out', str(admin_key), cwd=directory)
    _set_private(admin_key)
    admin_csr = directory / 'admin.csr'
    admin_ext = directory / 'admin.ext'
    _openssl('req', '-new', '-key', str(admin_key), '-subj', f'/CN={ADMIN_CN}',
             '-out', str(admin_csr), cwd=directory)
    _write_private(admin_ext, (
        'basicConstraints=critical,CA:FALSE\n'
        'keyUsage=critical,digitalSignature\n'
        'extendedKeyUsage=clientAuth\n'
    ))
    _openssl('x509', '-req', '-in', str(admin_csr), '-CA', str(ca_crt), '-CAkey', str(ca_key),
             '-set_serial', str(secrets.randbits(127) + 1), '-days', str(LEAF_DAYS), '-sha256',
             '-extfile', str(admin_ext), '-out', str(admin_crt), cwd=directory)
    _set_private(admin_crt)
    admin_csr.unlink()
    admin_ext.unlink()

    while True:
        writer_user = 'siem_writer_' + secrets.token_hex(8)
        analyst_user = 'siem_analyst_' + secrets.token_hex(8)
        if (writer_user != analyst_user
                and writer_user.casefold() not in RESERVED_USERNAMES
                and analyst_user.casefold() not in RESERVED_USERNAMES):
            break
    writer_password = secrets.token_urlsafe(32)
    analyst_password = secrets.token_urlsafe(32)
    while analyst_password == writer_password:
        analyst_password = secrets.token_urlsafe(32)
    writer_hash = bcrypt_hash(writer_user, writer_password)
    analyst_hash = bcrypt_hash(analyst_user, analyst_password)
    credentials = {
        'writer': {'username': writer_user, 'password': writer_password},
        'analyst': {'username': analyst_user, 'password': analyst_password},
    }
    _write_private(directory / 'credentials.json',
                   json.dumps(credentials, indent=2, sort_keys=True) + '\n')
    _write_private(directory / 'internal_users.yml',
                   _internal_users_yaml(writer_user, writer_hash, analyst_user, analyst_hash))
    _write_private(directory / 'roles_mapping.yml',
                   _roles_mapping_yaml(writer_user, analyst_user))
    for name in FILES:
        _set_private(directory / name)


def prepare_material(root):
    """Validate or atomically prepare a complete private operator material set."""
    root = Path(root)
    _check_private_parent(root)
    existing = _check_root_directory(root)
    if existing is not None and os.listdir(root):
        validate_material(root)
        return secret_mappings(root)

    staging = Path(tempfile.mkdtemp(prefix='.siem-material-', dir=str(root.parent)))
    published = False
    try:
        os.chmod(staging, 0o700)
        _generate_into(staging)
        validate_material(staging)
        current = _check_root_directory(root)
        if current is not None and os.listdir(root):
            raise ValueError('operator material root changed during preparation')
        os.rename(staging, root)
        published = True
    finally:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)
    return secret_mappings(root)


prepare = prepare_material
validate = validate_material
writer_credentials = writer_credential_mapping


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) == 2 and arguments[0] == '--validate':
        try:
            validate_material(arguments[1])
        except (ValueError, OSError) as error:
            print(f'SIEM material validation failed: {error}', file=sys.stderr)
            return 1
        print('SIEM operator material is valid; private values were not printed')
        return 0
    if len(arguments) != 1 or arguments[0] in ('-h', '--help'):
        print('Usage: siem_material.py PRIVATE_ROOT | --validate PRIVATE_ROOT', file=sys.stderr)
        return 2
    try:
        prepare_material(arguments[0])
    except (ValueError, OSError) as error:
        print(f'SIEM material preparation failed: {error}', file=sys.stderr)
        return 1
    print('SIEM operator material ready; private values were not printed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
