#!/usr/bin/env python3
"""Issue or verify the dedicated CA and three peer route certificates.

Usage: nats_route_certs.py SECRETS_ROOT [--check]

The helper is manual only: the VPS scripts never invoke it. SECRETS_ROOT is
an operator-private directory, for example secrets/nats-routes. Its CA signing
key stays in that directory and is never returned by secret_entries() or put
into a Kubernetes Secret. Existing complete material is preserved; partial,
mismatched, symlinked or unsafe material is refused. There is no automatic CA
rotation and no password is used or printed.
"""
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

NAMESPACE = 'vault-chat'
BROKERS = ('nats-ha-a', 'nats-ha-b', 'nats-ha-c')
CA_DIR = 'ca'
PEERS_DIR = 'peers'
CA_KEY = 'ca.key'
CA_PEM = 'ca.pem'
CERT = 'tls.crt'
KEY = 'tls.key'
MAX_FILE = 1024 * 1024
ROUTE_SANS = {
    broker: f'{broker}-0.nats-ha-peer.{NAMESPACE}.svc.cluster.local'
    for broker in BROKERS
}
# DER SubjectPublicKeyInfo prefix for an uncompressed EC P-256 public key.
P256_SPKI_PREFIX = bytes.fromhex(
    '3059301306072a8648ce3d020106082a8648ce3d03010703420004'
)
P256_SPKI_SIZE = 91


class RouteCertificateError(ValueError):
    """A route certificate path is missing, unsafe, inconsistent or invalid."""


def _openssl(*args):
    result = subprocess.run(
        ['openssl', *map(str, args)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise RouteCertificateError('OpenSSL validation of NATS route certificates failed')
    return result.stdout


def _lstat(path):
    try:
        return path.lstat()
    except OSError as error:
        raise RouteCertificateError(f'NATS route certificate path {path.name} is missing') from error


def _private_directory(path, label):
    info = _lstat(path)
    if stat.S_ISLNK(info.st_mode):
        raise RouteCertificateError(f'{label} must not be a symlink')
    if not stat.S_ISDIR(info.st_mode):
        raise RouteCertificateError(f'{label} must be a directory')
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RouteCertificateError(f'{label} must be private and owned by the operator')
    try:
        return sorted(entry.name for entry in path.iterdir())
    except OSError as error:
        raise RouteCertificateError(f'{label} could not be read') from error


def _expect_entries(actual, expected, label):
    if set(actual) != set(expected):
        raise RouteCertificateError(f'{label} has missing or unexpected entries')


def _read(path, *, private=False):
    info = _lstat(path)
    if stat.S_ISLNK(info.st_mode):
        raise RouteCertificateError(f'{path.name} must not be a symlink')
    if not stat.S_ISREG(info.st_mode):
        raise RouteCertificateError(f'{path.name} must be a regular file')
    if info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
        raise RouteCertificateError(f'{path.name} must be private, operator-owned and not hardlinked')
    if private and info.st_mode & 0o111:
        raise RouteCertificateError(f'{path.name} must not be executable')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise RouteCertificateError(f'{path.name} could not be opened safely') from error
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_mode & 0o077
                or opened.st_uid != os.geteuid() or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
            raise RouteCertificateError(f'{path.name} changed while being checked')
        if private and opened.st_mode & 0o111:
            raise RouteCertificateError(f'{path.name} must not be executable')
        with os.fdopen(fd, 'rb') as stream:
            fd = None
            data = stream.read(MAX_FILE + 1)
    except OSError as error:
        raise RouteCertificateError(f'{path.name} could not be read') from error
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > MAX_FILE:
        raise RouteCertificateError(f'{path.name} is unexpectedly large')
    return data


def _write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
    path.chmod(0o600)


def _public_key_pem(key_path):
    return _openssl('pkey', '-in', key_path, '-pubout')


def _cert_public_key_pem(cert_path):
    return _openssl('x509', '-in', cert_path, '-pubkey', '-noout')


def _verify_p256_key(key_path):
    key_bytes = _read(key_path, private=True)
    if b'ENCRYPTED' in key_bytes:
        raise RouteCertificateError(f'{key_path.name} must be an unencrypted private key')
    der = _openssl('pkey', '-in', key_path, '-pubout', '-outform', 'DER')
    if len(der) != P256_SPKI_SIZE or not der.startswith(P256_SPKI_PREFIX):
        raise RouteCertificateError(f'{key_path.name} must be an EC P-256 private key')


def _check_san(cert_path, broker):
    fqdn = ROUTE_SANS[broker]
    output = _openssl('x509', '-in', cert_path, '-noout', '-ext', 'subjectAltName').decode(
        'ascii', 'replace')
    entries = [
        part.strip()
        for line in output.splitlines()
        if 'Subject Alternative Name' not in line
        for part in line.split(',')
        if part.strip()
    ]
    if entries != [f'DNS:{fqdn}']:
        raise RouteCertificateError(f'peer {broker} certificate SAN does not match hostname {fqdn}')


def _check_purpose(cert_path, broker):
    eku = _openssl('x509', '-in', cert_path, '-noout', '-ext', 'extendedKeyUsage').decode('ascii', 'replace')
    usages = {part.strip() for line in eku.splitlines() if 'Extended Key Usage' not in line
              for part in line.split(',') if part.strip()}
    if usages != {'TLS Web Server Authentication', 'TLS Web Client Authentication'}:
        raise RouteCertificateError(f'peer {broker} certificate lacks exact serverAuth and clientAuth extended key usage')
    purpose = _openssl('x509', '-in', cert_path, '-noout', '-purpose').decode('ascii', 'replace')
    if (not re.search(r'SSL server\s*:\s*Yes', purpose)
            or not re.search(r'SSL client\s*:\s*Yes', purpose)):
        raise RouteCertificateError(
            f'peer {broker} certificate lacks serverAuth and clientAuth extended key usage')
    text = _openssl('x509', '-in', cert_path, '-noout', '-text').decode('ascii', 'replace')
    if 'CA:FALSE' not in text:
        raise RouteCertificateError(f'peer {broker} certificate must not be a CA')


def verify(root):
    """Fail closed unless the complete dedicated route certificate set is valid."""
    root = Path(root)
    _parent_directory(root.parent, create=False)
    _expect_entries(
        _private_directory(root, 'NATS route certificate root'),
        (CA_DIR, PEERS_DIR),
        'NATS route certificate root',
    )
    ca_dir = root / CA_DIR
    peers_dir = root / PEERS_DIR
    _expect_entries(_private_directory(ca_dir, 'route CA directory'), (CA_KEY, CA_PEM),
                    'route CA directory')
    _expect_entries(_private_directory(peers_dir, 'route peers directory'), BROKERS,
                    'route peers directory')
    _read(ca_dir / CA_KEY, private=True)
    _read(ca_dir / CA_PEM)
    _verify_p256_key(ca_dir / CA_KEY)
    ca_public = _public_key_pem(ca_dir / CA_KEY)
    if ca_public != _cert_public_key_pem(ca_dir / CA_PEM):
        raise RouteCertificateError('route CA private key does not match its certificate')
    ca_text = _openssl('x509', '-in', ca_dir / CA_PEM, '-noout', '-text').decode(
        'ascii', 'replace')
    if 'CA:TRUE, pathlen:0' not in ca_text or 'Certificate Sign' not in ca_text:
        raise RouteCertificateError('route CA certificate lacks CA signing constraints')
    _openssl('verify', '-check_ss_sig', '-CAfile', ca_dir / CA_PEM, ca_dir / CA_PEM)
    ca_pem = _read(ca_dir / CA_PEM)

    peer_public = {}
    for broker in BROKERS:
        leaf = peers_dir / broker
        label = f'peer {broker}'
        _expect_entries(_private_directory(leaf, label), (CA_PEM, CERT, KEY), label)
        if _read(leaf / CA_PEM) != ca_pem:
            raise RouteCertificateError(f'{label} CA bundle differs from the dedicated route CA')
        _read(leaf / CERT)
        _read(leaf / KEY, private=True)
        _verify_p256_key(leaf / KEY)
        try:
            _openssl('verify', '-CAfile', ca_dir / CA_PEM, leaf / CERT)
        except RouteCertificateError as error:
            raise RouteCertificateError(f'{label} certificate is not trusted by the dedicated route CA') from error
        try:
            _openssl('verify', '-CAfile', ca_dir / CA_PEM,
                     '-verify_hostname', ROUTE_SANS[broker], leaf / CERT)
        except RouteCertificateError as error:
            raise RouteCertificateError(
                f'{label} certificate hostname does not match {ROUTE_SANS[broker]}') from error
        _check_san(leaf / CERT, broker)
        _check_purpose(leaf / CERT, broker)
        key_public = _public_key_pem(leaf / KEY)
        if key_public != _cert_public_key_pem(leaf / CERT):
            raise RouteCertificateError(f'{label} private key does not match its certificate')
        if key_public == ca_public:
            raise RouteCertificateError(f'{label} private key duplicates the dedicated route CA key')
        peer_public[broker] = key_public
    if len(set(peer_public.values())) != len(BROKERS):
        raise RouteCertificateError('peer private keys are not distinct')


def _entries_from_verified(root):
    entries = {}
    for broker in BROKERS:
        leaf = root / PEERS_DIR / broker
        entries[f'route-{broker}'] = {
            CA_PEM: _read(leaf / CA_PEM).decode('ascii'),
            CERT: _read(leaf / CERT).decode('ascii'),
            KEY: _read(leaf / KEY, private=True).decode('ascii'),
        }
    return entries


def secret_entries(root):
    """Return Kubernetes Secret stringData entries keyed by route Secret name.

    Only ca.pem, tls.crt and tls.key for route-nats-ha-a/b/c are returned. The
    dedicated route CA private key is never part of this mapping.
    """
    root = Path(root)
    verify(root)
    return _entries_from_verified(root)


def _generate(staging):
    ca_dir = staging / CA_DIR
    peers_dir = staging / PEERS_DIR
    ca_dir.mkdir(mode=0o700)
    peers_dir.mkdir(mode=0o700)

    _openssl(
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-sha256', '-days', '3650',
        '-subj', '/CN=Vault Chat dedicated NATS route CA',
        '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
        '-keyout', ca_dir / CA_KEY, '-out', ca_dir / CA_PEM,
    )
    (ca_dir / CA_KEY).chmod(0o600)
    (ca_dir / CA_PEM).chmod(0o600)
    ca_pem = (ca_dir / CA_PEM).read_bytes()

    for broker in BROKERS:
        fqdn = ROUTE_SANS[broker]
        leaf = peers_dir / broker
        leaf.mkdir(mode=0o700)
        request = leaf / '.request.csr'
        extensions = leaf / '.extensions.cnf'
        _write_private(extensions, (
            'basicConstraints=critical,CA:FALSE\n'
            'keyUsage=critical,digitalSignature\n'
            'extendedKeyUsage=serverAuth,clientAuth\n'
            f'subjectAltName=DNS:{fqdn}\n'
        ).encode('ascii'))
        _openssl(
            'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-sha256', '-subj', '/CN=' + fqdn,
            '-keyout', leaf / KEY, '-out', request,
        )
        _openssl(
            'x509', '-req', '-in', request,
            '-CA', ca_dir / CA_PEM, '-CAkey', ca_dir / CA_KEY,
            '-set_serial', str(secrets.randbits(159) + 1),
            '-days', '90', '-sha256', '-extfile', extensions, '-out', leaf / CERT,
        )
        _write_private(leaf / CA_PEM, ca_pem)
        request.unlink()
        extensions.unlink()
        for name in (CA_PEM, CERT, KEY):
            (leaf / name).chmod(0o600)

    for directory in (staging, ca_dir, peers_dir, *(peers_dir / broker for broker in BROKERS)):
        directory.chmod(0o700)


def _parent_directory(parent, *, create=True):
    # A private owned immediate parent prevents another UID racing the atomic
    # publication. Refuse symlink ancestors as well as symlink leaves.
    parent = Path(os.path.abspath(parent))
    for component in reversed((parent, *parent.parents)):
        if component.is_symlink():
            raise RouteCertificateError('NATS route certificate parent must not contain a symlink')
    if create and not parent.exists():
        try:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as error:
            raise RouteCertificateError('NATS route certificate parent directory could not be created') from error
    _private_directory(parent, 'NATS route certificate parent directory')


def ensure(root):
    """Create the complete set once atomically, or preserve a valid existing set.

    Partial, mismatched, symlinked or unsafe existing material is refused and
    left untouched. An existing dedicated CA is never replaced or rotated.
    """
    root = Path(root)
    try:
        root.lstat()
    except FileNotFoundError:
        exists = False
    except OSError as error:
        raise RouteCertificateError('NATS route certificate root is inaccessible') from error
    else:
        exists = True
    if exists:
        verify(root)
        return _entries_from_verified(root)

    parent = root.parent
    _parent_directory(parent)
    old_umask = os.umask(0o077)
    staging = None
    try:
        staging = Path(tempfile.mkdtemp(prefix='.nats-routes-', dir=parent))
        _generate(staging)
        verify(staging)
        if os.path.lexists(root):
            raise RouteCertificateError('NATS route certificate root appeared during generation; refusing')
        staging.rename(root)
        staging = None
    except OSError as error:
        raise RouteCertificateError('NATS route certificate generation failed') from error
    finally:
        os.umask(old_umask)
        if staging is not None and os.path.lexists(staging):
            shutil.rmtree(staging, ignore_errors=True)
    verify(root)
    return _entries_from_verified(root)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) not in (1, 2) or (len(args) == 2 and args[1] != '--check'):
        print('Usage: nats_route_certs.py SECRETS_ROOT [--check]', file=sys.stderr)
        return 2
    root = Path(args[0])
    try:
        if args[1:] == ['--check']:
            verify(root)
            print('NATS route CA and three peer certificates verified; CA signing key stays private')
        else:
            existed = os.path.lexists(root)
            ensure(root)
            if existed:
                print('Existing NATS route CA and three peer certificates preserved; CA signing key stays private')
            else:
                print('NATS route CA and three peer certificates issued for '
                      'route-nats-ha-a, route-nats-ha-b, route-nats-ha-c; CA signing key stays in the private root')
    except (RouteCertificateError, OSError) as error:
        print(f'NATS route certificate check failed: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
