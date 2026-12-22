#!/usr/bin/env python3
"""Boot-time loopback-only monitoring forwarding for Vault Chat on k3s.

The process replaces itself with the exact ``k3s kubectl port-forward``
argument vector produced by ``k3s_check.port_forward_command`` using the
rendered monitoring ports.  It reads only the durable cutover marker and the
monitoring port settings; it never reads credentials or secret files.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
import argparse
import os
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.monitoring import config, k3s_check  # noqa: E402

ROOT = Path('/opt/vault-chat')
DEFAULT_ROOT = ROOT
MARKER_NAME = '.env.cluster'
MARKER_CONTENT = b'VAULT_RUNTIME=k3s\n'


def require_marker(root: Path | str) -> None:
    """Require the durable post-cutover marker with its exact content."""
    marker = Path(root) / MARKER_NAME
    try:
        content = marker.read_bytes()
    except OSError:
        raise RuntimeError(f'{MARKER_NAME} is missing or unreadable') from None
    if content != MARKER_CONTENT:
        raise RuntimeError(f'{MARKER_NAME} does not declare VAULT_RUNTIME=k3s')


def build_command(root: Path | str) -> list[str]:
    """Build the loopback-only command from the explicit checkout root."""
    root = Path(root)
    require_marker(root)
    return k3s_check.port_forward_command(config.settings(root))


def forward(
    root: Path | str,
    exec_fn: Callable[[str, list[str]], object] | None = None,
) -> None:
    """Replace this process with the k3s port-forward argument vector."""
    if exec_fn is None:
        exec_fn = os.execvp
    if not callable(exec_fn):
        raise TypeError('exec_fn must be callable')
    command = build_command(root)
    exec_fn(command[0], command)


def main(
    argv: Sequence[str] | Path | str | None = None,
    exec_fn: Callable[[str, list[str]], object] | None = None,
) -> int:
    if isinstance(argv, (str, Path)):
        root = argv
    else:
        parser = argparse.ArgumentParser(
            description='Forward Vault Chat monitoring endpoints on loopback.',
        )
        parser.add_argument(
            'root',
            nargs='?',
            default=str(DEFAULT_ROOT),
            help='Vault Chat checkout root (default: /opt/vault-chat)',
        )
        root = parser.parse_args(argv).root
    try:
        forward(root, exec_fn)
    except (OSError, RuntimeError, ValueError) as error:
        print(f'vault-k3s-monitoring-forward: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
