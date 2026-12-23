#!/bin/sh
# Vault Chat on the k3s of this server (docs/cluster.md).
set -eu
umask 077
. "$(dirname -- "$0")/common.sh"
root_only
case "${1:-}" in status|invite|dump-objects|monitoring-status) ;; *) lock_operations;; esac
case "${1:-}" in
    install) exec "$VAULT_ROOT/scripts/vps/cluster-install.sh";;
    restore)
        [ $# = 2 ] || { echo 'Usage: scripts/vps.sh cluster restore BACKUP_DIR' >&2; exit 2; }
        VAULT_RESTORE_CLUSTER=1 exec "$VAULT_ROOT/scripts/vps/restore.sh" "$2";;
esac
exec python3 "$VAULT_ROOT/scripts/vps/cluster.py" "$@"
