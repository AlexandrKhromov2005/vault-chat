#!/bin/sh
# Vault Chat on the k3s of this server (docs/cluster.md).
set -eu
umask 077
. "$(dirname -- "$0")/common.sh"
root_only
# An independently committed combined real marker has its own exact-revision
# read-only boot gate. Never fall through to legacy singleton reconciliation.
if [ "${1:-}" = up ] && { [ -e "$VAULT_ROOT/.env.cnpg-nats-active" ] || [ -L "$VAULT_ROOT/.env.cnpg-nats-active" ]; }; then
    [ $# = 1 ] || { echo 'Usage: scripts/vps.sh cluster up' >&2; exit 2; }
    cd "$VAULT_ROOT"
    exec python3 -B -m scripts.vps.cnpg_nats_active_entry
fi
case "${1:-}" in status|dump-objects|monitoring-status) ;; *) lock_operations;; esac
case "${1:-}" in
    install) exec "$VAULT_ROOT/scripts/vps/cluster-install.sh";;
    activate-cnpg) shift; cd "$VAULT_ROOT"; exec python3 -m scripts.vps.cnpg_activation_entry "$@";;
    restore-cnpg) shift; cd "$VAULT_ROOT"; exec python3 -m scripts.vps.cnpg_fresh_restore "$@";;
    restore)
        [ $# = 2 ] || { echo 'Usage: scripts/vps.sh cluster restore BACKUP_DIR' >&2; exit 2; }
        VAULT_RESTORE_CLUSTER=1 exec "$VAULT_ROOT/scripts/vps/restore.sh" "$2";;
esac
exec python3 "$VAULT_ROOT/scripts/vps/cluster.py" "$@"
