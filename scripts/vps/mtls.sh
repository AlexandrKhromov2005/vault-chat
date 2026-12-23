#!/bin/sh
# Explicit opt-in, safe leaf rotation, and no automatic plaintext rollback.
set -eu
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
# Leaf certificates are per identity; the containers that load them are
# restarted together. The Gateway replicas share the identity `gateway`
# (docs/gateway/load-balancer.md). The push broker serves with its own leaf
# and exists only with the push overlay.
identities="auth chat media gateway calls"
leaves="auth chat media $GATEWAY_REPLICAS calls"
if [ -f "$VAULT_ROOT/.env.push" ]; then
    identities="$identities nats"
    leaves="$leaves nats"
fi
if [ -e "$VAULT_ROOT/.env.preview" ] || [ -L "$VAULT_ROOT/.env.preview" ]; then
    identities="$identities preview"
    leaves="$leaves media-preview-1 media-preview-2"
fi
case "${1:-status}" in
    init) python3 "$VAULT_ROOT/scripts/gen-rpc-certs.py" "$VAULT_ROOT/secrets";;
    enable|rotate)
        action=$1
        if [ "$action" = rotate ] && [ ! -f "$VAULT_ROOT/.env.rpc" ]; then
            echo 'Enable mTLS before rotating leaves' >&2; exit 1
        fi
        if [ "$action" = enable ]; then python3 "$VAULT_ROOT/scripts/gen-rpc-certs.py" "$VAULT_ROOT/secrets"; fi
        if cluster_enabled; then
            [ "$action" = rotate ] || { echo 'mTLS is always enabled in the cluster' >&2; exit 1; }
            "$VAULT_ROOT/scripts/vps.sh" backup
            python3 "$VAULT_ROOT/scripts/gen-rpc-certs.py" "$VAULT_ROOT/secrets" --rotate
            exec "$VAULT_ROOT/scripts/vps/cluster.sh" restart
        fi
        # Old images must reject the new flag; never report plaintext binaries as mTLS.
        check_rpc_images
        "$VAULT_ROOT/scripts/vps.sh" backup
        if [ "$action" = rotate ]; then
            # shellcheck disable=SC2086
            compose stop $leaves
            python3 "$VAULT_ROOT/scripts/gen-rpc-certs.py" "$VAULT_ROOT/secrets" --rotate
        fi
        printf 'RPC_TLS_MODE=mtls\n' > "$VAULT_ROOT/.env.rpc"
        chmod 600 "$VAULT_ROOT/.env.rpc"
        # shellcheck disable=SC2086
        compose up -d --no-build --force-recreate --wait $leaves
        probe_ready
        echo 'mTLS enabled; service identities and user authorization are both checked'
        ;;
    status)
        if [ -f "$VAULT_ROOT/.env.rpc" ]; then
            echo 'mTLS overlay enabled'
            for identity in $identities; do
                printf '%s: ' "$identity"
                openssl x509 -in "$VAULT_ROOT/secrets/rpc/$identity/tls.crt" -noout -enddate
            done
        else echo 'mTLS overlay disabled'; fi
        ;;
    *) echo 'Usage: scripts/vps.sh mtls init|enable|rotate|status' >&2; exit 2;;
esac
