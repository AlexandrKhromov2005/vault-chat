#!/bin/sh
set -eu
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
ip=$(value PUBLIC_IP)
lineage="/etc/letsencrypt/live/$ip"
[ -z "${RENEWED_LINEAGE:-}" ] || [ "$RENEWED_LINEAGE" = "$lineage" ] || exit 0
install -d -o 65532 -g 65532 -m 700 "$VAULT_ROOT/secrets/tls"
for file in fullchain.pem privkey.pem; do
    install -o 65532 -g 65532 -m 600 "$lineage/$file" "$VAULT_ROOT/secrets/tls/$file"
done
if cluster_enabled; then
    # A rolling restart: a new replica is ready before an old one stops.
    "$VAULT_ROOT/scripts/vps/cluster.sh" tls
    exit
fi
# A fresh installation has no gateway yet. Only restart existing replicas, one
# at a time, so that HAProxy always has a replica with a valid certificate.
for replica in $GATEWAY_REPLICAS; do
    if [ -n "$(compose ps -q "$replica")" ]; then
        compose restart "$replica"
        wait_healthy "$replica"
    fi
done
