#!/bin/sh
# Application update. Database migrations are forward-only; no automatic rollback.
set -eu
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
[ $# = 1 ] || { echo 'Usage: scripts/vps.sh update IMAGE_TAG' >&2; exit 1; }
tag=$1
case "$tag" in ''|*[!a-zA-Z0-9_.-]*) echo 'Invalid image tag' >&2; exit 1;; esac
if cluster_enabled; then
    python3 - "$VAULT_ROOT/.env.vps" <<'PY'
from pathlib import Path
import sys
values = dict(line.split('=', 1) for line in Path(sys.argv[1]).read_text().splitlines()
              if line and not line.startswith('#') and '=' in line)
if not values.get('REDIS_METRICS_PASSWORD'):
    sys.exit('REDIS_METRICS_PASSWORD is missing in .env.vps; run the idempotent '
             'scripts/vps.sh init PUBLIC_IP VAULT_IMAGE_TAG before upgrading to add it '
             'without replacing existing credentials')
PY
    python3 "$(dirname -- "$0")/postgres_metrics.py" check-env "$VAULT_ROOT/.env.vps"
    python3 "$(dirname -- "$0")/minio_metrics.py" preflight "$VAULT_ROOT/.env.vps"
    "$VAULT_ROOT/scripts/vps/cluster.sh" check-images "$tag"
else
    for service in auth chat media gateway minio; do
        docker image inspect "vault-chat/$service:$tag" >/dev/null
    done
    check_rpc_images "$tag"
    check_gateway_image "$tag"
fi
if [ -f "$VAULT_ROOT/.env.monitoring" ] && ! cluster_enabled; then
    python3 "$VAULT_ROOT/scripts/monitoring/config.py" "$VAULT_ROOT" check-networks
fi
"$VAULT_ROOT/scripts/vps.sh" backup
if [ -f "$VAULT_ROOT/.env.monitoring" ] && ! cluster_enabled; then
    # Persist legacy events-network migration and runtime targets after the
    # backup but before compose reads .env.monitoring for this stack.
    python3 "$VAULT_ROOT/scripts/monitoring/config.py" "$VAULT_ROOT"
fi
# Change only the image selector; never regenerate passwords or JWT keys.
python3 - "$VAULT_ROOT/.env.vps" "$tag" <<'PY'
from pathlib import Path
import os, sys
p=Path(sys.argv[1]); lines=p.read_text().splitlines()
assert sum(line.startswith('VAULT_IMAGE_TAG=') for line in lines) == 1
lines=[f'VAULT_IMAGE_TAG={sys.argv[2]}' if line.startswith('VAULT_IMAGE_TAG=') else line for line in lines]
fd=os.open(str(p)+'.next', os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
with os.fdopen(fd,'w') as f: f.write('\n'.join(lines)+'\n')
os.replace(str(p)+'.next',p)
PY
if cluster_enabled; then
    "$VAULT_ROOT/scripts/vps/cluster.sh" up
    echo 'Update complete; the previous state is retained in the backup'
    exit
fi
compose up -d --no-build --wait
# Probe dependencies as well as the listener. Health probe verifies the IP cert.
probe_ready
echo 'Update complete; the previous state is retained in the backup'
