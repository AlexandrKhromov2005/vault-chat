#!/bin/sh
set -eu
. "$(dirname -- "$0")/common.sh"
root_only
action=${1:-status}
case "$action" in
    install|up|stop|status)
        if cluster_enabled; then
            exec "$VAULT_ROOT/scripts/vps/cluster.sh" "monitoring-$action"
        fi
        ;;
esac
case "$action" in
    install)
        echo 'Fresh monitoring installation requires a marked k3s cluster; this release does not install legacy Compose monitoring' >&2
        exit 1
        ;;
    up)
        python3 "$VAULT_ROOT/scripts/monitoring/config.py" "$VAULT_ROOT" check-networks
        monitor_compose up -d --no-build --force-recreate
        python3 "$VAULT_ROOT/scripts/monitoring/config.py" "$VAULT_ROOT" ready
        ;;
    stop) monitor_compose stop;;
    status) monitor_compose ps;;
    *) echo 'Usage: scripts/vps.sh monitoring install|up|stop|status' >&2; exit 2;;
esac
