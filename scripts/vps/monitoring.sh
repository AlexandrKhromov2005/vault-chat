#!/bin/sh
set -eu
. "$(dirname -- "$0")/common.sh"
root_only
action=${1:-status}
case "$action" in
    up|stop|status)
        if cluster_enabled; then
            exec "$VAULT_ROOT/scripts/vps/cluster.sh" "monitoring-$action"
        fi
        ;;
esac
case "$action" in
    install)
        if cluster_enabled; then
            echo 'Monitoring install on a k3s cluster is not verified; refusing to change legacy monitoring' >&2
            exit 1
        fi
        lock_operations
        [ "$VAULT_ROOT" = /opt/vault-chat ] && [ "$VAULT_PROJECT" = vault-chat ] || {
            echo 'Systemd installation requires the standard VPS checkout/project' >&2; exit 1;
        }
        python3 "$VAULT_ROOT/scripts/monitoring/config.py" "$VAULT_ROOT" check-networks
        python3 "$VAULT_ROOT/scripts/monitoring/config.py" "$VAULT_ROOT"
        chown 472:472 "$VAULT_ROOT/secrets/grafana_admin_password"
        chmod 400 "$VAULT_ROOT/secrets/grafana_admin_password"
        chown -R 65534:65534 "$VAULT_ROOT/secrets/monitoring"
        chmod 700 "$VAULT_ROOT/secrets/monitoring"
        install -d -m 755 /usr/local/lib/vault-chat /var/lib/vault-chat/metrics
        install -m 644 "$VAULT_ROOT/scripts/monitoring/alerts.py" /usr/local/lib/vault-chat/alerts.py
        for file in "$VAULT_ROOT"/deployments/monitoring/*.service "$VAULT_ROOT"/deployments/monitoring/*.timer; do
            install -m 644 "$file" /etc/systemd/system/
        done
        monitor_compose run --rm --no-deps --entrypoint /bin/promtool prometheus check config /etc/prometheus/prometheus.yml
        monitor_compose run --rm --no-deps --entrypoint /bin/amtool alertmanager check-config /etc/alertmanager/alertmanager.yml
        compose up -d --no-build --wait
        systemctl daemon-reload
        python3 "$VAULT_ROOT/scripts/monitoring/operations.py"
        systemctl enable --now vault-alert-journal.service vault-operations.timer
        systemctl enable vault-monitoring.service
        systemctl restart vault-alert-journal.service
        systemctl restart vault-monitoring.service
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
