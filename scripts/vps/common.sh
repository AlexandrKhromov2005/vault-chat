# Shared by the VPS commands; source after setting -eu.
VAULT_ROOT=${VAULT_ROOT:-/opt/vault-chat}
VAULT_PROJECT=${VAULT_PROJECT:-vault-chat}
case "$VAULT_PROJECT" in ''|*[!a-z0-9_-]*) echo 'Invalid VAULT_PROJECT' >&2; exit 1;; esac
export VAULT_ROOT VAULT_PROJECT
email_policy_present() {
    # Delivery can be paused while ownership requirements remain in the DB.
    # Keep the key as a conservative compatibility marker across that pause.
    [ -f "$VAULT_ROOT/.env.email" ] || [ -e "$VAULT_ROOT/secrets/mail/outbox.key" ] || \
        [ -L "$VAULT_ROOT/secrets/mail/outbox.key" ]
}

require_no_pending_nats() {
    if [ -e "$VAULT_ROOT/.env.cnpg-nats-active" ] || [ -L "$VAULT_ROOT/.env.cnpg-nats-active" ]; then
        echo 'Combined operational marker is not yet supported; refusing normal operation' >&2
        exit 1
    fi
    if [ -e "$VAULT_ROOT/.env.nats-transition" ] || [ -L "$VAULT_ROOT/.env.nats-transition" ] ||
       [ -e "$VAULT_ROOT/.env.nats-transition.next" ] || [ -L "$VAULT_ROOT/.env.nats-transition.next" ] ||
       [ -e "$VAULT_ROOT/.env.nats-target-intent" ] || [ -L "$VAULT_ROOT/.env.nats-target-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-auth-intent" ] || [ -L "$VAULT_ROOT/.env.nats-auth-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-rollback-intent" ] || [ -L "$VAULT_ROOT/.env.nats-rollback-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-source-checkpoint" ] || [ -L "$VAULT_ROOT/.env.nats-source-checkpoint" ] ||
       [ -e "$VAULT_ROOT/.env.nats-source-restore-intent" ] || [ -L "$VAULT_ROOT/.env.nats-source-restore-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-client-resume-intent" ] || [ -L "$VAULT_ROOT/.env.nats-client-resume-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-source-attestation" ] || [ -L "$VAULT_ROOT/.env.nats-source-attestation" ] ||
       [ -e "$VAULT_ROOT/.env.nats-provider-intent" ] || [ -L "$VAULT_ROOT/.env.nats-provider-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-provider-proof" ] || [ -L "$VAULT_ROOT/.env.nats-provider-proof" ] ||
       [ -e "$VAULT_ROOT/.env.nats-edge-fence-intent" ] || [ -L "$VAULT_ROOT/.env.nats-edge-fence-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-edge-fence-attempt" ] || [ -L "$VAULT_ROOT/.env.nats-edge-fence-attempt" ] ||
       [ -e "$VAULT_ROOT/.env.nats-gateway-intent" ] || [ -L "$VAULT_ROOT/.env.nats-gateway-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-gateway-attempt" ] || [ -L "$VAULT_ROOT/.env.nats-gateway-attempt" ] ||
       [ -e "$VAULT_ROOT/.env.nats-recovery-intent" ] || [ -L "$VAULT_ROOT/.env.nats-recovery-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-combined-intent" ] || [ -L "$VAULT_ROOT/.env.nats-combined-intent" ] ||
       [ -e "$VAULT_ROOT/.env.nats-combined-edge-stage" ] || [ -L "$VAULT_ROOT/.env.nats-combined-edge-stage" ] || \
       [ -e "$VAULT_ROOT/.env.nats-combined-edge-start-attempt" ] || [ -L "$VAULT_ROOT/.env.nats-combined-edge-start-attempt" ] || \
       [ -e "$VAULT_ROOT/.env.nats-combined-edge-stop-attempt" ] || [ -L "$VAULT_ROOT/.env.nats-combined-edge-stop-attempt" ] || \
       [ -e "$VAULT_ROOT/.env.nats-combined-real-acceptance" ] || [ -L "$VAULT_ROOT/.env.nats-combined-real-acceptance" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-post-fence-attempt" ] || [ -L "$VAULT_ROOT/.env.nats-real-post-fence-attempt" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-post-fence-proof" ] || [ -L "$VAULT_ROOT/.env.nats-real-post-fence-proof" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-post-drain-attempt" ] || [ -L "$VAULT_ROOT/.env.nats-real-post-drain-attempt" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-post-backup-candidate" ] || [ -L "$VAULT_ROOT/.env.nats-real-post-backup-candidate" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-final-exposure-intent" ] || [ -L "$VAULT_ROOT/.env.nats-real-final-exposure-intent" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-final-exposure-start" ] || [ -L "$VAULT_ROOT/.env.nats-real-final-exposure-start" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-final-exposure-stop" ] || [ -L "$VAULT_ROOT/.env.nats-real-final-exposure-stop" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-final-exposure-candidate" ] || [ -L "$VAULT_ROOT/.env.nats-real-final-exposure-candidate" ] || \
       [ -e "$VAULT_ROOT/.env.nats-real-activation-commit" ] || [ -L "$VAULT_ROOT/.env.nats-real-activation-commit" ] || \
       [ -e "$VAULT_ROOT/.env.nats-idle-backup-intent" ] || [ -L "$VAULT_ROOT/.env.nats-idle-backup-intent" ] || \
       [ -e "$VAULT_ROOT/.env.nats-post-containment-quiesce" ] || [ -L "$VAULT_ROOT/.env.nats-post-containment-quiesce" ]; then
        echo 'NATS transition pending; refusing normal operation until explicit recovery' >&2
        exit 1
    fi
}

require_legacy_compose_allowed() {
    require_no_pending_nats
    if [ -e "$VAULT_ROOT/.env.cnpg" ] || [ -L "$VAULT_ROOT/.env.cnpg" ] ||
       [ -e "$VAULT_ROOT/.env.cnpg-transition" ] || [ -L "$VAULT_ROOT/.env.cnpg-transition" ]; then
        echo 'CNPG active or pending; refusing historical Compose runtime' >&2
        exit 1
    fi
}

compose() {
    require_legacy_compose_allowed
    if [ -f "$VAULT_ROOT/.env.email" ]; then
        set -- --env-file "$VAULT_ROOT/.env.email" -f "$VAULT_ROOT/deployments/docker-compose.email.yml" "$@"
    fi
    if [ -f "$VAULT_ROOT/.env.push" ]; then
        set -- --env-file "$VAULT_ROOT/.env.push" -f "$VAULT_ROOT/deployments/docker-compose.push.yml" "$@"
    fi
    if [ -f "$VAULT_ROOT/.env.rpc" ]; then
        set -- -f "$VAULT_ROOT/deployments/docker-compose.mtls.yml" "$@"
    fi
    if [ -f "$VAULT_ROOT/.env.monitoring" ]; then
        set -- --env-file "$VAULT_ROOT/.env.monitoring" -f "$VAULT_ROOT/deployments/monitoring/app.yml" "$@"
    fi
    if [ -e "$VAULT_ROOT/.env.preview" ] || [ -L "$VAULT_ROOT/.env.preview" ]; then
        preview_values=$(preview_config)
        preview_image_tag=${preview_values%% *}
        preview_media_enabled=${preview_values#* }
        set -- --env-file "$VAULT_ROOT/.env.preview" \
            -f "$VAULT_ROOT/deployments/docker-compose.preview.yml" "$@"
        if [ "$preview_media_enabled" = 1 ]; then
            set -- -f "$VAULT_ROOT/deployments/docker-compose.preview-media.yml" "$@"
        fi
        # Pin both selectors so ambient variables cannot retarget either image.
        compose_app_tag=$(value VAULT_IMAGE_TAG)
        VAULT_IMAGE_TAG="$compose_app_tag" PREVIEW_IMAGE_TAG="$preview_image_tag" \
            PREVIEW_MEDIA_ENABLED="$preview_media_enabled" \
            docker compose -p "$VAULT_PROJECT" --env-file "$VAULT_ROOT/.env.vps" \
            -f "$VAULT_ROOT/deployments/docker-compose.vps.yml" "$@"
        return
    fi
    if email_policy_present; then
        # Match the image selector checked by the guard. Compose otherwise
        # permits ambient variables and later env files to select another image.
        compose_image_tag=$(value VAULT_IMAGE_TAG)
        VAULT_IMAGE_TAG="$compose_image_tag" docker compose -p "$VAULT_PROJECT" --env-file "$VAULT_ROOT/.env.vps" \
            -f "$VAULT_ROOT/deployments/docker-compose.vps.yml" "$@"
        return
    fi
    docker compose -p "$VAULT_PROJECT" --env-file "$VAULT_ROOT/.env.vps" \
        -f "$VAULT_ROOT/deployments/docker-compose.vps.yml" "$@"
}

monitor_compose() {
    require_legacy_compose_allowed
    docker compose -p "$VAULT_PROJECT-monitoring" --env-file "$VAULT_ROOT/.env.vps" --env-file "$VAULT_ROOT/.env.monitoring" \
        -f "$VAULT_ROOT/deployments/docker-compose.monitoring.yml" "$@"
}

# Set by scripts/vps/cluster.py once the k3s cluster serves instead of Compose
# (docs/cluster.md).
cluster_enabled() { [ -f "$VAULT_ROOT/.env.cluster" ]; }
cluster_kubectl() { k3s kubectl -n vault-chat "$@"; }
# Freeze or thaw the application in the cluster, as docker pause does.
cluster_tasks() {
    for task in $2; do k3s ctr -n k8s.io tasks "$1" "$task"; done
}

root_only() {
    [ "$(id -u)" = 0 ] || { echo 'Run as root on the VPS' >&2; exit 1; }
}
value() {
    python3 - "$VAULT_ROOT/.env.vps" "$1" <<'PY'
import sys
from pathlib import Path
values = dict(line.split('=', 1) for line in Path(sys.argv[1]).read_text().splitlines()
              if line and not line.startswith('#') and '=' in line)
print(values[sys.argv[2]])
PY
}
preview_config() {
    python3 "$VAULT_ROOT/scripts/vps/preview.py" config --root "$VAULT_ROOT"
}

lock_operations() {
    if [ "${VAULT_LOCK_HELD:-0}" != 1 ]; then
        exec 8>"$VAULT_ROOT/.vps.lock"
        flock -n 8 || { echo 'Another VPS operation is running' >&2; exit 1; }
        if [ -e "$VAULT_ROOT/.env.cnpg-transition" ] || [ -L "$VAULT_ROOT/.env.cnpg-transition" ]; then
            echo 'CNPG transition pending; refusing normal operation until explicit recovery' >&2
            exit 1
        fi
        VAULT_LOCK_HELD=1
        export VAULT_LOCK_HELD
    fi
    require_no_pending_nats
}
# Gateway replicas behind HAProxy (docs/gateway/load-balancer.md).
GATEWAY_REPLICAS='gateway gateway-2'
HAPROXY_IMAGE=haproxy:3.2-alpine@sha256:6e68cf7542cc9e23f052ce6bf95af9d3373685fe1f766caa58a6620188f34099

# Each replica checks its dependencies. A replica accepts only PROXY protocol
# connections, so the probe dials its loopback with a LOCAL header.
probe_ready() {
    for replica in $GATEWAY_REPLICAS; do
        compose exec -T "$replica" /usr/local/bin/healthcheck \
            -http "${VAULT_READY_URL:-https://$(value PUBLIC_IP)/ready}" \
            -connect 127.0.0.1:8080 -proxy-v2-local -timeout 5s
    done
}

wait_healthy() {
    healthy_id=$(compose ps -q "$1")
    [ -n "$healthy_id" ] || { echo "$1 is not running" >&2; exit 1; }
    attempts=0
    until [ "$(docker inspect --format '{{.State.Health.Status}}' "$healthy_id")" = healthy ]; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 90 ] || { echo "$1 did not become healthy" >&2; exit 1; }
        sleep 2
    done
}

# HAProxy sends PROXY headers that older Gateway images reject, and their
# healthcheck cannot reach a replica. Refuse such an image before it replaces
# a running Gateway: a new probe reports the closed port as unhealthy (1), an
# old one rejects the flags as misuse (2).
check_gateway_image() {
    gateway_tag=${1:-$(value VAULT_IMAGE_TAG)}
    gateway_status=0
    timeout --kill-after=5s 15s docker run --rm --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges --memory 64m --pids-limit 32 \
        --entrypoint /usr/local/bin/healthcheck "vault-chat/gateway:$gateway_tag" \
        -http https://127.0.0.1/health -connect 127.0.0.1:9 -proxy-v2-local -timeout 2s \
        >/dev/null 2>&1 || gateway_status=$?
    [ "$gateway_status" = 1 ] || {
        echo "vault-chat/gateway:$gateway_tag cannot run behind the load balancer; build it from this checkout" >&2
        exit 1
    }
}

# Legacy binaries ignore TLS environment variables; validate them before boot/update.
check_email_image() {
    # A capability check, not a delivery probe: no network, env or secrets.
    timeout --kill-after=5s 15s docker run --rm --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges --memory 64m --pids-limit 32 \
        --entrypoint /usr/local/bin/healthcheck "vault-chat/auth:$1" -check-account-email
}

check_rpc_images() {
    if [ ! -f "$VAULT_ROOT/.env.rpc" ] && ! email_policy_present; then return 0; fi
    rpc_tag=${1:-$(value VAULT_IMAGE_TAG)}
    if email_policy_present; then check_email_image "$rpc_tag"; fi
    [ -f "$VAULT_ROOT/.env.rpc" ] || return 0
    for rpc_service in auth chat media gateway; do
        docker run --rm --network none --entrypoint /usr/local/bin/healthcheck \
            -e RPC_TLS_MODE=mtls -e RPC_TLS_SERVICE="$rpc_service" -e RPC_TLS_DIR=/run/secrets/rpc \
            --mount "type=bind,src=$VAULT_ROOT/secrets/rpc/$rpc_service,dst=/run/secrets/rpc,readonly" \
            "vault-chat/$rpc_service:$rpc_tag" -check-rpc-tls
    done
    docker run --rm --network none --entrypoint /usr/local/bin/calls-check-rpc-tls \
        -e RPC_TLS_MODE=mtls -e RPC_TLS_DIR=/run/secrets/rpc \
        --mount "type=bind,src=$VAULT_ROOT/secrets/rpc/calls,dst=/run/secrets/rpc,readonly" \
        "vault-chat/calls:$rpc_tag"
}
