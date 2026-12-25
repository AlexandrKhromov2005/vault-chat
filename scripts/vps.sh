#!/bin/sh
# Single-host VPS commands. See docs/deployment.md.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$script_dir/vps/common.sh"
command=${1:-help}
[ $# = 0 ] || shift
# An active or uncertain CNPG profile with a missing cluster marker must
# never fall through to historical Compose.
if [ -e "$VAULT_ROOT/.env.cnpg" ] || [ -L "$VAULT_ROOT/.env.cnpg" ] || \
   [ -e "$VAULT_ROOT/.env.cnpg-transition" ] || [ -L "$VAULT_ROOT/.env.cnpg-transition" ]; then
    [ -f "$VAULT_ROOT/.env.cluster" ] && [ ! -L "$VAULT_ROOT/.env.cluster" ] && \
       grep -qx 'VAULT_RUNTIME=k3s' "$VAULT_ROOT/.env.cluster" || {
            echo 'CNPG state requires the existing K3s marker; refusing Compose fallback' >&2
            exit 1
        }
fi
case "$command" in
    init) root_only; exec python3 "$script_dir/vps/init.py" "$@";;
    build)
        [ $# = 1 ] || { echo 'Usage: scripts/vps.sh build IMAGE_TAG' >&2; exit 1; }
        tag=$1
        case "$tag" in ''|*[!a-zA-Z0-9_.-]*) echo 'Invalid image tag' >&2; exit 1;; esac
        for service in auth chat media gateway minio calls; do
            image="vault-chat/$service:$tag"
            if docker image inspect "$image" >/dev/null 2>&1; then
                echo "Refusing to overwrite existing image $image" >&2; exit 1
            fi
        done
        revision=$(git -C "$script_dir/.." rev-parse HEAD 2>/dev/null || cat "$script_dir/../DEPLOYED_COMMIT")
        for service in auth chat media gateway; do
            docker build --network "${VAULT_BUILD_NETWORK:-default}" --build-arg "SERVICE=$service" \
                --label "org.opencontainers.image.revision=${revision}" \
                -t "vault-chat/$service:$tag" "$script_dir/.."
        done
        docker build --network "${VAULT_BUILD_NETWORK:-default}" -f "$script_dir/../Dockerfile.minio" \
            --label "org.opencontainers.image.revision=${revision}" -t "vault-chat/minio:$tag" "$script_dir/.."
        docker build --network "${VAULT_BUILD_NETWORK:-default}" -f "$script_dir/../Dockerfile.calls" \
            --label "org.opencontainers.image.revision=${revision}" -t "vault-chat/calls:$tag" "$script_dir/.."
        docker pull coturn/coturn:4.19.2-alpine3.24@sha256:974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01
        docker pull "$HAPROXY_IMAGE";;
    cluster) root_only; exec "$script_dir/vps/cluster.sh" "$@";;
    up|status|invite)
        root_only
        if cluster_enabled; then exec "$script_dir/vps/cluster.sh" "$command" "$@"; fi
        case "$command" in
            status) compose ps; exit;;
            invite) compose exec -T auth /usr/local/bin/invite "$@"; exit;;
        esac
        check_rpc_images
        check_gateway_image
        if [ -f "$VAULT_ROOT/.env.monitoring" ]; then
            python3 "$script_dir/monitoring/config.py" "$VAULT_ROOT" check-networks
            python3 "$script_dir/monitoring/config.py" "$VAULT_ROOT"
        fi
        compose up -d --no-build --wait;;
    install|update|backup|restore|tls|monitoring|mtls)
        root_only; exec "$script_dir/vps/$command.sh" "$@";;
    *) echo 'Usage: scripts/vps.sh {init IP TAG|build TAG|install|up|status|invite EMAIL|update TAG|backup|restore BACKUP_DIR|tls|monitoring install/up/stop/status|mtls init/enable/rotate/status|cluster install/import/bootstrap/migrate/rollback/restore/activate-cnpg/restore-cnpg/up/status}' >&2; exit 2;;
esac
