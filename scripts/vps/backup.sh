#!/bin/sh
set -eu
umask 077
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
# Preparatory guard: until encrypted JetStream snapshot or verified drain
# support exists, never advertise a configuration-only HA backup as complete.
if [ -e "$VAULT_ROOT/.env.nats_ha" ] || [ -L "$VAULT_ROOT/.env.nats_ha" ]; then
    echo 'NATS HA backup requires verified JetStream backup/restore support' >&2
    exit 1
fi
command -v age >/dev/null
command -v rclone >/dev/null
recipient=$(value BACKUP_AGE_RECIPIENT 2>/dev/null) || { echo 'Set BACKUP_AGE_RECIPIENT in .env.vps' >&2; exit 1; }
remote=$(value BACKUP_REMOTE 2>/dev/null) || { echo 'Set BACKUP_REMOTE in .env.vps' >&2; exit 1; }
rclone_config=$(value BACKUP_RCLONE_CONFIG 2>/dev/null) || rclone_config=/etc/vault-chat/rclone.conf
python3 "$VAULT_ROOT/scripts/vps/backup_config.py" "$remote" "$rclone_config"
preview_configured=0
preview_tag=''
if [ -e "$VAULT_ROOT/.env.preview" ] || [ -L "$VAULT_ROOT/.env.preview" ]; then
    preview_configured=1
    preview_values=$(preview_config)
    preview_tag=${preview_values%% *}
    for overlay in deployments/docker-compose.preview.yml deployments/docker-compose.preview-media.yml; do
        [ -f "$VAULT_ROOT/$overlay" ] && [ ! -L "$VAULT_ROOT/$overlay" ] || {
            echo "Preview configuration requires a regular $overlay" >&2; exit 1;
        }
    done
fi
cnpg_active=0
cnpg_postgres_image=''
cnpg_operator_image=''
cnpg_app_images=''
cnpg_app_tag=''
if [ -e "$VAULT_ROOT/.env.cnpg" ] || [ -L "$VAULT_ROOT/.env.cnpg" ]; then
    if ! cnpg_values=$(python3 "$VAULT_ROOT/scripts/vps/cnpg_active_profile.py" config --root "$VAULT_ROOT"); then
        echo 'Refusing backup: invalid or unsafe CNPG active marker' >&2
        exit 1
    fi
    if ! cluster_enabled; then
        echo 'CNPG active marker requires the k3s cluster; refusing Compose fallback' >&2
        exit 1
    fi
    set -- $cnpg_values
    [ $# -eq 2 ] || {
        echo 'Refusing backup: CNPG active marker did not provide exact image references' >&2; exit 1;
    }
    cnpg_postgres_image=$1
    cnpg_operator_image=$2
    # The fresh restore protocol requires all six exact selected application
    # image references, even after graceful scale-down removes their Pods.
    # Verify presence in the local containerd namespace before any pause/dump.
    cnpg_app_tag=$(value VAULT_IMAGE_TAG)
    if ! printf '%s\n' "$cnpg_app_tag" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'; then
        echo 'Refusing backup: invalid CNPG application image selector' >&2; exit 1
    fi
    cnpg_local_images=$(k3s ctr -n k8s.io images ls -q) || {
        echo 'Refusing backup: cannot list local application images' >&2; exit 1;
    }
    for cnpg_application in auth chat media calls gateway minio; do
        cnpg_ref="vault-chat/$cnpg_application:$cnpg_app_tag"
        if ! printf '%s\n' "$cnpg_local_images" | grep -Fxq "docker.io/$cnpg_ref"; then
            echo 'Refusing backup: selected CNPG application image missing locally' >&2; exit 1
        fi
        cnpg_app_images="$cnpg_app_images $cnpg_ref"
    done
    cnpg_active=1
fi
printf '' | age --recipient "$recipient" >/dev/null
backup_root=${VAULT_BACKUP_ROOT:-/var/backups/vault-chat}
mkdir -p "$backup_root"
chmod 700 "$backup_root"
backup_dir="$backup_root/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir "$backup_dir"
paused_ids=''
cleanup() {
    [ -n "$paused_ids" ] || return 0
    if cluster_enabled; then
        for paused_id in $paused_ids; do cluster_tasks resume "$paused_id" >/dev/null 2>&1 || true; done
    else docker unpause $paused_ids >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# Capture IDs before pausing so even a partial pause failure is undone.
# Preview workers are stateless (Media and MinIO, which hold the data, are
# frozen), so they need no data freeze.
if cluster_enabled; then
    paused_ids=$(cluster_kubectl get pods -l 'app in (auth,chat,media,gateway,calls,minio)' \
        -o jsonpath='{range .items[*].status.containerStatuses[?(@.state.running)]}{.containerID}{"\n"}{end}' | sed 's|^containerd://||')
    cluster_tasks pause "$paused_ids"
else
    paused_ids=$(compose ps --status running -q auth chat media $GATEWAY_REPLICAS calls minio)
    if [ -n "$paused_ids" ]; then docker pause $paused_ids >/dev/null; fi
fi
for user in auth chat media calls; do
    if [ "$cnpg_active" = 1 ]; then
        python3 "$VAULT_ROOT/scripts/vps/encrypted_backup.py" "$recipient" "$backup_dir/$user.dump.age" \
            python3 "$VAULT_ROOT/scripts/vps/cnpg_backup_executor.py" "$user" --root "$VAULT_ROOT"
        continue
    fi
    if cluster_enabled; then
        python3 "$VAULT_ROOT/scripts/vps/encrypted_backup.py" "$recipient" "$backup_dir/$user.dump.age" \
            k3s kubectl -n vault-chat exec "$user-postgres-0" -c postgres -- pg_dump -U "$user" -Fc "${user}_db"
        continue
    fi
    case "$user" in auth) service=postgres;; *) service="$user-postgres";; esac
    python3 "$VAULT_ROOT/scripts/vps/encrypted_backup.py" "$recipient" "$backup_dir/$user.dump.age" \
        docker compose -p "$VAULT_PROJECT" --env-file "$VAULT_ROOT/.env.vps" -f "$VAULT_ROOT/deployments/docker-compose.vps.yml" \
        exec -T "$service" pg_dump -U "$user" -Fc "${user}_db"
done
if cluster_enabled; then
    set -- python3 "$VAULT_ROOT/scripts/vps/cluster.py" dump-objects
else
    media_path=$(docker volume inspect "${VAULT_PROJECT}_miniodata" --format '{{.Mountpoint}}')
    set -- tar -C "$media_path" -czf - .
fi
python3 "$VAULT_ROOT/scripts/vps/encrypted_backup.py" "$recipient" "$backup_dir/media-objects.tar.gz.age" "$@"
set -- .env.vps secrets deployments/docker-compose.vps.yml
if [ "$cnpg_active" = 1 ]; then set -- "$@" .env.cnpg; fi
if [ -f "$VAULT_ROOT/.env.monitoring" ]; then set -- "$@" .env.monitoring deployments/monitoring/app.yml; fi
if [ -f "$VAULT_ROOT/.env.rpc" ]; then set -- "$@" .env.rpc deployments/docker-compose.mtls.yml; fi
if [ -f "$VAULT_ROOT/.env.email" ]; then set -- "$@" .env.email deployments/docker-compose.email.yml; fi
if [ -f "$VAULT_ROOT/.env.push" ]; then set -- "$@" .env.push deployments/docker-compose.push.yml; fi
if [ "$preview_configured" = 1 ]; then
    set -- "$@" .env.preview deployments/docker-compose.preview.yml deployments/docker-compose.preview-media.yml
fi
python3 "$VAULT_ROOT/scripts/vps/encrypted_backup.py" "$recipient" "$backup_dir/config.tar.gz.age" tar -C "$VAULT_ROOT" -czf - "$@"
if cluster_enabled; then
    cluster_images=$(cluster_kubectl get pods -o jsonpath='{range .items[*].spec.containers[*]}{.image}{"\n"}{end}') || {
        echo 'Cannot list cluster images for backup' >&2; exit 1;
    }
    if [ -n "$cluster_images" ]; then
        printf '%s\n' "$cluster_images" | sort -u > "$backup_dir/images.txt"
    else
        : > "$backup_dir/images.txt"
    fi
else
    compose config --images > "$backup_dir/images.txt"
fi
if [ "$preview_configured" = 1 ]; then
    preview_reference="vault-chat/preview:$preview_tag"
    if cluster_enabled; then
        preview_images=$(k3s kubectl -n vault-chat-preview get pods \
            -l 'app in (media-preview-1,media-preview-2)' \
            -o jsonpath='{range .items[*].spec.containers[*]}{.image}{"\n"}{end}') || {
            echo 'Cannot list configured preview worker images in the cluster' >&2; exit 1;
        }
        preview_found=0
        while IFS= read -r preview_image; do
            [ -n "$preview_image" ] || continue
            [ "$preview_image" = "$preview_reference" ] || {
                echo 'Preview worker image does not match PREVIEW_IMAGE_TAG' >&2; exit 1;
            }
            preview_found=1
        done <<EOF
$preview_images
EOF
        [ "$preview_found" = 1 ] || {
            echo 'Configured preview worker listing is empty in the cluster' >&2; exit 1;
        }
        printf '%s\n' "$preview_reference" >> "$backup_dir/images.txt"
        sort -u -o "$backup_dir/images.txt" "$backup_dir/images.txt"
    else
        grep -Fxq -- "$preview_reference" "$backup_dir/images.txt" || {
            echo 'Configured preview worker image is missing from Compose images' >&2; exit 1;
        }
    fi
fi
if [ "$cnpg_active" = 1 ]; then
    [ "$(value VAULT_IMAGE_TAG)" = "$cnpg_app_tag" ] || {
        echo 'Refusing backup: selected CNPG application images changed during backup' >&2; exit 1;
    }
    # References are captured from the verified selector, not inferred from
    # whatever Pods happen to remain during a protected source drain.
    for cnpg_ref in $cnpg_app_images; do
        printf '%s\n' "$cnpg_ref" >> "$backup_dir/images.txt"
    done
    printf '%s\n%s\n' "$cnpg_postgres_image" "$cnpg_operator_image" >> "$backup_dir/images.txt"
    sort -u -o "$backup_dir/images.txt" "$backup_dir/images.txt"
    if ! grep -Fxq -- "$cnpg_postgres_image" "$backup_dir/images.txt" || \
            ! grep -Fxq -- "$cnpg_operator_image" "$backup_dir/images.txt"; then
        echo 'CNPG active marker image references are missing from images.txt' >&2
        exit 1
    fi
fi
cleanup
paused_ids=''
(cd "$backup_dir" && sha256sum auth.dump.age chat.dump.age media.dump.age calls.dump.age config.tar.gz.age media-objects.tar.gz.age images.txt > SHA256SUMS)
destination="${remote%/}/${backup_dir##*/}"
rclone --config "$rclone_config" copy --immutable --checksum "$backup_dir" "$destination"
rclone --config "$rclone_config" check --download --one-way "$backup_dir" "$destination"
printf '2\n' > "$backup_dir/.COMPLETE.next"
rclone --config "$rclone_config" copyto --immutable "$backup_dir/.COMPLETE.next" "$destination/COMPLETE"
mv "$backup_dir/.COMPLETE.next" "$backup_dir/COMPLETE"
# Retain successful copies only; failed copies need operator inspection.
find "$backup_root" -mindepth 2 -maxdepth 2 -type f -name COMPLETE -mtime +6 -exec sh -c 'rm -rf -- "$(dirname -- "$1")"' sh {} \;
echo "Encrypted backup verified off-host: $backup_dir"
