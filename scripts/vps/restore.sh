#!/bin/sh
# Restore into a fresh checkout/project. Never overwrite existing volumes.
set -eu
umask 077
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
[ $# = 1 ] || { echo 'Usage: scripts/vps.sh restore BACKUP_DIR' >&2; exit 1; }
backup_dir=$(realpath "$1")
for file in .env.vps .env.cnpg .env.email .env.push .env.nats_ha .env.preview .env.monitoring .env.rpc secrets; do
    if [ -e "$VAULT_ROOT/$file" ] || [ -L "$VAULT_ROOT/$file" ]; then
        echo "Restore requires a fresh checkout without $file" >&2
        exit 1
    fi
done
# `cluster restore` puts the same files into a k3s cluster that serves nothing.
into_cluster=${VAULT_RESTORE_CLUSTER:-0}
if [ "$into_cluster" = 1 ]; then
    if cluster_enabled; then echo 'This cluster is in use; refusing restore' >&2; exit 1; fi
else
    [ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$VAULT_PROJECT")" ] || {
        echo 'Project volumes already exist; restore into a fresh project' >&2; exit 1;
    }
    for volume in pgdata chat_pgdata media_pgdata redisdata miniodata; do
        if docker volume inspect "${VAULT_PROJECT}_$volume" >/dev/null 2>&1; then
            echo "Volume ${VAULT_PROJECT}_$volume already exists; refusing restore" >&2; exit 1
        fi
    done
fi
python3 "$VAULT_ROOT/scripts/vps/archive.py" "$backup_dir"
restore_stage=''
cleanup_restore() { if [ -n "$restore_stage" ]; then rm -rf -- "$restore_stage"; fi; }
trap cleanup_restore EXIT
trap 'exit 1' HUP INT TERM
if [ "$(cat "$backup_dir/COMPLETE")" = 2 ]; then
    [ -n "${VAULT_BACKUP_IDENTITY:-}" ] || { echo 'Set VAULT_BACKUP_IDENTITY to the off-host age identity file' >&2; exit 1; }
    restore_stage=$(mktemp -d)
    python3 "$VAULT_ROOT/scripts/vps/archive.py" "$backup_dir" "$restore_stage" "$VAULT_BACKUP_IDENTITY"
    backup_dir=$restore_stage
fi
cnpg_marker_present=$(python3 - "$backup_dir/config.tar.gz" <<'PY'
import sys, tarfile
from pathlib import PurePosixPath
try:
    with tarfile.open(sys.argv[1]) as archive:
        for member in archive:
            if PurePosixPath(member.name).as_posix() == '.env.cnpg':
                print('1')
                break
        else:
            print('0')
except Exception:
    sys.exit(1)
PY
) || {
    echo 'Cannot inspect restored configuration for the CNPG active marker' >&2; exit 1;
}
if [ "$cnpg_marker_present" = 1 ]; then
    echo 'CNPG active profile backup: use explicit cluster restore-cnpg on a fresh target; refusing legacy singleton or Compose restore' >&2
    exit 1
elif [ "$cnpg_marker_present" != 0 ]; then
    echo 'Invalid restored configuration marker state' >&2
    exit 1
fi
# No image pulls or builds while restoring: load the recorded images first.
if [ "$into_cluster" = 0 ]; then
    while IFS= read -r image; do docker image inspect "$image" >/dev/null; done < "$backup_dir/images.txt"
fi
# Inspect only bounded configuration metadata before extracting live files:
# a refused image must leave the checkout fresh for a retry. The Gateway image
# must run behind the load balancer, and a pre-email Auth image must not
# ignore stored ownership policy, even when delivery was paused and only the
# historical outbox key remains.
restore_config=$(python3 - "$backup_dir/config.tar.gz" "$VAULT_ROOT/scripts/vps" <<'PY'
import re, sys, tarfile
from pathlib import PurePosixPath
sys.path.insert(0, sys.argv[2])
from archive import MAX_PREVIEW_BYTES, parse_preview_config

PREVIEW_FILES = {
    '.env.preview', 'deployments/docker-compose.preview.yml',
    'deployments/docker-compose.preview-media.yml',
}
with tarfile.open(sys.argv[1]) as archive:
    members = {}
    for member in archive.getmembers():
        name = PurePosixPath(member.name).as_posix()
        if name in members:
            raise ValueError('Duplicate configuration member')
        members[name] = member
    env_member = members.get('.env.vps')
    if env_member is None or not env_member.isfile():
        raise ValueError('Restored configuration has no .env.vps')
    with archive.extractfile(env_member) as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('Restored environment exceeds the configuration budget')
    tags = [line.split('=', 1)[1] for line in data.decode().splitlines() if line.startswith('VAULT_IMAGE_TAG=')]
    if len(tags) != 1 or not re.fullmatch(r'[A-Za-z0-9_.-]+', tags[0]):
        raise ValueError('A single restored image selector is required')
    email = '.env.email' in members or 'secrets/mail/outbox.key' in members
    preview_present = {name for name in PREVIEW_FILES if name in members}
    if preview_present and preview_present != PREVIEW_FILES:
        raise ValueError('Incomplete preview configuration in backup')
    preview_tag, preview_media = '-', '-'
    if preview_present:
        if any(not members[name].isfile() for name in PREVIEW_FILES):
            raise ValueError('Preview configuration members must be regular files')
        preview_member = members['.env.preview']
        if preview_member.size > MAX_PREVIEW_BYTES:
            raise ValueError('Restored preview configuration exceeds the size budget')
        with archive.extractfile(preview_member) as stream:
            raw = stream.read(MAX_PREVIEW_BYTES + 1)
        if len(raw) > MAX_PREVIEW_BYTES:
            raise ValueError('Restored preview configuration exceeds the size budget')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            raise ValueError('Invalid preview configuration in backup') from None
        try:
            parsed_tag, media_enabled = parse_preview_config(text)
        except ValueError as error:
            raise ValueError(f'Invalid preview configuration in backup: {error}') from None
        preview_tag = parsed_tag
        preview_media = '1' if media_enabled else '0'
    print(tags[0], 'email' if email else 'none', preview_tag, preview_media)
PY
)
set -- $restore_config
restore_tag=$1
restore_email=$2
restore_preview_tag=$3
if [ "$restore_preview_tag" != - ]; then
    grep -Fxq -- "vault-chat/preview:$restore_preview_tag" "$backup_dir/images.txt" || {
        echo 'Restored preview worker image tag is missing from images.txt' >&2; exit 1;
    }
fi
if [ "$into_cluster" = 1 ]; then
    if [ "$restore_email" = email ]; then echo 'The cluster does not deliver mail yet; restore into Compose' >&2; exit 1; fi
    python3 "$VAULT_ROOT/scripts/vps/cluster.py" check-restore "$backup_dir/config.tar.gz"
    python3 "$VAULT_ROOT/scripts/vps/cluster.py" check-images "$restore_tag"
    if [ "$restore_preview_tag" != - ]; then
        if ! cluster_images=$(k3s ctr -n k8s.io images ls -q); then
            echo 'Cannot inspect cluster images for the restored preview worker' >&2; exit 1
        fi
        printf '%s\n' "$cluster_images" | grep -Fxq "docker.io/vault-chat/preview:$restore_preview_tag" || {
            echo "Restored preview worker image vault-chat/preview:$restore_preview_tag is missing from the cluster; import it before restoring" >&2; exit 1;
        }
        python3 "$VAULT_ROOT/scripts/vps/cluster.py" check-preview-image "$restore_preview_tag"
    fi
else
    check_gateway_image "$restore_tag"
    if [ "$restore_email" = email ]; then check_email_image "$restore_tag"; fi
    if [ "$restore_preview_tag" != - ]; then
        docker image inspect "vault-chat/preview:$restore_preview_tag" >/dev/null || {
            echo 'Restored preview image is missing locally; load the exact image before restoring' >&2; exit 1;
        }
    fi
fi
tar --no-same-owner -C "$VAULT_ROOT" -xzf "$backup_dir/config.tar.gz"
chmod 600 "$VAULT_ROOT/.env.vps"
if [ -f "$VAULT_ROOT/.env.monitoring" ]; then
    chmod 600 "$VAULT_ROOT/.env.monitoring"
fi
if [ -f "$VAULT_ROOT/.env.rpc" ]; then
    chmod 600 "$VAULT_ROOT/.env.rpc"
fi
if [ -f "$VAULT_ROOT/.env.preview" ]; then
    chmod 600 "$VAULT_ROOT/.env.preview"
fi
chown 65532:65532 "$VAULT_ROOT/secrets/auth_jwt_private.pem" "$VAULT_ROOT/secrets/auth_jwt_public.pem"
chmod 400 "$VAULT_ROOT/secrets/auth_jwt_private.pem"
chmod 444 "$VAULT_ROOT/secrets/auth_jwt_public.pem"
chown -R 65532:65532 "$VAULT_ROOT/secrets/tls"
if [ -f "$VAULT_ROOT/.env.email" ]; then
    chmod 600 "$VAULT_ROOT/.env.email"
fi
if email_policy_present; then
    chown -R 65532:65532 "$VAULT_ROOT/secrets/mail"
    find "$VAULT_ROOT/secrets/mail" -type d -exec chmod 700 {} +
    find "$VAULT_ROOT/secrets/mail" -type f -exec chmod 400 {} +
fi
if [ -f "$VAULT_ROOT/.env.push" ]; then
    chmod 600 "$VAULT_ROOT/.env.push"
fi
if [ -d "$VAULT_ROOT/secrets/push" ]; then
    chown -R 65532:65532 "$VAULT_ROOT/secrets/push"
    find "$VAULT_ROOT/secrets/push" -type d -exec chmod 700 {} +
    find "$VAULT_ROOT/secrets/push" -type f -exec chmod 400 {} +
fi
if [ -f "$VAULT_ROOT/.env.rpc" ]; then
    chown -R 65532:65532 "$VAULT_ROOT/secrets/rpc"
    chmod 700 "$VAULT_ROOT/secrets/rpc/"*
    chmod 400 "$VAULT_ROOT/secrets/rpc/"*/tls.key
    chmod 700 "$VAULT_ROOT/secrets/rpc-ca"
    chmod 600 "$VAULT_ROOT/secrets/rpc-ca/ca.key"
fi
if [ "$into_cluster" = 1 ]; then
    python3 "$VAULT_ROOT/scripts/vps/cluster.py" load-backup "$backup_dir"
    echo 'Restore into the cluster complete; configure HTTPS renewal on the target host'
    exit
fi
check_rpc_images
compose up -d --no-build --pull never --wait postgres chat-postgres media-postgres calls-postgres redis
for user in auth chat media calls; do
    case "$user" in auth) service=postgres;; *) service="$user-postgres";; esac
    [ -f "$backup_dir/$user.dump" ] || continue
    compose exec -T "$service" pg_restore -U "$user" --no-owner --no-acl --exit-on-error \
        -d "${user}_db" < "$backup_dir/$user.dump"
done
# Create the S3 volume without starting MinIO against an empty directory.
compose create --no-build --pull never minio
media_path=$(docker volume inspect "${VAULT_PROJECT}_miniodata" --format '{{.Mountpoint}}')
tar --no-same-owner -C "$media_path" -xzf "$backup_dir/media-objects.tar.gz"
chown -R 65532:65532 "$media_path"
compose up -d --no-build --pull never --wait
probe_ready
echo 'Restore complete; configure HTTPS renewal on the target host with install'
