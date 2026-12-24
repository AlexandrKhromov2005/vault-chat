#!/bin/sh
# Run on a dedicated Ubuntu 24.04 VPS after init and image delivery.
set -eu
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
[ "$VAULT_ROOT" = /opt/vault-chat ] || { echo 'Install the checkout in /opt/vault-chat' >&2; exit 1; }
# A k3s installation that already has its marker is repaired in place. Never
# rerun host preparation or activate the legacy Compose unit on repair.
if [ -e "$VAULT_ROOT/.env.cluster" ] || [ -L "$VAULT_ROOT/.env.cluster" ]; then
    "$VAULT_ROOT/scripts/vps.sh" cluster bootstrap
    exit
fi
. /etc/os-release
[ "$ID:$VERSION_ID" = ubuntu:24.04 ] || { echo 'Installer requires Ubuntu 24.04' >&2; exit 1; }
ip=$(value PUBLIC_IP)
python3 -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); assert a.version == 4 and a.is_global' "$ip"
# Any earlier Compose installation needs the explicit, verified migration or
# restore path. This guard runs before host configuration is touched.
containers=$(docker ps -a -q --filter "label=com.docker.compose.project=$VAULT_PROJECT")
volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$VAULT_PROJECT")
if [ -n "$containers" ] || [ -n "$volumes" ]; then
    echo 'Existing vault-chat Compose containers or volumes found; use scripts/vps.sh cluster migrate or restore' >&2
    exit 1
fi
status=$(systemctl show -p LoadState -p ActiveState -p UnitFileState vault-chat.service)
load=$(printf '%s\n' "$status" | sed -n 's/^LoadState=//p')
active=$(printf '%s\n' "$status" | sed -n 's/^ActiveState=//p')
enabled=$(printf '%s\n' "$status" | sed -n 's/^UnitFileState=//p')
case "$active" in inactive|failed) ;; *) echo 'Legacy service is active or its state is unknown' >&2; exit 1;; esac
case "$load" in loaded|not-found|masked) ;; *) echo 'Legacy service load state is unknown' >&2; exit 1;; esac
case "$enabled" in
    disabled|masked|masked-runtime|static) ;;
    '') [ "$load" = not-found ] || { echo 'Legacy service enablement is unknown' >&2; exit 1; };;
    *) echo 'Legacy service is enabled or its enablement is unknown' >&2; exit 1;;
esac
# Validate identity and image availability before touching host configuration.
tag=$(value VAULT_IMAGE_TAG)
for service in auth chat media gateway minio calls; do
    docker image inspect "vault-chat/$service:$tag" >/dev/null
done
docker image inspect coturn/coturn:4.19.2-alpine3.24@sha256:974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01 >/dev/null
docker image inspect "$HAPROXY_IMAGE" >/dev/null
check_rpc_images
check_gateway_image
for site in /etc/nginx/sites-enabled/*; do
    case "${site##*/}" in default|vault-chat|'*') ;; *) echo "Existing nginx site: $site; configure manually" >&2; exit 1;; esac
done
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y docker.io nginx python3-venv ufw age rclone
systemctl enable --now docker nginx
systemctl enable ssh
mkdir -p /var/www/letsencrypt/.well-known/acme-challenge
sed "s/@PUBLIC_IP@/$ip/g" "$VAULT_ROOT/deployments/vps/nginx.conf" > /etc/nginx/sites-available/vault-chat
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/vault-chat /etc/nginx/sites-enabled/vault-chat
nginx -t
systemctl reload nginx
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 3478
ufw allow 50000:50099/udp
ufw --force enable
[ -x /opt/certbot/bin/certbot ] || python3 -m venv /opt/certbot
/opt/certbot/bin/pip install 'certbot==5.8.0'
/opt/certbot/bin/certbot certonly --webroot -w /var/www/letsencrypt \
    --ip-address "$ip" --preferred-profile shortlived --non-interactive \
    --agree-tos --register-unsafely-without-email
"$VAULT_ROOT/scripts/vps.sh" tls
install -d /etc/letsencrypt/renewal-hooks/deploy
printf '#!/bin/sh\nexec /opt/vault-chat/scripts/vps.sh tls\n' > /etc/letsencrypt/renewal-hooks/deploy/vault-chat
chmod 700 /etc/letsencrypt/renewal-hooks/deploy/vault-chat
for name in vault-certbot.service vault-certbot.timer vault-chat-backup.service vault-chat-backup.timer; do
    install -m 644 "$VAULT_ROOT/deployments/vps/$name" /etc/systemd/system/
done
systemctl daemon-reload
# Fresh install is Kubernetes-only. The legacy Compose unit stays in the
# repository for explicitly migrated installations; do not install it here.
"$VAULT_ROOT/scripts/vps.sh" cluster install
"$VAULT_ROOT/scripts/vps.sh" cluster import "$tag"
"$VAULT_ROOT/scripts/vps.sh" cluster bootstrap
systemctl enable --now vault-certbot.timer vault-chat-backup.timer
