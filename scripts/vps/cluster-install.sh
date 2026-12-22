#!/bin/sh
# Install the pinned k3s next to a running Compose stack: it takes no public
# port and starts nothing of Vault Chat (docs/cluster.md).
set -eu
umask 077
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
K3S_VERSION=v1.36.8+k3s1
[ "$VAULT_ROOT" = /opt/vault-chat ] || { echo 'Install the checkout in /opt/vault-chat' >&2; exit 1; }
case "$(uname -m)" in
    x86_64) asset=k3s; sha256=6f549a6b19f92a3626de9490ac63ae5286504e42de05aca58de85a7d95ac0ae8;;
    aarch64) asset=k3s-arm64; sha256=dff6dde891bb7f08b23b78380e000514688c02253843a3790e3ea917ddb1c233;;
    *) echo "No pinned k3s for $(uname -m)" >&2; exit 1;;
esac
if [ -e /etc/rancher/k3s/config.yaml ] && ! grep -q 'scripts/vps/cluster-install.sh' /etc/rancher/k3s/config.yaml; then
    echo 'Another k3s is configured on this host' >&2; exit 1
fi
# The API server and the kubelet listen on every address; ufw keeps them private.
ufw status verbose | grep -q '^Default: deny (incoming)' || { echo 'ufw must be active and deny incoming traffic by default' >&2; exit 1; }
available=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)
[ -x /usr/local/bin/k3s ] || [ "$available" -ge 1536 ] || { echo "Only $available MiB of memory available, 1536 needed" >&2; exit 1; }
if ! echo "$sha256  /usr/local/bin/k3s" | sha256sum -c --status 2>/dev/null; then
    download=$(mktemp -d)
    trap 'rm -rf -- "$download"' EXIT
    curl -fsSL --proto '=https' --retry 3 -o "$download/k3s" \
        "https://github.com/k3s-io/k3s/releases/download/$(echo "$K3S_VERSION" | sed 's/+/%2B/')/$asset"
    echo "$sha256  $download/k3s" | sha256sum -c --quiet
    install -m 755 "$download/k3s" /usr/local/bin/k3s.next
    mv /usr/local/bin/k3s.next /usr/local/bin/k3s
fi
install -d -m 755 /etc/rancher /etc/rancher/k3s
install -m 600 "$VAULT_ROOT/deployments/k8s/vps/k3s.yaml" /etc/rancher/k3s/config.yaml
install -m 644 "$VAULT_ROOT/deployments/k8s/vps/k3s.service" /etc/systemd/system/k3s.service
# CoreDNS and metrics-server talk to the API server and the kubelet.
ufw allow in on cni0 from 10.42.0.0/16 to any port 6443,10250 proto tcp comment 'k3s system Pods'
systemctl daemon-reload
systemctl enable k3s.service
systemctl restart k3s.service
exec "$VAULT_ROOT/scripts/vps/cluster.sh" wait-system
