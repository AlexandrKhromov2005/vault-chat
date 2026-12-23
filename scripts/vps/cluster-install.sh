#!/bin/sh
# Install the pinned k3s next to a running Compose stack: it takes no public
# port and starts nothing of Vault Chat (docs/cluster.md).
set -eu
umask 077
. "$(dirname -- "$0")/common.sh"
root_only
lock_operations
K3S_VERSION=v1.36.8+k3s1
containerd_dir=/var/lib/rancher/k3s/agent/etc/containerd
containerd_template=$containerd_dir/config-v3.toml.tmpl
containerd_spec=$containerd_dir/vault-preview-oci.json
containerd_template_src=$VAULT_ROOT/deployments/k8s/vps/containerd/config-v3.toml.tmpl
containerd_spec_src=$VAULT_ROOT/deployments/k8s/vps/containerd/vault-preview-oci.json
managed_marker='Managed by scripts/vps/cluster-install.sh for the vault-preview RuntimeClass'
[ "$VAULT_ROOT" = /opt/vault-chat ] || { echo 'Install the checkout in /opt/vault-chat' >&2; exit 1; }

refuse_unmanaged_file() {
    path=$1 marker=$2 expected=$3
    [ -e "$path" ] || [ -L "$path" ] || return 0
    if [ -L "$path" ] || [ ! -f "$path" ]; then
        echo "Refusing to replace non-regular file: $path" >&2
        exit 1
    fi
    if [ -n "$marker" ] && grep -Fq -- "$marker" "$path" 2>/dev/null; then
        return 0
    fi
    cmp -s -- "$expected" "$path" || {
        echo "Refusing to overwrite unmanaged file: $path" >&2
        exit 1
    }
}

install_atomic() {
    src=$1 dest=$2 mode=$3
    tmp=$(mktemp "$dest.XXXXXX")
    if ! install -m "$mode" "$src" "$tmp" || ! mv -f -- "$tmp" "$dest"; then
        rm -f -- "$tmp"
        exit 1
    fi
}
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
# The preview RuntimeClass relies on cgroup v2 for pids.max, memory.max and
# memory.swap.max. Production is cgroup v2 with swap enabled; kubelet uses
# fail-swap-on=false and the default NoSwap policy (Pods get no actual swap).
# Refuse hosts without the unified hierarchy instead of ignoring the limits.
if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
    echo 'cgroup v2 (unified hierarchy) is required for the vault-preview RuntimeClass' >&2
    exit 1
fi
# Never replace an unrelated existing containerd template or base OCI spec.
refuse_unmanaged_file "$containerd_template" "$managed_marker" "$containerd_template_src"
refuse_unmanaged_file "$containerd_spec" '' "$containerd_spec_src"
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
# Install both before restarting k3s so containerd regenerates its config with
# the vault-preview runtime handler. Rename in the target directory is atomic.
# The OCI spec is the deterministic `/usr/local/bin/k3s ctr oci spec` output
# with pids.limit=16 and memory.swap=201326592 (192 MiB).
install -d -m 755 "$containerd_dir"
install_atomic "$containerd_template_src" "$containerd_template" 600
install_atomic "$containerd_spec_src" "$containerd_spec" 600
# CoreDNS and metrics-server talk to the API server and the kubelet.
ufw allow in on cni0 from 10.42.0.0/16 to any port 6443,10250 proto tcp comment 'k3s system Pods'
systemctl daemon-reload
systemctl enable k3s.service
systemctl restart k3s.service
exec "$VAULT_ROOT/scripts/vps/cluster.sh" wait-system
