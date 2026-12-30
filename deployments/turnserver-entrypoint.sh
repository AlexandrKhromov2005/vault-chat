#!/bin/sh
set -eu
umask 077
tls_enabled=${TURN_TLS_ENABLED-false}
case "$tls_enabled" in
    true|false) ;;
    *)
        printf '%s\n' 'turn-entrypoint: TURN_TLS_ENABLED must be true or false' >&2
        exit 1
        ;;
esac
tls_cert=/run/secrets/turn_tls/tls.crt
tls_key=/run/secrets/turn_tls/tls.key
if [ "$tls_enabled" = true ]; then
    for file in "$tls_cert" "$tls_key"; do
        if [ ! -f "$file" ] || [ ! -r "$file" ] || [ ! -s "$file" ]; then
            printf 'turn-entrypoint: TURN_TLS_ENABLED=true requires a nonempty readable %s\n' "$file" >&2
            exit 1
        fi
    done
fi
metrics_enabled=${TURN_METRICS_ENABLED-false}
case "$metrics_enabled" in
    true|false) ;;
    *) printf "%s\n" "turn-entrypoint: TURN_METRICS_ENABLED must be true or false" >&2; exit 1 ;;
esac
secret=$(cat /run/secrets/turn_secret)
config=/tmp/turnserver.conf
temporary=$(mktemp "$config.XXXXXX")
trap 'rm -f "$temporary"' EXIT
trap 'exit 1' HUP INT TERM
{
    printf '%s\n' 'listening-ip=0.0.0.0' 'listening-port=3478' 'fingerprint' 'use-auth-secret' 'realm=vault-chat' 'stale-nonce'
    printf '%s\n' 'max-allocate-lifetime=600' 'min-port=50000' 'max-port=50099' 'no-multicast-peers' 'no-tcp-relay' 'pidfile=/tmp/turnserver.pid'
    if [ "$tls_enabled" = true ]; then
        printf '%s\n' 'tls-listening-port=5349' "cert=$tls_cert" "pkey=$tls_key" 'no-dtls'
    else
        printf '%s\n' 'no-tls' 'no-dtls'
    fi
    if [ "$metrics_enabled" = true ]; then
        printf '%s\n' 'prometheus' 'prometheus-address=127.0.0.1' 'prometheus-port=19641' 'prometheus-path=/metrics'
    fi
    printf 'static-auth-secret=%s\n' "$secret"
    public=${TURN_PUBLIC_IP:?required}
    if [ -n "${TURN_RELAY_IP:-}" ]; then
        printf 'relay-ip=%s\n' "$TURN_RELAY_IP"
    fi
    printf 'external-ip=%s/%s\n' "$public" "${TURN_PRIVATE_IP:-$public}"
    if [ "${TURN_VERBOSE:-false}" = true ]; then
        printf '%s\n' 'verbose'
    fi
    if [ "${TURN_ALLOW_PRIVATE:-false}" != true ]; then
        printf '%s\n' 'denied-peer-ip=10.0.0.0-10.255.255.255' 'denied-peer-ip=172.16.0.0-172.31.255.255' 'denied-peer-ip=192.168.0.0-192.168.255.255' 'denied-peer-ip=169.254.0.0-169.254.255.255' 'denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' 'denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    else
        printf '%s\n' 'allow-loopback-peers'
    fi
} > "$temporary"
mv -f "$temporary" "$config"
trap - EXIT HUP INT TERM
exec turnserver -c "$config"
