#!/usr/bin/env bash
# Disposable local Redis + real Gateway listener acceptance for #186.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ "${1:-}" != --docker-host || "${2:-}" != unix:///* || $# != 2 ]]; then
  echo "usage: $0 --docker-host unix:///path/to/isolated-rootless.sock" >&2
  exit 2
fi
export DOCKER_HOST="$2"
unset DOCKER_CONTEXT
docker info --format '{{json .SecurityOptions}}' | grep -q rootless
image='redis:7-alpine@sha256:858f009f9709ce576febc734aa78b8f6d624b82571f9ddb6bda4377c833b3499'
name=vault-waf-strict-$(python3 -c 'import secrets; print(secrets.token_hex(8))')
vol="$name-data"
label="vault.course.waf=$name"
cid=''
cleanup() {
  if [ -n "$cid" ] && [ "$(docker inspect --format '{{index .Config.Labels "vault.course.waf"}}' "$cid" 2>/dev/null || true)" = "$name" ]; then
    docker rm -f "$cid" >/dev/null
  fi
  if [ "$(docker volume inspect --format '{{index .Labels "vault.course.waf"}}' "$vol" 2>/dev/null || true)" = "$name" ]; then
    docker volume rm "$vol" >/dev/null
  fi
}
trap cleanup EXIT
docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
test "$(docker volume create --label "$label" "$vol")" = "$vol"
pass=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
cid=$(docker run -d --name "$name" --label "$label" --memory 128m --cpus .5 --pids-limit 100 --publish 127.0.0.1::6379 --mount "type=volume,source=$vol,target=/data" "$image" redis-server --requirepass "$pass" --maxmemory 64mb --maxmemory-policy noeviction --appendonly yes --appendfsync always --save "")
test "$(docker inspect --format '{{index .Config.Labels "vault.course.waf"}}' "$cid")" = "$name"
for i in $(seq 1 50); do
  if docker exec -e REDISCLI_AUTH="$pass" "$cid" redis-cli ping 2>/dev/null | grep -qx PONG; then break; fi
  sleep .2
done
test "$(docker exec -e REDISCLI_AUTH="$pass" "$cid" redis-cli ping)" = PONG
port=$(docker port "$cid" 6379/tcp)
case "$port" in 127.0.0.1:*) ;; *) exit 1 ;; esac
export VAULT_STRICT_QUOTA_TEST_REDIS_ADDR="$port" VAULT_STRICT_QUOTA_TEST_REDIS_PASSWORD="$pass"
go test -p=2 -race -v ./internal/gateway/waf ./internal/gateway/router -run '^Test(StrictQuotaRealRedis|Router_StrictQuotaRealProxyRedis)$' -count=1
