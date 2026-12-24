#!/bin/sh
# Local deployment checks; no credentials, root access or running stack needed.
set -eu
cd "$(dirname -- "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
haproxy_image=$(mktemp)
dev_compose_env=$(mktemp)
trap 'rm -f "$haproxy_image" "$dev_compose_env"' EXIT
for script in scripts/vps.sh scripts/vps/*.sh; do sh -n "$script"; done
python3 -m unittest discover -s tests/ops -v
export PUBLIC_IP=168.113.171.56 VAULT_IMAGE_TAG=validation \
AUTH_DB_PASSWORD=validation CHAT_DB_PASSWORD=validation MEDIA_DB_PASSWORD=validation CALLS_DB_PASSWORD=validation \
AUTH_RUNTIME_DB_PASSWORD=validation CHAT_RUNTIME_DB_PASSWORD=validation MEDIA_RUNTIME_DB_PASSWORD=validation CALLS_RUNTIME_DB_PASSWORD=validation \
REDIS_PASSWORD=validation PROFILE_CACHE_PASSWORD=cache-validation S3_ACCESS_KEY=validation S3_SECRET_KEY=validation \
S3_ROOT_ACCESS_KEY=root-validation S3_ROOT_SECRET_KEY=validation
docker compose -f deployments/docker-compose.vps.yml config --format json | python3 -c '
import ipaddress,json,sys
c=json.load(sys.stdin); services=c["services"]
assert len(services)==21
for name in ["redis","profile-cache"]:
    service=services[name]
    assert service["user"]=="redis"
    assert service["read_only"] is True
    assert service["cap_drop"]==["ALL"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["depends_on"]["redis-permissions"]["condition"]=="service_completed_successfully"
permissions=services["redis-permissions"]
assert permissions["network_mode"]=="none"
assert permissions["read_only"] is True
assert permissions["cap_drop"]==["ALL"]
assert sorted(permissions["cap_add"])==["CHOWN","DAC_OVERRIDE","FOWNER"]
assert "no-new-privileges:true" in permissions["security_opt"]
assert permissions["restart"]=="no" and int(permissions["mem_limit"])<=33554432
# The profile cache is its own Redis on an internal network only the gateway
# joins, bounded and never persisted, so its evictions cannot reach rate limits.
cache=services["profile-cache"]
assert set(cache["networks"])=={"profile-cache"} and c["networks"]["profile-cache"]["internal"]
assert sorted(n for n,s in services.items() if "profile-cache" in s.get("networks",{}))==["gateway","gateway-2","profile-cache"]
assert all(a in cache["command"][-1] for a in ["--maxmemory 16mb","allkeys-lru","--save \"\"","--appendonly no"])
# Coraza creates a temporary file when the WAF starts (docs/gateway/waf.md).
assert services["gateway"]["read_only"] is True and "/tmp:size=1m" in services["gateway"].get("tmpfs",[])
gw=services["gateway"]["environment"]
assert gw["GATEWAY_PROFILE_CACHE_ADDR"]=="profile-cache:6379"!=gw["GATEWAY_REDIS_ADDR"]
assert gw["GATEWAY_PROFILE_CACHE_PASSWORD"]!=gw["GATEWAY_REDIS_PASSWORD"]
for name,db in [("auth","postgres"),("chat","chat-postgres"),("media","media-postgres"),("calls","calls-postgres")]:
    assert name+"_app:" in services[name]["environment"][name.upper()+"_DATABASE_URL"]
    assert services[name]["depends_on"][name+"-migrate"]["condition"]=="service_completed_successfully"
    own=set(services[db]["networks"])
    for other in ["auth","chat","media","calls","gateway","gateway-2"]:
        if other!=name:
            assert not own.intersection(services[other]["networks"])
assert services["minio"]["environment"]["MINIO_ROOT_USER"] != services["media"]["environment"]["MEDIA_S3_ACCESS_KEY"]
assert set(services["minio"]["networks"])=={"objects"}
for name,s in services.items():
    assert "build" not in s
    assert s["restart"]==("no" if name.endswith("-migrate") or name in {"s3-init","redis-permissions"} else "unless-stopped")
    assert int(s["mem_limit"])>0
    assert s["logging"]["options"]["max-size"]=="10m"
    ports=s.get("ports",[])
    if name=="haproxy":
        assert len(ports)==1 and ports[0]["published"]=="443" and ports[0]["target"]==8443
    else:
        assert not ports, name
# Two identical Gateway replicas behind HAProxy (docs/gateway/load-balancer.md).
# Only HAProxy reaches them, and only its fixed address may send PROXY headers.
gateway=services["gateway"]
assert services["gateway-2"]==gateway
assert gateway["environment"]["GATEWAY_TLS_KEY_PATH"]
assert set(gateway["networks"])=={"rpc","events","balancer","profile-cache"}
# The non-monitoring base keeps the unversioned Compose project network.
project=c["name"]
assert project
assert c["networks"]["events"]["name"]==project+"_events"
assert c["networks"]["events"]["internal"] is True
assert sorted(n for n,s in services.items() if "events" in s.get("networks",{}))==[
    "auth","calls","chat","gateway","gateway-2","redis"]
balancer=c["networks"]["balancer"]
assert balancer["internal"] is True
subnet=balancer["ipam"]["config"][0]["subnet"]
assert sorted(n for n,s in services.items() if "balancer" in s.get("networks",{}))==["gateway","gateway-2","haproxy"]
haproxy=services["haproxy"]
address=haproxy["networks"]["balancer"]["ipv4_address"]
assert set(haproxy["networks"])=={"edge","balancer"}
assert gateway["environment"]["GATEWAY_PROXY_PROTOCOL"]=="v2"
assert gateway["environment"]["GATEWAY_TRUSTED_PROXIES"]==address+"/32,127.0.0.1/32"
# Go collects garbage harder before the cgroup kills a replica (docs/ddos.md).
memory=gateway["environment"]["GOMEMLIMIT"]
assert memory.endswith("MiB") and int(memory[:-3])*1024*1024<=int(gateway["mem_limit"])*3//4
assert ipaddress.ip_address(address) in ipaddress.ip_network(subnet)
# Dynamic addresses come from a pool without the HAProxy address, no IPv6:
# over IPv6 HAProxy would reach the replicas from an untrusted address.
pool=ipaddress.ip_network(balancer["ipam"]["config"][0]["ip_range"])
assert pool.subnet_of(ipaddress.ip_network(subnet)) and ipaddress.ip_address(address) not in pool
assert not balancer.get("enable_ipv6")
assert ipaddress.ip_network(subnet).subnet_of(ipaddress.ip_network("172.31.240.0/20"))
probe=gateway["healthcheck"]["test"]
assert probe[probe.index("-connect")+1]=="127.0.0.1:8080" and "-proxy-v2-local" in probe
assert "@sha256:" in haproxy["image"] and haproxy["user"]=="99:99"
assert haproxy["read_only"] is True and haproxy["cap_drop"]==["ALL"]
assert "no-new-privileges:true" in haproxy["security_opt"]
assert int(haproxy["mem_limit"])<=128*1024*1024
mounts=haproxy["volumes"]
assert len(mounts)==1 and mounts[0]["read_only"] and mounts[0]["source"].endswith("/deployments/haproxy/haproxy.cfg")
print(haproxy["image"], file=open(sys.argv[1],"w"))
print("VPS Compose: TLS, private data services, limits and image-only deployment verified")
print("VPS Compose: two Gateway replicas reachable only through HAProxy, which alone may send PROXY headers")' "$haproxy_image"
docker compose -p isolated-events -f deployments/docker-compose.vps.yml config --format json | python3 -c '
import json,sys
c=json.load(sys.stdin)
assert c["name"]=="isolated-events"
assert c["networks"]["events"]["name"]=="isolated-events_events"
assert c["networks"]["events"]["internal"] is True
print("Base Compose events network follows the explicit Compose project name")'

# The balancer configuration parses in the pinned image, without network, and
# the VPS scripts pull and require that same image for offline restores.
haproxy=$(cat "$haproxy_image")
grep -qxF "HAPROXY_IMAGE=$haproxy" scripts/vps/common.sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$PWD/deployments/haproxy/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    "$haproxy" haproxy -c -q -f /usr/local/etc/haproxy/haproxy.cfg
echo "HAProxy configuration is valid"

PUBLIC_IP=168.113.171.56 VAULT_IMAGE_TAG=validation \
AUTH_DB_PASSWORD=validation CHAT_DB_PASSWORD=validation MEDIA_DB_PASSWORD=validation CALLS_DB_PASSWORD=validation \
AUTH_RUNTIME_DB_PASSWORD=validation CHAT_RUNTIME_DB_PASSWORD=validation MEDIA_RUNTIME_DB_PASSWORD=validation CALLS_RUNTIME_DB_PASSWORD=validation \
REDIS_PASSWORD=validation PROFILE_CACHE_PASSWORD=cache-validation S3_ACCESS_KEY=validation S3_SECRET_KEY=validation \
S3_ROOT_ACCESS_KEY=root-validation S3_ROOT_SECRET_KEY=validation \
docker compose -f deployments/docker-compose.vps.yml -f deployments/docker-compose.mtls.yml config --format json | python3 -c '
import json,sys
c=json.load(sys.stdin)
for name in ["auth","chat","media","gateway","gateway-2","calls"]:
    s=c["services"][name]
    identity=name.removesuffix("-2")
    assert s["environment"]["RPC_TLS_MODE"]=="mtls"
    assert s["environment"]["RPC_TLS_SERVICE"]==identity
    v=[v for v in s["volumes"] if v["target"]=="/run/secrets/rpc"]
    assert len(v)==1 and v[0]["source"].endswith("/secrets/rpc/"+identity)
    assert v[0]["read_only"] and not v[0]["bind"].get("create_host_path",False)
    assert all("rpc-ca" not in v["source"] for v in s["volumes"])
print("mTLS overlay: isolated service keys, no CA signing key mounts")'
AUTH_DB_PASSWORD=validation CHAT_DB_PASSWORD=validation MEDIA_DB_PASSWORD=validation CALLS_DB_PASSWORD=validation \
AUTH_RUNTIME_DB_PASSWORD=validation CHAT_RUNTIME_DB_PASSWORD=validation MEDIA_RUNTIME_DB_PASSWORD=validation CALLS_RUNTIME_DB_PASSWORD=validation \
REDIS_PASSWORD=validation PROFILE_CACHE_PASSWORD=cache-validation S3_ACCESS_KEY=validation S3_SECRET_KEY=validation \
S3_ROOT_ACCESS_KEY=root-validation S3_ROOT_SECRET_KEY=validation \
AUTH_PUSH_FCM_CREDENTIALS_FILE=/run/secrets/push/fcm.json VAULT_IMAGE_TAG=validation PUBLIC_IP=198.51.100.10 docker compose -f deployments/docker-compose.vps.yml -f deployments/docker-compose.push.yml config --format json | python3 -c '
import json,sys
c=json.load(sys.stdin)
auth=c["services"]["auth"]
assert auth["environment"]["AUTH_PUSH_FCM_CREDENTIALS_FILE"]=="/run/secrets/push/fcm.json"
v=[v for v in auth["volumes"] if v["target"]=="/run/secrets/push"]
assert len(v)==1 and v[0]["source"].endswith("/secrets/push")
assert v[0]["read_only"] and not v[0]["bind"].get("create_host_path",False)
assert "push-egress" in auth["networks"] and not c["networks"]["push-egress"].get("internal",False)
for name,s in c["services"].items():
    assert name=="auth" or ("push-egress" not in s.get("networks",{}) and all("/secrets/push" not in v["source"] for v in s.get("volumes",[]) if isinstance(v,dict)))
assert not auth.get("ports")
assert auth["environment"]["AUTH_PUSH_NATS_URL"]=="tls://nats:4222"
assert c["services"]["chat"]["environment"]["CHAT_PUSH_NATS_URL"]=="tls://nats:4222"
assert c["networks"]["push-signals"]["internal"]
assert sorted(n for n,s in c["services"].items() if "push-signals" in s.get("networks",{}))==["auth","chat","nats"]
nats=c["services"]["nats"]
assert not nats.get("ports") and nats["user"]=="65532:65532" and nats["read_only"] and nats["cap_drop"]==["ALL"]
assert "@sha256:" in nats["image"] and nats["image"]==c["services"]["nats-permissions"]["image"]
assert nats["depends_on"]["nats-permissions"]["condition"]=="service_completed_successfully"
binds={v["target"]:v for v in nats["volumes"] if v["type"]=="bind"}
assert set(binds)=={"/etc/nats/nats.conf","/run/secrets/nats"}
assert binds["/run/secrets/nats"]["source"].endswith("/secrets/rpc/nats") and all(v["read_only"] for v in binds.values())
assert all("rpc-ca" not in v["source"] for v in nats["volumes"])
assert c["services"]["nats-permissions"]["network_mode"]=="none"
print("Push overlay: key and egress for Auth only, broker on an internal network of Chat and Auth, read-only mounts, no new ports")'
AUTH_DB_PASSWORD=validation CHAT_DB_PASSWORD=validation MEDIA_DB_PASSWORD=validation CALLS_DB_PASSWORD=validation AUTH_RUNTIME_DB_PASSWORD=validation CHAT_RUNTIME_DB_PASSWORD=validation MEDIA_RUNTIME_DB_PASSWORD=validation CALLS_RUNTIME_DB_PASSWORD=validation REDIS_PASSWORD=validation PROFILE_CACHE_PASSWORD=cache-validation S3_ACCESS_KEY=validation S3_SECRET_KEY=validation S3_ROOT_ACCESS_KEY=root-validation S3_ROOT_SECRET_KEY=validation AUTH_PUSH_FCM_CREDENTIALS_FILE= VAULT_IMAGE_TAG=validation PUBLIC_IP=198.51.100.10 docker compose -f deployments/docker-compose.vps.yml -f deployments/docker-compose.push.yml config --format json | python3 -c '
import json,sys
c=json.load(sys.stdin)
assert c["services"]["auth"]["environment"]["AUTH_PUSH_FCM_CREDENTIALS_FILE"]==""
assert c["services"]["auth"]["environment"]["AUTH_PUSH_NATS_URL"]==""
assert c["services"]["chat"]["environment"]["CHAT_PUSH_NATS_URL"]==""
print("Push overlay paused: no credentials, no signals published or consumed")'

PREVIEW_IMAGE_TAG=validation docker compose -f deployments/docker-compose.preview.yml config --format json | python3 -c '
import json,sys
c=json.load(sys.stdin); services=c["services"]
assert set(services)=={"media-preview-1","media-preview-2"}
assert c["networks"]["preview"]["internal"] is True
for name,s in services.items():
    assert s["image"]=="vault-chat/preview:validation"
    assert set(s["networks"])=={"preview"} and not s.get("ports")
    assert s["user"]=="65532:65532" and s["read_only"] is True
    assert s["cap_drop"]==["ALL"] and "no-new-privileges:true" in s["security_opt"]
    assert int(s["mem_limit"])==192*1024*1024 and int(s["memswap_limit"])==192*1024*1024
    assert float(s["cpus"])==1.0 and int(s["pids_limit"])==16
    assert s["environment"]["RPC_TLS_MODE"]=="mtls" and s["environment"]["RPC_TLS_SERVICE"]=="preview"
    assert s["environment"]["PREVIEW_DECODER_PATH"]=="/usr/local/bin/preview-decoder"
    assert len(s["volumes"])==1 and s["volumes"][0]["target"]=="/run/secrets/rpc" and s["volumes"][0]["read_only"]
    assert s["volumes"][0]["source"].endswith("/secrets/rpc/preview") and not s["volumes"][0]["bind"].get("create_host_path",False)
    assert s["healthcheck"]["test"][:3]==["CMD","/usr/local/bin/service","-health"]
print("Preview Compose: two isolated mTLS workers, distinct preview tag, bounded resources and no public ports")'

python3 -c '
import secrets
for domain in ("AUTH", "CHAT", "MEDIA", "CALLS"):
    for suffix in ("DB_PASSWORD", "RUNTIME_DB_PASSWORD"):
        print(f"{domain}_{suffix}={secrets.token_hex(24)}")' > "$dev_compose_env"
chmod 600 "$dev_compose_env"
(
    unset AUTH_DB_PASSWORD CHAT_DB_PASSWORD MEDIA_DB_PASSWORD CALLS_DB_PASSWORD \
        AUTH_RUNTIME_DB_PASSWORD CHAT_RUNTIME_DB_PASSWORD MEDIA_RUNTIME_DB_PASSWORD CALLS_RUNTIME_DB_PASSWORD
    docker compose --env-file "$dev_compose_env" -f deployments/docker-compose.yml config --format json
) | python3 -c '
import json,sys
services=json.load(sys.stdin)["services"]
credentials=dict(line.strip().split("=",1) for line in open(sys.argv[1]) if line.strip())
gateway=services["gateway"]
# Coraza creates a temporary file when the WAF starts (docs/gateway/waf.md).
assert gateway["read_only"] is True and "/tmp:size=1m" in gateway.get("tmpfs",[])
databases=[("auth","AUTH","postgres"),("chat","CHAT","chat-postgres"),
           ("media","MEDIA","media-postgres"),("calls","CALLS","calls-postgres")]
for service,prefix,host in databases:
    db=prefix.lower()
    runtime=credentials[prefix+"_RUNTIME_DB_PASSWORD"]
    env=services[service]["environment"]
    assert env[prefix+"_DATABASE_URL"]==f"postgres://{db}_app:{runtime}@{host}:5432/{db}_db?sslmode=disable"
for service,prefix,host in databases:
    db=prefix.lower()
    owner=credentials[prefix+"_DB_PASSWORD"]
    runtime=credentials[prefix+"_RUNTIME_DB_PASSWORD"]
    env=services[service+"-migrate"]["environment"]
    if prefix=="CALLS":
        assert env["CALLS_DATABASE_URL"]==f"postgres://{db}:{owner}@{host}:5432/{db}_db?sslmode=disable"
        assert env["CALLS_RUNTIME_DB_PASSWORD"]==f"{runtime}"
    else:
        assert env["MIGRATION_DATABASE_URL"]==f"postgres://{db}:{owner}@{host}:5432/{db}_db?sslmode=disable"
        assert env["MIGRATION_RUNTIME_PASSWORD"]==f"{runtime}"
for service,prefix,host in databases:
    assert services[host]["environment"]["POSTGRES_PASSWORD"]==credentials[prefix+"_DB_PASSWORD"]
print("Dev Compose: read-only Gateway, explicit DB credentials and no fallback defaults verified")' "$dev_compose_env"
