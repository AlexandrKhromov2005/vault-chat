#!/usr/bin/env python3
"""Isolated local acceptance for OpenSearch Security TLS, RBAC and indexing.

The check creates its own rootless-Docker dedicated bridge network, managed volumes and
containers, generates a synthetic CA and separate node/admin keys at runtime,
initializes the security index with securityadmin.sh from a short-lived client
container, and exercises TLS, roles, strict indexing and retention assertions.
It never mounts repository secrets, publishes only loopback 9200, reads only
owned container logs internally with bounded commands, and removes only the
exact resources it created.
"""
import argparse
import base64
import copy
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import uuid

ROOT = Path(__file__).resolve().parents[2]
IMAGE = (
    "opensearchproject/opensearch:3.10.1@"
    "sha256:e4376b22e50c281676aba06a35eefcb28c6481d956ac751c71f2a4551eb4a108"
)
NODE_ALIAS = "opensearch.vault-siem.svc.cluster.local"
NODE_CN = "vault-siem-node"
ADMIN_CN = "vault-siem-admin"
LABEL_KEY = "vault.siem.acceptance"
SECURITYADMIN = (
    "/usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh"
)
REQUIRED_PLUGINS = {
    "opensearch-security",
    "opensearch-security-analytics",
    "opensearch-alerting",
    "opensearch-index-management",
}
EXPECTED_FIELDS = {
    "vault_siem_schema": "keyword",
    "timestamp": "double",
    "@timestamp": "date",
    "severity": "keyword",
    "service": "keyword",
    "event": "keyword",
    "outcome": "keyword",
    "request_id": "keyword",
    "actor_id": "keyword",
    "status": "integer",
}
FLUENT_BIT_IMAGE = (
    "fluent/fluent-bit:4.2.2@"
    "sha256:7d727245767ae632eb296c2ff4d206bf2e205b5f244c1f37b8fdd61f9fb33985"
)
COLLECTOR_CA_PATH = "/run/secrets/vault-siem/opensearch-ca/ca.crt"
COLLECTOR_CONFIG_PATH = "/etc/fluent-bit/fluent-bit.conf"
COLLECTOR_LUA_PATH = "/etc/fluent-bit/normalize.lua"
RAW_SENTINEL = "SYNTHETIC_SIEM_RAW_SENTINEL_365"
WAF_REQUEST_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a41"
RBAC_REQUEST_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a42"
UNKNOWN_REQUEST_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a44"
NEGATIVE_REQUEST_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a45"
ACTOR_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a43"
ALERT_INDEX = "vault-siem-alerting"
ALERT_INFO_REQUEST_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a46"
ALERT_WARN_REQUEST_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a47"
ALERT_ERROR_REQUEST_ID = "7a1f2b3c-4d5e-4f60-8a7b-9c0d1e2f3a48"


def write_text(path, content, mode):
    path.write_text(content)
    path.chmod(mode)


def subprocess_result(command, *, timeout, input_text=None, cwd=None):
    try:
        return subprocess.run(
            command,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            cwd=cwd,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"command timed out after {timeout}s") from None


def openssl(staging, args):
    result = subprocess_result(["openssl", *args], timeout=30, cwd=staging)
    if result.returncode != 0:
        detail = (result.stderr or "").strip()[-300:]
        raise RuntimeError(f"openssl {args[0]} failed ({result.returncode}): {detail}")


def generate_material(staging):
    certs = staging / "certs"
    certs.mkdir(mode=0o700)

    openssl(
        staging,
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(certs / "ca.key"),
        ],
    )
    openssl(
        staging,
        [
            "req",
            "-x509",
            "-new",
            "-key",
            str(certs / "ca.key"),
            "-sha256",
            "-days",
            "7",
            "-subj",
            "/CN=vault-siem-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            str(certs / "ca.crt"),
        ],
    )

    openssl(
        staging,
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(certs / "node.key"),
        ],
    )
    openssl(
        staging,
        [
            "req",
            "-new",
            "-key",
            str(certs / "node.key"),
            "-subj",
            f"/CN={NODE_CN}",
            "-out",
            str(certs / "node.csr"),
        ],
    )
    write_text(
        staging / "node.ext",
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        "subjectAltName=DNS:localhost,DNS:opensearch.vault-siem.svc.cluster.local,"
        "IP:127.0.0.1\n",
        0o644,
    )
    openssl(
        staging,
        [
            "x509",
            "-req",
            "-in",
            str(certs / "node.csr"),
            "-CA",
            str(certs / "ca.crt"),
            "-CAkey",
            str(certs / "ca.key"),
            "-CAcreateserial",
            "-CAserial",
            str(certs / "node.srl"),
            "-out",
            str(certs / "node.crt"),
            "-days",
            "7",
            "-sha256",
            "-extfile",
            str(staging / "node.ext"),
        ],
    )

    openssl(
        staging,
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(certs / "admin.key"),
        ],
    )
    openssl(
        staging,
        [
            "req",
            "-new",
            "-key",
            str(certs / "admin.key"),
            "-subj",
            f"/CN={ADMIN_CN}",
            "-out",
            str(certs / "admin.csr"),
        ],
    )
    write_text(
        staging / "admin.ext",
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=clientAuth\n",
        0o644,
    )
    openssl(
        staging,
        [
            "x509",
            "-req",
            "-in",
            str(certs / "admin.csr"),
            "-CA",
            str(certs / "ca.crt"),
            "-CAkey",
            str(certs / "ca.key"),
            "-CAcreateserial",
            "-CAserial",
            str(certs / "admin.srl"),
            "-out",
            str(certs / "admin.crt"),
            "-days",
            "7",
            "-sha256",
            "-extfile",
            str(staging / "admin.ext"),
        ],
    )

    # A separate untrusted CA proves the client verifies the server chain.
    openssl(
        staging,
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(certs / "wrong_ca.key"),
        ],
    )
    openssl(
        staging,
        [
            "req",
            "-x509",
            "-new",
            "-key",
            str(certs / "wrong_ca.key"),
            "-sha256",
            "-days",
            "7",
            "-subj",
            "/CN=vault-siem-untrusted-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            str(certs / "wrong_ca.crt"),
        ],
    )

    for name in ("ca.key", "node.key", "admin.key", "wrong_ca.key"):
        (certs / name).chmod(0o600)
    for name in ("ca.crt", "node.crt", "admin.crt", "wrong_ca.crt"):
        (certs / name).chmod(0o644)
    for name in ("node.csr", "admin.csr", "node.srl", "admin.srl"):
        path = certs / name
        if path.exists():
            path.chmod(0o600)

    for name in ("node.key", "admin.key"):
        first = (certs / name).read_text().splitlines()[0]
        if first != "-----BEGIN PRIVATE KEY-----":
            raise RuntimeError(f"{name} is not a PKCS8 private key")


def bcrypt_hash(username, password):
    htpasswd = shutil.which("htpasswd")
    if not htpasswd:
        raise RuntimeError("htpasswd is required")
    result = subprocess_result(
        [htpasswd, "-nBi", "-C", "12", username],
        timeout=30,
        input_text=password + "\n",
    )
    if result.returncode != 0:
        raise RuntimeError(f"htpasswd failed ({result.returncode}) for {username}")
    prefix = username + ":"
    for line in result.stdout.splitlines():
        if line.startswith(prefix):
            value = line[len(prefix):]
            if value.startswith(("$2a$", "$2b$", "$2y$")) and len(value) > 20:
                return value
    raise RuntimeError("htpasswd did not return a bcrypt hash")


def internal_users_yaml(writer_hash, analyst_hash):
    return (
        '_meta:\n'
        '  type: "internalusers"\n'
        '  config_version: 2\n'
        '\n'
        'writer:\n'
        f'  hash: {json.dumps(writer_hash)}\n'
        '  reserved: false\n'
        '  backend_roles: []\n'
        '  description: "synthetic SIEM writer"\n'
        '\n'
        'analyst:\n'
        f'  hash: {json.dumps(analyst_hash)}\n'
        '  reserved: false\n'
        '  backend_roles: []\n'
        '  description: "synthetic SIEM analyst"\n'
    )


ROLES_MAPPING_YAML = (
    '_meta:\n'
    '  type: "rolesmapping"\n'
    '  config_version: 2\n'
    '\n'
    'vault_siem_writer:\n'
    '  users:\n'
    '    - "writer"\n'
    '  backend_roles: []\n'
    '  hosts: []\n'
    '\n'
    'vault_siem_analyst:\n'
    '  users:\n'
    '    - "analyst"\n'
    '  backend_roles: []\n'
    '  hosts: []\n'
)


def make_ssl_context(ca_cert, client_cert=None, client_key=None):
    context = ssl.create_default_context(cafile=str(ca_cert))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if client_cert is not None:
        context.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    return context


def http_request(port, method, path, context, *, body=None, basic=None, timeout=10):
    connection = http.client.HTTPSConnection(
        "127.0.0.1", port, context=context, timeout=timeout
    )
    headers = {"Accept": "application/json"}
    payload = None
    if body is not None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if basic is not None:
        username, password = basic
        token = base64.b64encode(
            f"{username}:{password}".encode("utf-8")
        ).decode("ascii")
        headers["Authorization"] = "Basic " + token
    try:
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read(4 * 1024 * 1024)
        status = response.status
    finally:
        connection.close()
    data = None
    if raw:
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = None
    return status, data


def docker_command(docker, args, *, timeout=30, input_text=None):
    return subprocess_result([*docker, *args], timeout=timeout, input_text=input_text)


def run_docker(docker, args, *, timeout=30):
    result = docker_command(docker, args, timeout=timeout)
    if result.returncode != 0:
        detail = (result.stderr or "").strip()[:400]
        raise RuntimeError(
            f"docker {args[0] if args else ''} failed ({result.returncode}): {detail}"
        )
    return result.stdout.strip()


def inspect_json(docker, args):
    result = docker_command(docker, args, timeout=15)
    if result.returncode != 0:
        return None
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, list) or len(data) != 1:
        return None
    return data[0]


def create_container(docker, token, containers, name, image, create_args, image_args=()):
    args = [
        "create",
        "--name",
        name,
        "--label",
        f"{LABEL_KEY}={token}",
        *create_args,
        image,
        *image_args,
    ]
    cid = run_docker(docker, args, timeout=30)
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise RuntimeError("docker create returned an unexpected container ID")
    containers.append((cid, name))
    info = inspect_json(docker, ["inspect", cid])
    if (
        info is None
        or info.get("Id") != cid
        or info.get("Name") != "/" + name
        or (info.get("Config") or {}).get("Labels", {}).get(LABEL_KEY) != token
    ):
        raise RuntimeError("created container identity does not match")
    return cid


def start_attached(docker, cid, timeout):
    try:
        result = subprocess.run(
            [*docker, "start", "-a", cid],
            text=True,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"container start timed out after {timeout}s") from None
    info = inspect_json(docker, ["inspect", cid])
    if info is None:
        return -1
    state = info.get("State") or {}
    status = state.get("Status")
    if status == "created":
        return 1
    exit_code = int(state.get("ExitCode", -1))
    if result.returncode != 0 and exit_code == 0:
        exit_code = result.returncode
    return exit_code


def wait_for_port(docker, node_cid, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = inspect_json(docker, ["inspect", node_cid])
        if info is not None:
            state = info.get("State") or {}
            if state.get("Status") in {"exited", "dead"}:
                raise RuntimeError(
                    "OpenSearch container exited before publishing HTTPS "
                    f"(exit {state.get('ExitCode')})"
                )
            ports = (info.get("NetworkSettings") or {}).get("Ports") or {}
            bindings = ports.get("9200/tcp")
            if bindings:
                if len(bindings) != 1:
                    raise RuntimeError("unexpected OpenSearch port bindings")
                binding = bindings[0]
                if binding.get("HostIp") != "127.0.0.1":
                    raise RuntimeError("OpenSearch port is not bound to loopback")
                host_port = binding.get("HostPort") or ""
                if host_port.isdigit() and int(host_port) > 0:
                    return int(host_port)
        time.sleep(1)
    raise RuntimeError("OpenSearch HTTPS port was not published in time")


def wait_for_https(docker, node_cid, port, ca_cert, timeout=240):
    context = make_ssl_context(ca_cert)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = inspect_json(docker, ["inspect", node_cid])
        if info is not None:
            state = info.get("State") or {}
            if state.get("Status") in {"exited", "dead"}:
                raise RuntimeError(
                    "OpenSearch container exited during startup "
                    f"(exit {state.get('ExitCode')})"
                )
        try:
            status, _ = http_request(port, "GET", "/", context, timeout=5)
            if status:
                return
        except (OSError, ssl.SSLError, http.client.HTTPException):
            pass
        time.sleep(2)
    raise RuntimeError("OpenSearch HTTPS endpoint did not become ready in time")


def cleanup_resources(docker, token, containers, volumes, networks):
    errors = []

    def command(args):
        try:
            return docker_command(docker, args, timeout=30)
        except RuntimeError as exc:
            errors.append(str(exc))
            return None

    for cid, name in reversed(containers):
        try:
            info = inspect_json(docker, ["inspect", cid])
        except RuntimeError as exc:
            errors.append(str(exc))
            continue
        if info is None:
            continue
        labels = (info.get("Config") or {}).get("Labels") or {}
        if (
            info.get("Id") != cid
            or info.get("Name") != "/" + name
            or labels.get(LABEL_KEY) != token
        ):
            errors.append(f"refusing to remove unverified container {name}")
            continue
        result = command(["rm", "-f", cid])
        if result is not None and result.returncode != 0:
            try:
                check = inspect_json(docker, ["inspect", cid])
            except RuntimeError:
                check = object()
            if check is not None:
                errors.append(f"container removal failed for {name}")

    for name in reversed(volumes):
        try:
            info = inspect_json(docker, ["volume", "inspect", name])
        except RuntimeError as exc:
            errors.append(str(exc))
            continue
        if info is None:
            continue
        labels = info.get("Labels") or {}
        if info.get("Name") != name or labels.get(LABEL_KEY) != token:
            errors.append(f"refusing to remove unverified volume {name}")
            continue
        result = command(["volume", "rm", name])
        if result is not None and result.returncode != 0:
            try:
                check = inspect_json(docker, ["volume", "inspect", name])
            except RuntimeError:
                check = object()
            if check is not None:
                errors.append(f"volume removal failed for {name}")

    for nid, name in reversed(networks):
        try:
            info = inspect_json(docker, ["network", "inspect", nid])
        except RuntimeError as exc:
            errors.append(str(exc))
            continue
        if info is None:
            continue
        labels = info.get("Labels") or {}
        if (
            info.get("Id") != nid
            or info.get("Name") != name
            or labels.get(LABEL_KEY) != token
        ):
            errors.append(f"refusing to remove unverified network {name}")
            continue
        result = command(["network", "rm", nid])
        if result is not None and result.returncode != 0:
            try:
                check = inspect_json(docker, ["network", "inspect", nid])
            except RuntimeError:
                check = object()
            if check is not None:
                errors.append(f"network removal failed for {name}")

    return errors


def parse_config_sections(text):
    sections = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            sections.append((stripped[1:-1].strip(), [line]))
        elif sections:
            sections[-1][1].append(line)
    return sections


def section_values(lines):
    values = {}
    for line in lines[1:]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            values[parts[0]] = parts[1].strip()
    return values


def production_collector_pipeline():
    path = ROOT / "deployments/siem/fluent-bit.conf"
    sections = parse_config_sections(path.read_text())
    filters = []
    kubernetes_enrichment = []
    outputs = []
    for header, lines in sections:
        values = section_values(lines)
        if header == "FILTER" and values.get("Match") == "kube.*":
            if values.get("Name") == "kubernetes":
                kubernetes_enrichment.append(values)
            else:
                filters.append((values, "\n".join(lines).strip()))
        elif header == "OUTPUT" and values.get("Name") == "opensearch":
            outputs.append((values, "\n".join(lines).strip()))
    if len(outputs) != 1:
        raise RuntimeError(
            "expected exactly one production opensearch output section"
        )
    if len(kubernetes_enrichment) != 1:
        raise RuntimeError(
            "expected exactly one production kubernetes enrichment filter"
        )
    required_enrichment = {
        "Match": "kube.*",
        "Kube_Tag_Prefix": "kube.var.log.containers.",
        "Merge_Log": "On",
        "Merge_Log_Key": "log_fields",
        "Keep_Log": "On",
        "K8S-Logging.Parser": "Off",
        "K8S-Logging.Exclude": "Off",
        "Labels": "Off",
        "Annotations": "Off",
    }
    for key, expected in required_enrichment.items():
        if kubernetes_enrichment[0].get(key) != expected:
            raise RuntimeError(
                f"production kubernetes filter {key} is not the verified value"
            )
    output_values, output_block = outputs[0]
    required_output = {
        "Match": "siem.normalized",
        "Host": NODE_ALIAS,
        "Port": "9200",
        "HTTP_User": "${OPENSEARCH_USER}",
        "HTTP_Passwd": "${OPENSEARCH_PASSWORD}",
        "tls": "On",
        "tls.verify": "On",
        "tls.verify_hostname": "On",
        "tls.vhost": NODE_ALIAS,
        "tls.ca_file": COLLECTOR_CA_PATH,
        "Index": "vault-siem",
        "Logstash_Format": "On",
        "Logstash_Prefix": "vault-siem",
        "Logstash_DateFormat": "%Y.%m.%d",
        "Suppress_Type_Name": "On",
        "Generate_ID": "On",
        "Retry_Limit": "False",
    }
    for key, expected in required_output.items():
        if output_values.get(key) != expected:
            raise RuntimeError(
                f"production opensearch output {key} is not the verified value"
            )
    expected_filters = [
        ("record_modifier", {"Remove_key": "vault_siem_schema"}),
        (
            "lua",
            {
                "Script": COLLECTOR_LUA_PATH,
                "Call": "cb_normalize",
                "protected_mode": "true",
            },
        ),
        (
            "rewrite_tag",
            {"Rule": "$vault_siem_schema ^v1$ siem.normalized false"},
        ),
    ]
    if len(filters) != len(expected_filters):
        raise RuntimeError("production kube.* filter chain changed unexpectedly")
    for (values, _), (name, required) in zip(filters, expected_filters):
        if values.get("Name") != name:
            raise RuntimeError("production kube.* filter order changed")
        for key, expected in required.items():
            if values.get(key) != expected:
                raise RuntimeError(
                    f"production {name} filter {key} is not the verified value"
                )
    return [block for _, block in filters], output_block


def build_collector_config(inputs, filter_blocks, output_block):
    lines = [
        "[SERVICE]",
        "    Flush 1",
        "    Grace 1",
        "    Daemon Off",
        "    Log_Level error",
        "    HTTP_Server Off",
        "",
    ]
    for tag, record in inputs:
        if not tag or any(character.isspace() for character in tag):
            raise RuntimeError("synthetic collector tag is invalid")
        lines.extend(
            [
                "[INPUT]",
                "    Name dummy",
                f"    Tag {tag}",
                "    Dummy "
                + json.dumps(record, separators=(",", ":"), ensure_ascii=True),
                "    Samples 1",
                "",
            ]
        )
    lines.extend(filter_blocks)
    lines.append("")
    lines.append(output_block)
    return "\n".join(lines) + "\n"


def create_collector_container(
    docker,
    token,
    containers,
    name,
    network_name,
    config_dir,
    ca_dir,
    password,
):
    cid = create_container(
        docker,
        token,
        containers,
        name,
        FLUENT_BIT_IMAGE,
        [
            "--network",
            network_name,
            "--user",
            "0:0",
            "--memory",
            "128m",
            "--cpus",
            "0.5",
            "--pids-limit",
            "256",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,noexec,size=16m",
            "--mount",
            f"type=bind,source={config_dir},target=/etc/fluent-bit,readonly",
            "--mount",
            f"type=bind,source={ca_dir},"
            "target=/run/secrets/vault-siem/opensearch-ca,readonly",
            "-e",
            "OPENSEARCH_USER=writer",
            "-e",
            f"OPENSEARCH_PASSWORD={password}",
        ],
        image_args=["-c", COLLECTOR_CONFIG_PATH],
    )
    info = inspect_json(docker, ["inspect", cid])
    if info is None:
        raise RuntimeError("cannot inspect synthetic collector container")
    host_config = info.get("HostConfig") or {}
    if (
        host_config.get("PortBindings")
        or host_config.get("PublishAllPorts")
        or host_config.get("NetworkMode") != network_name
    ):
        raise RuntimeError("synthetic collector network or port policy mismatch")
    if (
        host_config.get("ReadonlyRootfs") is not True
        or host_config.get("Memory") != 128 * 1024 * 1024
        or host_config.get("NanoCpus") != 500_000_000
        or {
            str(capability).upper()
            for capability in host_config.get("CapDrop") or []
        }
        != {"ALL"}
        or host_config.get("CapAdd")
    ):
        raise RuntimeError("synthetic collector resource or capability mismatch")
    security_options = host_config.get("SecurityOpt") or []
    if not any(
        str(option).lower().startswith("no-new-privileges")
        for option in security_options
    ):
        raise RuntimeError("synthetic collector permits privilege escalation")
    return cid


def production_monitor_severity(monitor):
    if not isinstance(monitor, dict):
        raise RuntimeError("production SIEM monitor is not an object")
    inputs = monitor.get("inputs")
    if not isinstance(inputs, list) or len(inputs) != 1:
        raise RuntimeError("production SIEM monitor must have one input")
    search = inputs[0].get("search") if isinstance(inputs[0], dict) else None
    query = search.get("query") if isinstance(search, dict) else None
    if (
        not isinstance(query, dict)
        or query.get("size") != 0
        or query.get("track_total_hits") is not True
    ):
        raise RuntimeError("production SIEM monitor query shape changed")
    bool_query = (
        query.get("query", {}).get("bool")
        if isinstance(query.get("query"), dict)
        else None
    )
    filters = bool_query.get("filter") if isinstance(bool_query, dict) else None
    if not isinstance(filters, list):
        raise RuntimeError("production SIEM monitor filters are missing")
    severities = []
    for filter_clause in filters:
        term = (
            filter_clause.get("term")
            if isinstance(filter_clause, dict)
            else None
        )
        if isinstance(term, dict) and set(term) == {"severity"}:
            severities.append(term["severity"])
    if len(severities) != 1 or severities[0] not in {"WARN", "ERROR"}:
        raise RuntimeError("production SIEM monitor severity filter is invalid")
    return severities[0]


def clone_production_monitor(
    monitor,
    *,
    name,
    trigger_id,
    trigger_name,
    index,
    time_start,
    time_end,
):
    cloned = copy.deepcopy(monitor)
    cloned["name"] = name
    cloned.pop("id", None)
    search = cloned["inputs"][0]["search"]
    search["indices"] = [index]
    filters = search["query"]["query"]["bool"]["filter"]
    replaced_time = False
    for filter_clause in filters:
        if not isinstance(filter_clause, dict):
            continue
        timestamp_range = (
            (filter_clause.get("range") or {}).get("@timestamp")
            if isinstance(filter_clause.get("range"), dict)
            else None
        )
        if isinstance(timestamp_range, dict):
            timestamp_range["gte"] = time_start
            timestamp_range["lte"] = time_end
            replaced_time = True
    if not replaced_time:
        raise RuntimeError("production SIEM monitor time range is missing")
    triggers = cloned.get("triggers")
    if not isinstance(triggers, list) or len(triggers) != 1:
        raise RuntimeError("production SIEM monitor must have one trigger")
    trigger = triggers[0]["query_level_trigger"]
    trigger["id"] = trigger_id
    trigger["name"] = trigger_name
    if trigger.get("actions") != []:
        raise RuntimeError("production SIEM monitor has notification actions")
    return cloned


def assert_execute_result(
    data,
    monitor_id,
    trigger_id,
    trigger_name,
    trigger_severity,
    expected_triggered,
    label,
):
    if not isinstance(data, dict):
        raise AssertionError(f"{label}: execute response is not an object")
    for key in ("error", "errors", "error_message"):
        if data.get(key):
            raise AssertionError(f"{label}: execute response reported {key}")
    response_id = data.get("_id")
    if response_id is not None and response_id != monitor_id:
        raise AssertionError(f"{label}: execute response monitor ID mismatch")
    # OpenSearch Alerting execute returns trigger_results keyed by trigger ID,
    # and search results in input_results, not nested in each trigger.
    results = data.get("trigger_results")
    if not isinstance(results, dict) or set(results) != {trigger_id}:
        raise AssertionError(f"{label}: expected exactly one matching trigger result (response keys {sorted(data)})")
    trigger_result = results[trigger_id]
    if not isinstance(trigger_result, dict) or trigger_result.get("name") != trigger_name:
        raise AssertionError(f"{label}: trigger name mismatch")
    if trigger_result.get("triggered") is not expected_triggered:
        raise AssertionError(f"{label}: expected triggered={expected_triggered}, got {trigger_result.get('triggered')!r}")
    for key in ("error", "errors", "error_message"):
        if trigger_result.get(key):
            raise AssertionError(f"{label}: trigger result reported {key}")
    if trigger_result.get("action_results") not in (None, {}, []):
        raise AssertionError(f"{label}: trigger has external actions")
    inputs = data.get("input_results")
    if not isinstance(inputs, dict) or inputs.get("error"):
        raise AssertionError(f"{label}: invalid/error input results (response keys {sorted(data)})")
    search_results = inputs.get("results")
    if not isinstance(search_results, list) or not search_results:
        raise AssertionError(f"{label}: trigger search results are missing (input keys {sorted(inputs)})")
    total_hits = 0
    for search_result in search_results:
        if not isinstance(search_result, dict):
            raise AssertionError(f"{label}: search result is not an object")
        if search_result.get("timed_out") is True:
            raise AssertionError(f"{label}: monitor search timed out")
        for key in ("error", "errors", "error_message"):
            if search_result.get(key):
                raise AssertionError(f"{label}: search result reported {key}")
        shards = search_result.get("_shards")
        if isinstance(shards, dict) and shards.get("failed", 0) != 0:
            raise AssertionError(f"{label}: monitor search had shard failures")
        hits = search_result.get("hits")
        total = hits.get("total") if isinstance(hits, dict) else None
        total_value = total.get("value") if isinstance(total, dict) else total
        if not isinstance(total_value, int) or isinstance(total_value, bool):
            raise AssertionError(f"{label}: monitor search total is missing")
        total_hits += total_value
    if expected_triggered:
        if total_hits < 1:
            raise AssertionError(
                f"{label}: triggered execution returned no matching hits"
            )
    elif total_hits != 0:
        raise AssertionError(
            f"{label}: non-triggered execution returned matching hits"
        )


def expect_status(actual, expected, label):
    if actual != expected:
        raise AssertionError(f"{label}: expected HTTP {expected}, got {actual}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--docker-host", required=True)
    args = parser.parse_args()

    docker_host = args.docker_host
    if (
        not docker_host.startswith("unix:///")
        or any(character.isspace() for character in docker_host)
    ):
        raise RuntimeError("explicit local Unix Docker socket required")

    docker = ["docker", "--host", docker_host]
    security_result = docker_command(
        docker, ["info", "--format", "{{json .SecurityOptions}}"], timeout=20
    )
    if security_result.returncode != 0:
        raise RuntimeError("cannot query the specified Docker daemon")
    try:
        security_options = json.loads(security_result.stdout)
    except json.JSONDecodeError:
        raise RuntimeError("Docker security options are unavailable") from None
    if not isinstance(security_options, list) or not any(
        "rootless" in str(option).lower() for option in security_options
    ):
        raise RuntimeError("rootless Docker daemon required")

    image_result = docker_command(docker, ["image", "inspect", IMAGE], timeout=20)
    if image_result.returncode != 0:
        raise RuntimeError("pinned OpenSearch image is not available locally")
    fluent_bit_result = docker_command(
        docker, ["image", "inspect", FLUENT_BIT_IMAGE], timeout=20
    )
    if fluent_bit_result.returncode != 0:
        raise RuntimeError(
            "pinned Fluent Bit image is not available locally"
        )
    filter_blocks, output_block = production_collector_pipeline()

    with tempfile.TemporaryDirectory(prefix="vault-siem-opensearch-") as temp_dir:
        staging = Path(temp_dir)
        os.chmod(staging, 0o700)

        token = secrets.token_hex(8)
        node_name = f"vault-siem-node-{token}"
        container_names = {
            "setup": f"vault-siem-accept-{token}-setup",
            "node": f"vault-siem-accept-{token}-node",
            "securityadmin": f"vault-siem-accept-{token}-securityadmin",
            "collector": f"vault-siem-accept-{token}-collector",
            "collector_bad_ca": f"vault-siem-accept-{token}-collector-bad-ca",
            "collector_bad_creds": (
                f"vault-siem-accept-{token}-collector-bad-creds"
            ),
        }
        network_name = f"vault-siem-accept-{token}-net"
        config_volume = f"vault-siem-accept-{token}-config"
        data_volume = f"vault-siem-accept-{token}-data"
        client_volume = f"vault-siem-accept-{token}-client"

        writer_password = secrets.token_urlsafe(32)
        analyst_password = secrets.token_urlsafe(32)
        writer_hash = bcrypt_hash("writer", writer_password)
        analyst_hash = bcrypt_hash("analyst", analyst_password)

        generate_material(staging)
        template = (ROOT / "deployments/siem/opensearch.yml").read_text()
        node_line = "node.name: vault-siem-opensearch-lab"
        if node_line not in template:
            raise RuntimeError("OpenSearch config template is missing the node name")
        runtime_config = template.replace(
            node_line, f"node.name: {node_name}", 1
        )
        write_text(staging / "opensearch.yml", runtime_config, 0o644)

        security_config = staging / "security"
        security_config.mkdir(mode=0o700)
        write_text(
            security_config / "internal_users.yml",
            internal_users_yaml(writer_hash, analyst_hash),
            0o644,
        )
        write_text(
            security_config / "roles.yml",
            (ROOT / "deployments/siem/roles.yml").read_text(),
            0o644,
        )
        write_text(
            security_config / "roles_mapping.yml", ROLES_MAPPING_YAML, 0o644
        )

        gateway_metadata = {
            "namespace_name": "vault-chat",
            "namespace": "vault-chat",
            "labels": {"app": "gateway"},
        }
        chat_metadata = {
            "namespace_name": "vault-chat",
            "namespace": "vault-chat",
            "labels": {"app": "chat"},
        }
        collector_inputs = [
            # Synthetic WAF denial with sentinel headers/body.
            (
                "kube.var.log.containers.gateway-waf_vault-chat_gateway-"
                + "a" * 64
                + ".log",
                {
                    "kubernetes": gateway_metadata,
                    "log_fields": {
                        "msg": "waf matched request",
                        "level": "WARN",
                        "status": 403,
                        "blocked": True,
                        "request_id": WAF_REQUEST_ID,
                        "actor_id": ACTOR_ID,
                        "body": RAW_SENTINEL,
                        "headers": {
                            "Authorization": RAW_SENTINEL,
                            "X-Forwarded-For": RAW_SENTINEL,
                        },
                    },
                    "log": RAW_SENTINEL,
                },
            ),
            (
                "kube.var.log.containers.chat-rbac_vault-chat_chat-"
                + "b" * 64
                + ".log",
                {
                    "kubernetes": chat_metadata,
                    "log_fields": {
                        "msg": "room member role changed",
                        "event": "room_role_changed",
                        "level": "WARN",
                        "status": 200,
                        "request_id": RBAC_REQUEST_ID,
                        "actor_id": ACTOR_ID,
                        "body": RAW_SENTINEL,
                        "headers": {"X-Synthetic-Token": RAW_SENTINEL},
                        "error": RAW_SENTINEL,
                    },
                    "log": RAW_SENTINEL,
                },
            ),
            (
                "kube.var.log.containers.gateway-malformed_vault-chat_gateway-"
                + "c" * 64
                + ".log",
                {
                    "kubernetes": gateway_metadata,
                    "log_fields": {
                        "body": RAW_SENTINEL,
                        "headers": {"X-Synthetic": RAW_SENTINEL},
                    },
                    "log": RAW_SENTINEL,
                },
            ),
            (
                "kube.var.log.containers.unknown-pod_vault-chat_unknown-"
                + "d" * 64
                + ".log",
                {
                    "kubernetes": {
                        "namespace_name": "vault-chat",
                        "labels": {"app": "gateway"},
                    },
                    "log_fields": {
                        "msg": "http request",
                        "level": "ERROR",
                        "status": 500,
                        "request_id": UNKNOWN_REQUEST_ID,
                        "body": RAW_SENTINEL,
                    },
                    "log": RAW_SENTINEL,
                },
            ),
            (
                "kube.var.log.containers.chat-forged_vault-chat_chat-"
                + "e" * 64
                + ".log",
                {
                    "kubernetes": chat_metadata,
                    "vault_siem_schema": "v1",
                    "log_fields": {
                        "body": RAW_SENTINEL,
                        "headers": {"X-Synthetic": RAW_SENTINEL},
                    },
                    "headers": {"Authorization": RAW_SENTINEL},
                    "log": RAW_SENTINEL,
                },
            ),
        ]
        negative_config = build_collector_config(
            [
                (
                    "kube.var.log.containers.gateway-negative_vault-chat_gateway-"
                    + "f" * 64
                    + ".log",
                    {
                        "kubernetes": gateway_metadata,
                        "log_fields": {
                            "msg": "waf matched request",
                            "level": "WARN",
                            "status": 403,
                            "blocked": True,
                            "request_id": NEGATIVE_REQUEST_ID,
                            "body": RAW_SENTINEL,
                            "headers": {"Authorization": RAW_SENTINEL},
                        },
                        "log": RAW_SENTINEL,
                    },
                )
            ],
            filter_blocks,
            output_block,
        )
        collector_config_dir = staging / "collector-config"
        collector_config_dir.mkdir(mode=0o700)
        write_text(
            collector_config_dir / "fluent-bit.conf",
            build_collector_config(
                collector_inputs, filter_blocks, output_block
            ),
            0o644,
        )
        normalize_lua = (ROOT / "deployments/siem/normalize.lua").read_bytes()
        (collector_config_dir / "normalize.lua").write_bytes(normalize_lua)
        (collector_config_dir / "normalize.lua").chmod(0o644)
        collector_ca_dir = staging / "collector-ca"
        collector_ca_dir.mkdir(mode=0o700)
        shutil.copyfile(
            staging / "certs" / "ca.crt", collector_ca_dir / "ca.crt"
        )
        (collector_ca_dir / "ca.crt").chmod(0o644)
        negative_config_dir = staging / "collector-negative-config"
        negative_config_dir.mkdir(mode=0o700)
        write_text(
            negative_config_dir / "fluent-bit.conf",
            negative_config,
            0o644,
        )
        (negative_config_dir / "normalize.lua").write_bytes(normalize_lua)
        (negative_config_dir / "normalize.lua").chmod(0o644)
        wrong_ca_dir = staging / "collector-wrong-ca"
        wrong_ca_dir.mkdir(mode=0o700)
        shutil.copyfile(
            staging / "certs" / "wrong_ca.crt", wrong_ca_dir / "ca.crt"
        )
        (wrong_ca_dir / "ca.crt").chmod(0o644)

        containers = []
        volumes = []
        networks = []
        main_error = None
        node_cid = None
        try:
            network_id = run_docker(
                docker,
                [
                    "network",
                    "create",
                    # An internal-only bridge suppresses published ports in
                    # Docker. The disposable acceptance client is on the host;
                    # bind only loopback, and do not masquerade bridge egress.
                    "--driver",
                    "bridge",
                    "--opt",
                    "com.docker.network.bridge.host_binding_ipv4=127.0.0.1",
                    "--opt",
                    "com.docker.network.bridge.enable_ip_masquerade=false",
                    "--label",
                    f"{LABEL_KEY}={token}",
                    network_name,
                ],
                timeout=20,
            )
            if not re.fullmatch(r"[0-9a-f]{64}", network_id):
                raise RuntimeError("docker network create returned an unexpected ID")
            networks.append((network_id, network_name))
            network_info = inspect_json(
                docker, ["network", "inspect", network_id]
            )
            if (
                network_info is None
                or network_info.get("Id") != network_id
                or network_info.get("Name") != network_name
                or (network_info.get("Labels") or {}).get(LABEL_KEY) != token
                or network_info.get("Driver") != "bridge"
                or network_info.get("Internal") is not False
                or (network_info.get("Options") or {}).get(
                    "com.docker.network.bridge.host_binding_ipv4"
                ) != "127.0.0.1"
                or (network_info.get("Options") or {}).get(
                    "com.docker.network.bridge.enable_ip_masquerade"
                ) != "false"
            ):
                raise RuntimeError("created dedicated network identity mismatch")

            for volume in (config_volume, data_volume, client_volume):
                created = run_docker(
                    docker,
                    [
                        "volume",
                        "create",
                        "--label",
                        f"{LABEL_KEY}={token}",
                        volume,
                    ],
                    timeout=20,
                )
                if created != volume:
                    raise RuntimeError("docker volume create returned an unexpected name")
                volumes.append(volume)
                volume_info = inspect_json(
                    docker, ["volume", "inspect", volume]
                )
                if (
                    volume_info is None
                    or volume_info.get("Name") != volume
                    or (volume_info.get("Labels") or {}).get(LABEL_KEY) != token
                ):
                    raise RuntimeError("created volume identity mismatch")

            setup_script = (
                "set -euo pipefail\n"
                "rm -rf /dst-config/* /dst-config/.[!.]* "
                "/dst-client/* /dst-client/.[!.]* || true\n"
                "mkdir -p /dst-config /dst-data /dst-client\n"
                "chown -R 1000:1000 /dst-data\n"
                "chmod 0700 /dst-data\n"
                "cp -a /usr/share/opensearch/config/. /dst-config/\n"
                "rm -rf /dst-config/opensearch-security\n"
                "mkdir -p /dst-config/opensearch-security /dst-config/certs\n"
                "cp /src/opensearch.yml /dst-config/opensearch.yml\n"
                "for f in config.yml action_groups.yml tenants.yml audit.yml "
                "nodes_dn.yml allowlist.yml whitelist.yml; do\n"
                '  if [ -f "/usr/share/opensearch/config/opensearch-security/$f" ]; then\n'
                '    cp "/usr/share/opensearch/config/opensearch-security/$f" '
                '"/dst-config/opensearch-security/$f"\n'
                "  fi\n"
                "done\n"
                "cp /src/security/internal_users.yml /src/security/roles.yml "
                "/src/security/roles_mapping.yml /dst-config/opensearch-security/\n"
                "cp /src/certs/ca.crt /dst-config/certs/ca.crt\n"
                "cp /src/certs/node.crt /dst-config/certs/node.crt\n"
                "cp /src/certs/node.key /dst-config/certs/node.key\n"
                "mkdir -p /dst-client/security /dst-client/certs /dst-client/admin\n"
                "for f in config.yml action_groups.yml tenants.yml audit.yml "
                "nodes_dn.yml allowlist.yml whitelist.yml; do\n"
                '  if [ -f "/usr/share/opensearch/config/opensearch-security/$f" ]; then\n'
                '    cp "/usr/share/opensearch/config/opensearch-security/$f" '
                '"/dst-client/security/$f"\n'
                "  fi\n"
                "done\n"
                "cp /src/security/internal_users.yml /src/security/roles.yml "
                "/src/security/roles_mapping.yml /dst-client/security/\n"
                "cp /src/certs/ca.crt /dst-client/certs/ca.crt\n"
                "cp /src/certs/admin.crt /dst-client/admin/admin.crt\n"
                "cp /src/certs/admin.key /dst-client/admin/admin.key\n"
                "chown -R 1000:1000 /dst-config /dst-client\n"
                "chmod -R u=rwX,g=rX,o= /dst-config /dst-client\n"
                "chmod 0600 /dst-config/certs/node.key "
                "/dst-client/admin/admin.key\n"
                "chmod 0700 /dst-config/certs /dst-client/admin\n"
                "if [ -e /dst-config/certs/admin.key ] || "
                "[ -e /dst-config/certs/admin.crt ]; then exit 1; fi\n"
                "if [ -e /dst-client/admin/node.key ] || "
                "[ -e /dst-client/security/node.key ]; then exit 1; fi\n"
            )
            setup_cid = create_container(
                docker,
                token,
                containers,
                container_names["setup"],
                IMAGE,
                [
                    "--network",
                    "none",
                    "--user",
                    "0:0",
                    "--memory",
                    "512m",
                    "--cpus",
                    "1",
                    "--cap-drop",
                    "ALL",
                    "--cap-add",
                    "CHOWN",
                    "--cap-add",
                    "DAC_OVERRIDE",
                    "--cap-add",
                    "FOWNER",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--mount",
                    f"type=bind,source={staging},target=/src,readonly",
                    "--mount",
                    f"type=volume,source={config_volume},target=/dst-config",
                    "--mount",
                    f"type=volume,source={data_volume},target=/dst-data",
                    "--mount",
                    f"type=volume,source={client_volume},target=/dst-client",
                    "--entrypoint",
                    "/bin/bash",
                ],
                image_args=["-c", setup_script],
            )
            setup_exit = start_attached(docker, setup_cid, 60)
            if setup_exit != 0:
                raise RuntimeError(
                    f"managed volume setup failed (exit {setup_exit})"
                )

            node_cid = create_container(
                docker,
                token,
                containers,
                container_names["node"],
                IMAGE,
                [
                    "--network",
                    network_name,
                    "--network-alias",
                    NODE_ALIAS,
                    "--publish",
                    "127.0.0.1::9200",
                    "--user",
                    "1000:1000",
                    "--memory",
                    "2560m",
                    "--cpus",
                    "2",
                    "--pids-limit",
                    "4096",
                    "--ulimit",
                    "nofile=65536:65536",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--tmpfs",
                    "/tmp:rw,nosuid,nodev,exec,size=128m",
                    "-e",
                    "DISABLE_INSTALL_DEMO_CONFIG=true",
                    "-e",
                    "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g",
                    "--mount",
                    f"type=volume,source={config_volume},target=/usr/share/opensearch/config",
                    "--mount",
                    f"type=volume,source={data_volume},target=/usr/share/opensearch/data",
                ],
            )
            node_info = inspect_json(docker, ["inspect", node_cid])
            if node_info is None:
                raise RuntimeError("cannot inspect created OpenSearch container")
            port_bindings = (node_info.get("HostConfig") or {}).get(
                "PortBindings"
            ) or {}
            if set(port_bindings) != {"9200/tcp"}:
                raise RuntimeError("only OpenSearch 9200 may be published")
            bindings = port_bindings["9200/tcp"]
            if (
                len(bindings) != 1
                or bindings[0].get("HostIp") != "127.0.0.1"
                or bindings[0].get("HostPort") not in ("", None)
            ):
                raise RuntimeError(
                    "OpenSearch must publish only an ephemeral loopback 9200 port"
                )
            if (node_info.get("Config") or {}).get("User") != "1000:1000":
                raise RuntimeError("OpenSearch node must run as uid 1000")

            run_docker(docker, ["start", node_cid], timeout=30)
            port = wait_for_port(docker, node_cid)
            wait_for_https(
                docker, node_cid, port, staging / "certs" / "ca.crt"
            )

            securityadmin_cid = create_container(
                docker,
                token,
                containers,
                container_names["securityadmin"],
                IMAGE,
                [
                    "--network",
                    network_name,
                    "--user",
                    "1000:1000",
                    "--memory",
                    "512m",
                    "--cpus",
                    "1",
                    "--pids-limit",
                    "512",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--tmpfs",
                    "/tmp:rw,nosuid,nodev,exec,size=64m",
                    "--mount",
                    f"type=volume,source={client_volume},target=/client,readonly",
                    "--entrypoint",
                    "/bin/bash",
                ],
                image_args=[
                    SECURITYADMIN,
                    "-cd",
                    "/client/security",
                    "-h",
                    NODE_ALIAS,
                    # OpenSearch 3.10 securityadmin uses HTTPS/REST, not the
                    # internal transport port; retain hostname validation.
                    "-p",
                    "9200",
                    "-cacert",
                    "/client/certs/ca.crt",
                    "-cert",
                    "/client/admin/admin.crt",
                    "-key",
                    "/client/admin/admin.key",
                    "-cn",
                    "vault-siem-lab",
                ],
            )
            deadline = time.monotonic() + 180
            last_exit = None
            while time.monotonic() < deadline:
                remaining = max(1, min(60, int(deadline - time.monotonic())))
                try:
                    last_exit = start_attached(
                        docker, securityadmin_cid, remaining
                    )
                except RuntimeError:
                    last_exit = -1
                    try:
                        run_docker(
                            docker,
                            ["stop", "-t", "2", securityadmin_cid],
                            timeout=10,
                        )
                    except RuntimeError:
                        pass
                if last_exit == 0:
                    break
                time.sleep(2)
            if last_exit != 0:
                raise RuntimeError(
                    "securityadmin bootstrap failed "
                    f"(last exit {last_exit})"
                )

            ca_context = make_ssl_context(staging / "certs" / "ca.crt")
            admin_context = make_ssl_context(
                staging / "certs" / "ca.crt",
                staging / "certs" / "admin.crt",
                staging / "certs" / "admin.key",
            )
            wrong_ca_context = make_ssl_context(
                staging / "certs" / "wrong_ca.crt"
            )
            if (
                ca_context.verify_mode != ssl.CERT_REQUIRED
                or not ca_context.check_hostname
                or admin_context.verify_mode != ssl.CERT_REQUIRED
                or not admin_context.check_hostname
            ):
                raise RuntimeError("TLS verification cannot be disabled")

            def admin_call(method, path, body=None, expected=None):
                status, data = http_request(
                    port,
                    method,
                    path,
                    admin_context,
                    body=body,
                    timeout=15,
                )
                if expected is not None:
                    expect_status(status, expected, f"admin {method} {path}")
                return status, data

            admin_deadline = time.monotonic() + 90
            users = None
            while time.monotonic() < admin_deadline:
                try:
                    status, candidate = admin_call(
                        "GET", "/_plugins/_security/api/internalusers"
                    )
                except (OSError, ssl.SSLError, http.client.HTTPException):
                    status, candidate = None, None
                if status == 200 and isinstance(candidate, dict):
                    users = candidate
                    break
                time.sleep(2)
            if users is None:
                raise RuntimeError(
                    "admin certificate authentication did not become ready"
                )

            expect_status(
                http_request(
                    port, "GET", "/", ca_context, timeout=15
                )[0],
                401,
                "unauthenticated request",
            )

            try:
                http_request(
                    port, "GET", "/", wrong_ca_context, timeout=10
                )
            except ssl.SSLCertVerificationError:
                pass
            else:
                raise AssertionError("TLS accepted an untrusted CA")

            for username in ("admin", "kibanaserver", "logstash"):
                status, _ = http_request(
                    port,
                    "GET",
                    "/",
                    ca_context,
                    basic=(username, username),
                    timeout=15,
                )
                expect_status(status, 401, f"default demo user {username}")

            if set(users) != {"writer", "analyst"}:
                raise AssertionError(
                    f"unexpected internal users: {sorted(users)}"
                )

            status, plugins = admin_call(
                "GET", "/_cat/plugins?format=json", expected=200
            )
            if not isinstance(plugins, list):
                raise AssertionError("plugin listing is not a list")
            components = {
                item.get("component")
                for item in plugins
                if isinstance(item, dict)
            }
            missing = REQUIRED_PLUGINS - components
            if missing:
                raise AssertionError(
                    f"missing OpenSearch plugins: {sorted(missing)}"
                )

            policy = json.loads(
                (
                    ROOT / "deployments/siem/ism-retention-policy.json"
                ).read_text()
            )
            status, _ = admin_call(
                "PUT",
                "/_plugins/_ism/policies/vault-siem-retention",
                policy,
            )
            if status not in (200, 201):
                raise AssertionError(
                    f"retention policy create returned HTTP {status}"
                )
            _, fetched_policy = admin_call(
                "GET",
                "/_plugins/_ism/policies/vault-siem-retention",
                expected=200,
            )
            if not isinstance(fetched_policy, dict):
                raise AssertionError("retention policy response is not an object")
            stored_policy = fetched_policy.get("policy")
            if not isinstance(stored_policy, dict):
                raise AssertionError("retention policy payload is missing")
            if stored_policy.get("default_state") != "hot":
                raise AssertionError("retention policy default state mismatch")
            states = stored_policy.get("states")
            if not isinstance(states, list) or not any(
                isinstance(state, dict)
                and state.get("name") == "delete"
                and any(
                    isinstance(action, dict) and "delete" in action
                    for action in state.get("actions", [])
                )
                for state in states
            ):
                raise AssertionError("retention policy delete state is missing")

            template_body = json.loads(
                (ROOT / "deployments/siem/index-template.json").read_text()
            )
            status, _ = admin_call(
                "PUT", "/_index_template/vault-siem-template", template_body
            )
            if status not in (200, 201):
                raise AssertionError(
                    f"index template create returned HTTP {status}"
                )
            _, fetched_template = admin_call(
                "GET", "/_index_template/vault-siem-template", expected=200
            )
            if not isinstance(fetched_template, dict):
                raise AssertionError("index template response is not an object")
            templates = fetched_template.get("index_templates")
            if not isinstance(templates, list) or len(templates) != 1:
                raise AssertionError("unexpected index template listing")
            template_entry = templates[0].get("index_template")
            if not isinstance(template_entry, dict):
                raise AssertionError("index template payload is missing")
            if template_entry.get("index_patterns") != ["vault-siem-*"]:
                raise AssertionError("index template pattern mismatch")
            template_mappings = (
                (template_entry.get("template") or {}).get("mappings") or {}
            )
            if template_mappings.get("dynamic") != "strict":
                raise AssertionError("index template is not strict")
            properties = template_mappings.get("properties")
            if not isinstance(properties, dict):
                raise AssertionError("index template properties are missing")
            if {
                name: definition.get("type")
                for name, definition in properties.items()
                if isinstance(definition, dict)
            } != EXPECTED_FIELDS:
                raise AssertionError("index template field types mismatch")

            synthetic_doc = {
                "vault_siem_schema": "v1",
                "timestamp": 1798113600.125,
                "@timestamp": "2026-12-24T12:00:00.125Z",
                "severity": "INFO",
                "service": "gateway",
                "event": "http_request",
                "outcome": "SUCCESS",
                "request_id": "123e4567-e89b-42d3-a456-426614174000",
                "actor_id": "123e4567-e89b-42d3-a456-426614174001",
                "status": 200,
            }
            writer_auth = ("writer", writer_password)
            analyst_auth = ("analyst", analyst_password)

            status, _ = http_request(
                port,
                "PUT",
                "/vault-siem-smoke/_doc/1?refresh=wait_for",
                ca_context,
                body=synthetic_doc,
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 201, "writer index document")

            _, concrete_mapping = admin_call(
                "GET", "/vault-siem-smoke/_mapping", expected=200
            )
            index_mapping = (
                concrete_mapping.get("vault-siem-smoke", {}).get("mappings", {})
                if isinstance(concrete_mapping, dict)
                else {}
            )
            if index_mapping.get("dynamic") != "strict":
                raise AssertionError("index mapping is not strict")
            concrete_properties = index_mapping.get("properties")
            if not isinstance(concrete_properties, dict) or {
                name: definition.get("type")
                for name, definition in concrete_properties.items()
                if isinstance(definition, dict)
            } != EXPECTED_FIELDS:
                raise AssertionError("concrete index mapping fields mismatch")

            status, _ = http_request(
                port,
                "GET",
                "/vault-siem-smoke/_doc/1",
                ca_context,
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 403, "writer document read")

            status, _ = http_request(
                port,
                "POST",
                "/vault-siem-smoke/_search",
                ca_context,
                body={"query": {"match_all": {}}},
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 403, "writer search")

            status, _ = http_request(
                port,
                "PUT",
                "/outside-vault-siem/_doc/1",
                ca_context,
                body=synthetic_doc,
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 403, "writer outside index pattern")

            status, data = http_request(
                port,
                "GET",
                "/vault-siem-smoke/_doc/1",
                ca_context,
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 200, "analyst document read")
            if (
                not isinstance(data, dict)
                or data.get("found") is not True
                or data.get("_source") != synthetic_doc
            ):
                raise AssertionError("analyst did not read the indexed document")

            status, data = http_request(
                port,
                "POST",
                "/vault-siem-smoke/_search",
                ca_context,
                body={"query": {"match_all": {}}},
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 200, "analyst search")
            hits = data.get("hits") if isinstance(data, dict) else None
            total = hits.get("total") if isinstance(hits, dict) else None
            total_value = total.get("value") if isinstance(total, dict) else None
            if total_value != 1:
                raise AssertionError("analyst search did not find one document")

            second_doc = dict(synthetic_doc)
            second_doc["request_id"] = "123e4567-e89b-42d3-a456-426614174002"
            status, _ = http_request(
                port,
                "PUT",
                "/vault-siem-smoke/_doc/2",
                ca_context,
                body=second_doc,
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 403, "analyst document write")

            status, _ = http_request(
                port,
                "PUT",
                "/vault-siem-analyst-new/_doc/1",
                ca_context,
                body=second_doc,
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 403, "analyst index create/write")

            for username, authentication in (
                ("writer", writer_auth),
                ("analyst", analyst_auth),
            ):
                status, _ = http_request(
                    port,
                    "GET",
                    "/_plugins/_security/api/internalusers",
                    ca_context,
                    basic=authentication,
                    timeout=15,
                )
                expect_status(status, 403, f"{username} security admin API")

            status, _ = http_request(
                port, "GET", "/", ca_context, timeout=15
            )
            expect_status(status, 401, "unauthenticated request after init")

            started_utc = datetime.now(timezone.utc)
            collector_cid = create_collector_container(
                docker,
                token,
                containers,
                container_names["collector"],
                network_name,
                collector_config_dir,
                collector_ca_dir,
                writer_password,
            )
            run_docker(docker, ["start", collector_cid], timeout=30)
            collector_deadline = time.monotonic() + 60
            collector_hits = None
            while time.monotonic() < collector_deadline:
                info = inspect_json(docker, ["inspect", collector_cid])
                if info is None:
                    raise RuntimeError(
                        "synthetic collector container disappeared"
                    )
                state = info.get("State") or {}
                if state.get("Status") in {"exited", "dead"} and state.get(
                    "ExitCode"
                ) not in (0, None):
                    raise RuntimeError(
                        "synthetic Fluent Bit collector exited early "
                        f"({state.get('ExitCode')})"
                    )
                status, data = http_request(
                    port,
                    "POST",
                    "/vault-siem-*/_search",
                    ca_context,
                    body={"query": {"match_all": {}}, "size": 100},
                    basic=analyst_auth,
                    timeout=15,
                )
                if status == 200 and isinstance(data, dict):
                    hits_wrapper = data.get("hits")
                    candidate_hits = (
                        hits_wrapper.get("hits")
                        if isinstance(hits_wrapper, dict)
                        else None
                    )
                    if isinstance(candidate_hits, list):
                        date_hits = [
                            hit
                            for hit in candidate_hits
                            if isinstance(hit, dict)
                            and re.fullmatch(
                                r"vault-siem-\d{4}\.\d{2}\.\d{2}",
                                str(hit.get("_index")),
                            )
                        ]
                        date_indices = {
                            hit.get("_index") for hit in date_hits
                        }
                        if len(date_hits) > 4:
                            raise AssertionError(
                                "duplicate or unexpected collector documents "
                                f"indexed: {len(date_hits)}"
                            )
                        if len(date_hits) == 4 and len(date_indices) == 1:
                            collector_hits = date_hits
                            break
                time.sleep(1)
            if collector_hits is None:
                raise RuntimeError(
                    "Fluent Bit collector did not deliver expected records "
                    "in time"
                )
            run_docker(
                docker, ["stop", "-t", "2", collector_cid], timeout=15
            )
            finished_utc = datetime.now(timezone.utc)

            collector_indices = {
                hit.get("_index") for hit in collector_hits
            }
            if len(collector_indices) != 1:
                raise AssertionError(
                    "collector records span unexpected indices"
                )
            collector_index = next(iter(collector_indices))
            if not re.fullmatch(
                r"vault-siem-\d{4}\.\d{2}\.\d{2}", collector_index
            ):
                raise AssertionError("collector index date format mismatch")
            allowed_dates = {
                started_utc.strftime("%Y.%m.%d"),
                finished_utc.strftime("%Y.%m.%d"),
            }
            if (
                collector_index.removeprefix("vault-siem-")
                not in allowed_dates
            ):
                raise AssertionError(
                    "collector index date does not match run date"
                )

            _, collector_mapping = admin_call(
                "GET", f"/{collector_index}/_mapping", expected=200
            )
            index_entry = (
                collector_mapping.get(collector_index)
                if isinstance(collector_mapping, dict)
                else None
            )
            mapping = (
                index_entry.get("mappings")
                if isinstance(index_entry, dict)
                else None
            )
            if (
                not isinstance(mapping, dict)
                or mapping.get("dynamic") != "strict"
            ):
                raise AssertionError("collector index mapping is not strict")
            mapping_properties = mapping.get("properties")
            if not isinstance(mapping_properties, dict) or {
                name: definition.get("type")
                for name, definition in mapping_properties.items()
                if isinstance(definition, dict)
            } != EXPECTED_FIELDS:
                raise AssertionError("collector index schema mapping mismatch")

            def wildcard_search_exact(method, request_id, expected_total):
                if method == "POST":
                    status, data = http_request(
                        port,
                        "POST",
                        "/vault-siem-*/_search",
                        ca_context,
                        body={
                            "query": {
                                "term": {"request_id": request_id}
                            },
                            "size": 10,
                        },
                        basic=analyst_auth,
                        timeout=15,
                    )
                elif method == "GET":
                    encoded = urllib.parse.quote(
                        f'request_id:"{request_id}"', safe=""
                    )
                    status, data = http_request(
                        port,
                        "GET",
                        f"/vault-siem-*/_search?q={encoded}",
                        ca_context,
                        basic=analyst_auth,
                        timeout=15,
                    )
                else:
                    raise RuntimeError("unsupported search method")
                expect_status(
                    status,
                    200,
                    f"analyst {method} exact request search",
                )
                hits_wrapper = (
                    data.get("hits") if isinstance(data, dict) else None
                )
                total = (
                    hits_wrapper.get("total")
                    if isinstance(hits_wrapper, dict)
                    else None
                )
                total_value = (
                    total.get("value") if isinstance(total, dict) else total
                )
                hits = (
                    hits_wrapper.get("hits")
                    if isinstance(hits_wrapper, dict)
                    else None
                )
                if not isinstance(hits, list) or len(hits) != expected_total:
                    raise AssertionError(
                        "exact request search returned unexpected hit count"
                    )
                if total_value != expected_total:
                    raise AssertionError(
                        "exact request search total mismatch"
                    )
                for hit in hits:
                    if RAW_SENTINEL in json.dumps(
                        hit, separators=(",", ":")
                    ):
                        raise AssertionError(
                            "raw sentinel reached OpenSearch"
                        )
                return hits

            allowed_source_keys = set(EXPECTED_FIELDS)
            expected_waf_keys = {
                "vault_siem_schema",
                "timestamp",
                "@timestamp",
                "severity",
                "service",
                "event",
                "outcome",
                "request_id",
                "status",
            }
            expected_rbac_keys = expected_waf_keys | {"actor_id"}
            for method in ("POST", "GET"):
                waf_hits = wildcard_search_exact(
                    method, WAF_REQUEST_ID, 1
                )
                waf_source = waf_hits[0].get("_source")
                if (
                    not isinstance(waf_source, dict)
                    or set(waf_source) != expected_waf_keys
                ):
                    raise AssertionError(
                        "WAF denial normalized fields mismatch"
                    )
                if (
                    waf_source.get("vault_siem_schema") != "v1"
                    or waf_source.get("severity") != "WARN"
                    or waf_source.get("service") != "gateway"
                    or waf_source.get("event") != "waf_block"
                    or waf_source.get("outcome") != "DENIED"
                    or waf_source.get("status") != 403
                    or waf_source.get("request_id") != WAF_REQUEST_ID
                    or not isinstance(
                        waf_source.get("timestamp"), (int, float)
                    )
                    or isinstance(waf_source.get("timestamp"), bool)
                    or not isinstance(waf_source.get("@timestamp"), str)
                ):
                    raise AssertionError(
                        "WAF denial normalized values mismatch"
                    )
                rbac_hits = wildcard_search_exact(
                    method, RBAC_REQUEST_ID, 1
                )
                rbac_source = rbac_hits[0].get("_source")
                if (
                    not isinstance(rbac_source, dict)
                    or set(rbac_source) != expected_rbac_keys
                ):
                    raise AssertionError(
                        "RBAC change normalized fields mismatch"
                    )
                if (
                    rbac_source.get("vault_siem_schema") != "v1"
                    or rbac_source.get("severity") != "WARN"
                    or rbac_source.get("service") != "chat"
                    or rbac_source.get("event") != "room_role_changed"
                    or rbac_source.get("outcome") != "SUCCESS"
                    or rbac_source.get("status") != 200
                    or rbac_source.get("request_id") != RBAC_REQUEST_ID
                    or rbac_source.get("actor_id") != ACTOR_ID
                    or not isinstance(
                        rbac_source.get("timestamp"), (int, float)
                    )
                    or isinstance(rbac_source.get("timestamp"), bool)
                    or not isinstance(rbac_source.get("@timestamp"), str)
                ):
                    raise AssertionError(
                        "RBAC change normalized values mismatch"
                    )
                if wildcard_search_exact(
                    method, UNKNOWN_REQUEST_ID, 0
                ):
                    raise AssertionError("unknown source was indexed")

            status, data = http_request(
                port,
                "POST",
                f"/{collector_index}/_search",
                ca_context,
                body={"query": {"match_all": {}}, "size": 100},
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 200, "analyst collector index search")
            hits_wrapper = data.get("hits") if isinstance(data, dict) else None
            all_hits = (
                hits_wrapper.get("hits")
                if isinstance(hits_wrapper, dict)
                else None
            )
            total = (
                hits_wrapper.get("total")
                if isinstance(hits_wrapper, dict)
                else None
            )
            total_value = (
                total.get("value") if isinstance(total, dict) else total
            )
            if (
                not isinstance(all_hits, list)
                or len(all_hits) != 4
                or total_value != 4
            ):
                raise AssertionError(
                    "collector index document total mismatch"
                )
            if len({hit.get("_id") for hit in all_hits}) != 4:
                raise AssertionError(
                    "collector index contains duplicate document IDs"
                )
            sources = [
                hit.get("_source")
                for hit in all_hits
                if isinstance(hit, dict)
            ]
            if any(not isinstance(source, dict) for source in sources):
                raise AssertionError("collector document source is invalid")
            request_ids = [
                source.get("request_id")
                for source in sources
                if "request_id" in source
            ]
            if sorted(request_ids) != sorted(
                [WAF_REQUEST_ID, RBAC_REQUEST_ID]
            ):
                raise AssertionError(
                    "unexpected request IDs in collector index"
                )
            if RAW_SENTINEL in json.dumps(
                all_hits, separators=(",", ":")
            ):
                raise AssertionError("raw sentinel reached collector index")
            malformed_sources = [
                source
                for source in sources
                if source.get("event") == "malformed"
            ]
            if len(malformed_sources) != 2 or {
                source.get("service") for source in malformed_sources
            } != {"gateway", "chat"}:
                raise AssertionError(
                    "malformed or forged-marker normalized records mismatch"
                )
            for source in malformed_sources:
                if (
                    source.get("vault_siem_schema") != "v1"
                    or source.get("severity") != "UNKNOWN"
                    or source.get("outcome") != "UNKNOWN"
                    or not isinstance(
                        source.get("timestamp"), (int, float)
                    )
                    or isinstance(source.get("timestamp"), bool)
                    or not isinstance(source.get("@timestamp"), str)
                    or "request_id" in source
                    or "actor_id" in source
                    or not set(source) <= allowed_source_keys
                ):
                    raise AssertionError("malformed record fields mismatch")

            status, data = http_request(
                port,
                "POST",
                "/vault-siem-*/_search",
                ca_context,
                body={
                    "query": {
                        "query_string": {
                            "query": f'"{RAW_SENTINEL}"'
                        }
                    },
                    "size": 10,
                },
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 200, "analyst raw sentinel search")
            hits_wrapper = data.get("hits") if isinstance(data, dict) else None
            sentinel_hits = (
                hits_wrapper.get("hits")
                if isinstance(hits_wrapper, dict)
                else None
            )
            total = (
                hits_wrapper.get("total")
                if isinstance(hits_wrapper, dict)
                else None
            )
            sentinel_total = (
                total.get("value") if isinstance(total, dict) else total
            )
            if sentinel_total != 0 or sentinel_hits:
                raise AssertionError("raw sentinel was indexed")

            waf_doc_id = waf_hits[0].get("_id")
            if not isinstance(waf_doc_id, str) or not waf_doc_id:
                raise AssertionError("indexed WAF document ID is missing")
            encoded_waf_id = urllib.parse.quote(waf_doc_id, safe="")
            for method in ("GET", "POST"):
                status, _ = http_request(
                    port,
                    method,
                    "/vault-siem-*/_search",
                    ca_context,
                    body=(
                        {"query": {"match_all": {}}}
                        if method == "POST"
                        else None
                    ),
                    basic=writer_auth,
                    timeout=15,
                )
                expect_status(
                    status, 403, f"writer {method} collector search"
                )
            status, _ = http_request(
                port,
                "DELETE",
                f"/{collector_index}/_doc/{encoded_waf_id}",
                ca_context,
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 403, "writer collector document delete")
            status, _ = http_request(
                port,
                "PUT",
                "/outside-vault-siem/_doc/collector-outside",
                ca_context,
                body=synthetic_doc,
                basic=writer_auth,
                timeout=15,
            )
            expect_status(
                status, 403, "writer outside pattern collector write"
            )
            status, _ = http_request(
                port,
                "DELETE",
                "/outside-vault-siem/_doc/collector-outside",
                ca_context,
                basic=writer_auth,
                timeout=15,
            )
            expect_status(
                status, 403, "writer outside pattern collector delete"
            )
            status, _ = http_request(
                port,
                "PUT",
                f"/{collector_index}/_doc/analyst-collector-write",
                ca_context,
                body=synthetic_doc,
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 403, "analyst collector write")
            status, _ = http_request(
                port,
                "DELETE",
                f"/{collector_index}/_doc/{encoded_waf_id}",
                ca_context,
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 403, "analyst collector delete")
            for method in ("POST", "GET"):
                if not wildcard_search_exact(method, WAF_REQUEST_ID, 1):
                    raise AssertionError(
                        "WAF document disappeared after denied mutations"
                    )

            alert_now = datetime.now(timezone.utc)
            alert_time_text = alert_now.isoformat(
                timespec="milliseconds"
            ).replace("+00:00", "Z")
            alert_time_start = (alert_now - timedelta(hours=1)).isoformat(
                timespec="milliseconds"
            ).replace("+00:00", "Z")
            alert_time_end = (alert_now + timedelta(hours=1)).isoformat(
                timespec="milliseconds"
            ).replace("+00:00", "Z")
            alert_timestamp = alert_now.timestamp()

            def alert_document(request_id, severity, status_code, outcome):
                return {
                    "vault_siem_schema": "v1",
                    "timestamp": alert_timestamp,
                    "@timestamp": alert_time_text,
                    "severity": severity,
                    "service": "gateway",
                    "event": "http_request",
                    "outcome": outcome,
                    "request_id": request_id,
                    "actor_id": ACTOR_ID,
                    "status": status_code,
                }

            status, _ = http_request(
                port,
                "PUT",
                f"/{ALERT_INDEX}/_doc/alert-info?refresh=wait_for",
                ca_context,
                body=alert_document(
                    ALERT_INFO_REQUEST_ID, "INFO", 200, "SUCCESS"
                ),
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 201, "writer alerting INFO fixture")

            monitor_definitions = json.loads(
                (ROOT / "deployments/siem/alert-monitors.json").read_text()
            )
            if (
                not isinstance(monitor_definitions, list)
                or len(monitor_definitions) != 2
            ):
                raise AssertionError(
                    "expected two production SIEM alert monitor definitions"
                )
            warn_trigger_id = str(uuid.uuid4())
            error_trigger_id = str(uuid.uuid4())
            monitor_specs = [
                {
                    "label": "warning",
                    "severity": "WARN",
                    "name": f"vault-siem-warning-{token}",
                    "trigger_id": warn_trigger_id,
                    "trigger_name": (
                        f"vault-siem-warning-trigger-{token}"
                    ),
                    "trigger_severity": "2",
                },
                {
                    "label": "error",
                    "severity": "ERROR",
                    "name": f"vault-siem-error-{token}",
                    "trigger_id": error_trigger_id,
                    "trigger_name": f"vault-siem-error-trigger-{token}",
                    "trigger_severity": "1",
                },
            ]
            for spec in monitor_specs:
                matching = [
                    monitor
                    for monitor in monitor_definitions
                    if production_monitor_severity(monitor)
                    == spec["severity"]
                ]
                if len(matching) != 1:
                    raise AssertionError(
                        f"expected one production {spec['label']} monitor"
                    )
                production_monitor = matching[0]
                if (
                    production_monitor.get("monitor_type")
                    != "query_level_monitor"
                    or production_monitor.get("enabled") is not True
                    or (
                        (
                            production_monitor.get("schedule") or {}
                        ).get("period")
                        or {}
                    ).get("interval")
                    != 1
                    or (
                        (
                            production_monitor.get("schedule") or {}
                        ).get("period")
                        or {}
                    ).get("unit")
                    != "MINUTES"
                ):
                    raise AssertionError(
                        f"production {spec['label']} monitor schedule or "
                        "type mismatch"
                    )
                triggers = production_monitor.get("triggers")
                if (
                    not isinstance(triggers, list)
                    or len(triggers) != 1
                    or not isinstance(triggers[0], dict)
                    or not isinstance(
                        triggers[0].get("query_level_trigger"), dict
                    )
                    or triggers[0]["query_level_trigger"].get("severity")
                    != spec["trigger_severity"]
                ):
                    raise AssertionError(
                        f"production {spec['label']} monitor trigger "
                        "severity mismatch"
                    )
                spec["payload"] = clone_production_monitor(
                    production_monitor,
                    name=spec["name"],
                    trigger_id=spec["trigger_id"],
                    trigger_name=spec["trigger_name"],
                    index=ALERT_INDEX,
                    time_start=alert_time_start,
                    time_end=alert_time_end,
                )
                status, data = admin_call(
                    "POST",
                    "/_plugins/_alerting/monitors",
                    spec["payload"],
                )
                if status not in (200, 201) or not isinstance(data, dict):
                    raise AssertionError(
                        f"{spec['label']} monitor create returned HTTP {status}"
                    )
                monitor_id = data.get("_id")
                if not isinstance(monitor_id, str) or not monitor_id:
                    raise AssertionError(
                        f"{spec['label']} monitor create did not return an ID"
                    )
                spec["monitor_id"] = monitor_id
            if len({spec["monitor_id"] for spec in monitor_specs}) != 2:
                raise AssertionError(
                    "alerting monitors did not receive distinct IDs"
                )
            if len(
                {spec["trigger_name"] for spec in monitor_specs}
            ) != 2 or len(
                {spec["trigger_severity"] for spec in monitor_specs}
            ) != 2:
                raise AssertionError("alerting triggers are not distinct")

            def execute_alert_monitor(spec, expected_triggered, label):
                quoted_id = urllib.parse.quote(spec["monitor_id"], safe="")
                status, data = admin_call(
                    "POST",
                    f"/_plugins/_alerting/monitors/{quoted_id}/_execute"
                    "?dryrun=false",
                )
                if status not in (200, 201):
                    raise AssertionError(f"{label}: returned HTTP {status}")
                assert_execute_result(
                    data,
                    spec["monitor_id"],
                    spec["trigger_id"],
                    spec["trigger_name"],
                    spec["trigger_severity"],
                    expected_triggered,
                    label,
                )
                return data

            def monitor_alerts(monitor_id, *, analyst=False, label):
                quoted_id = urllib.parse.quote(monitor_id, safe="")
                path = (
                    "/_plugins/_alerting/monitors/alerts"
                    f"?monitorId={quoted_id}"
                )
                if analyst:
                    status, data = http_request(
                        port,
                        "GET",
                        path,
                        ca_context,
                        basic=analyst_auth,
                        timeout=15,
                    )
                    expect_status(status, 200, label)
                else:
                    status, data = admin_call("GET", path)
                    if status != 200:
                        raise AssertionError(f"{label}: HTTP {status}")
                alerts = (
                    data.get("alerts") if isinstance(data, dict) else None
                )
                if not isinstance(alerts, list):
                    raise AssertionError(f"{label}: invalid alerts response")
                return alerts

            def active_alert_candidates(alerts, spec):
                return [
                    alert
                    for alert in alerts
                    if isinstance(alert, dict)
                    and alert.get("monitor_id") == spec["monitor_id"]
                    and alert.get("trigger_id") == spec["trigger_id"]
                    and alert.get("trigger_name") == spec["trigger_name"]
                    and alert.get("state") == "ACTIVE"
                ]

            def validate_active_alert(candidates, spec, label):
                if not candidates:
                    raise AssertionError(f"{label}: no ACTIVE alert found")
                for alert in candidates:
                    if str(alert.get("severity")) != spec["trigger_severity"]:
                        raise AssertionError(f"{label}: alert severity mismatch")
                    if alert.get("error_message") not in (None, ""):
                        raise AssertionError(
                            f"{label}: ACTIVE alert contains an error"
                        )
                    alert_id = alert.get("id")
                    if not isinstance(alert_id, str) or not alert_id:
                        raise AssertionError(f"{label}: alert ID is missing")
                return candidates[0]

            def wait_active_alert(spec, label, timeout=45):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    alerts = monitor_alerts(
                        spec["monitor_id"], label=f"{label} poll"
                    )
                    candidates = active_alert_candidates(alerts, spec)
                    if candidates:
                        return validate_active_alert(
                            candidates, spec, label
                        )
                    time.sleep(1)
                raise RuntimeError(
                    f"{label}: ACTIVE alert did not persist in time"
                )

            warn_spec, error_spec = monitor_specs
            for spec in monitor_specs:
                execute_alert_monitor(
                    spec,
                    False,
                    f"initial no-match {spec['label']} monitor execution",
                )
                if monitor_alerts(
                    spec["monitor_id"],
                    label=f"initial no-match {spec['label']} alerts",
                ):
                    raise AssertionError(
                        f"initial no-match {spec['label']} monitor "
                        "persisted an alert"
                    )

            status, _ = http_request(
                port,
                "PUT",
                f"/{ALERT_INDEX}/_doc/alert-warn?refresh=wait_for",
                ca_context,
                body=alert_document(
                    ALERT_WARN_REQUEST_ID, "WARN", 403, "DENIED"
                ),
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 201, "writer alerting WARN fixture")
            execute_alert_monitor(
                warn_spec, True, "warning monitor positive execution"
            )
            warn_alert = wait_active_alert(warn_spec, "warning monitor")
            if monitor_alerts(
                error_spec["monitor_id"],
                label="error monitor pre-positive alerts",
            ):
                raise AssertionError(
                    "error monitor matched only a warning fixture"
                )

            status, _ = http_request(
                port,
                "PUT",
                f"/{ALERT_INDEX}/_doc/alert-error?refresh=wait_for",
                ca_context,
                body=alert_document(
                    ALERT_ERROR_REQUEST_ID, "ERROR", 500, "ERROR"
                ),
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 201, "writer alerting ERROR fixture")
            execute_alert_monitor(
                error_spec, True, "error monitor positive execution"
            )
            error_alert = wait_active_alert(error_spec, "error monitor")

            if warn_alert.get("id") == error_alert.get("id"):
                raise AssertionError("separate monitors share an alert ID")
            if warn_alert.get("monitor_id") == error_alert.get(
                "monitor_id"
            ):
                raise AssertionError(
                    "separate monitors share a monitor ID"
                )
            if str(warn_alert.get("severity")) == str(
                error_alert.get("severity")
            ):
                raise AssertionError(
                    "separate monitors share an alert severity"
                )
            warn_alerts = monitor_alerts(
                warn_spec["monitor_id"], label="warning alerts final"
            )
            validate_active_alert(
                active_alert_candidates(warn_alerts, warn_spec),
                warn_spec,
                "warning monitor final",
            )

            for spec, expected_alert in (
                (warn_spec, warn_alert),
                (error_spec, error_alert),
            ):
                analyst_alerts = monitor_alerts(
                    spec["monitor_id"],
                    analyst=True,
                    label=f"analyst read {spec['label']} alerts",
                )
                analyst_alert = validate_active_alert(
                    active_alert_candidates(analyst_alerts, spec),
                    spec,
                    f"analyst read {spec['label']} alerts",
                )
                if analyst_alert.get("id") != expected_alert.get("id"):
                    raise AssertionError(
                        f"analyst {spec['label']} alert ID mismatch"
                    )

            status, _ = http_request(
                port,
                "POST",
                "/_plugins/_alerting/monitors",
                ca_context,
                body=warn_spec["payload"],
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 403, "writer monitor create")
            status, _ = http_request(
                port,
                "GET",
                "/_plugins/_alerting/monitors/alerts?monitorId="
                + urllib.parse.quote(warn_spec["monitor_id"], safe=""),
                ca_context,
                basic=writer_auth,
                timeout=15,
            )
            expect_status(status, 403, "writer alerts read")
            status, _ = http_request(
                port,
                "POST",
                "/_plugins/_alerting/monitors",
                ca_context,
                body=error_spec["payload"],
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 403, "analyst monitor create")
            status, _ = http_request(
                port,
                "POST",
                "/_plugins/_alerting/monitors/"
                + urllib.parse.quote(warn_spec["monitor_id"], safe="")
                + "/_execute?dryrun=false",
                ca_context,
                basic=analyst_auth,
                timeout=15,
            )
            expect_status(status, 403, "analyst monitor execute")

            wrong_password = secrets.token_urlsafe(32)
            bad_ca_cid = create_collector_container(
                docker,
                token,
                containers,
                container_names["collector_bad_ca"],
                network_name,
                negative_config_dir,
                wrong_ca_dir,
                writer_password,
            )
            bad_creds_cid = create_collector_container(
                docker,
                token,
                containers,
                container_names["collector_bad_creds"],
                network_name,
                negative_config_dir,
                collector_ca_dir,
                wrong_password,
            )

            def check_rejected_collector(cid, label):
                run_docker(docker, ["start", cid], timeout=30)
                deadline = time.monotonic() + 15
                observed_rejection = False
                guarded_values = {
                    RAW_SENTINEL,
                    writer_password,
                    analyst_password,
                    wrong_password,
                }
                while time.monotonic() < deadline:
                    info = inspect_json(docker, ["inspect", cid])
                    if info is None:
                        raise RuntimeError(
                            f"{label} collector disappeared"
                        )
                    state = info.get("State") or {}
                    if state.get("Status") in {"exited", "dead"} and state.get(
                        "ExitCode"
                    ) not in (0, None):
                        raise RuntimeError(
                            f"{label} collector exited early "
                            f"({state.get('ExitCode')})"
                        )
                    logs_result = docker_command(
                        docker, ["logs", "--tail", "40", cid], timeout=10
                    )
                    if logs_result.returncode == 0:
                        logs_text = (logs_result.stdout or "") + (
                            logs_result.stderr or ""
                        )
                        if any(
                            value in logs_text
                            for value in guarded_values
                        ):
                            raise AssertionError(
                                f"{label} collector logged sensitive "
                                "synthetic data"
                            )
                        lowered = logs_text.lower()
                        if (
                            "error" in lowered
                            or "certificate" in lowered
                            or "401" in lowered
                            or "403" in lowered
                        ):
                            observed_rejection = True
                            break
                    time.sleep(1)
                if not observed_rejection:
                    raise RuntimeError(
                        f"{label} collector did not show bounded rejection"
                    )
                time.sleep(1)
                run_docker(docker, ["stop", "-t", "2", cid], timeout=15)
                for method in ("POST", "GET"):
                    if wildcard_search_exact(
                        method, NEGATIVE_REQUEST_ID, 0
                    ):
                        raise AssertionError(
                            f"{label} indexed rejected record"
                        )

            check_rejected_collector(bad_ca_cid, "wrong-CA")
            check_rejected_collector(bad_creds_cid, "wrong-credential")
        except BaseException as exc:
            main_error = exc
            # Diagnostic details only from our owned synthetic node. Never
            # print credentials, certificates or arbitrary unfiltered logs.
            if node_cid and any(cid == node_cid for cid, _ in containers):
                result = docker_command(docker, ["logs", "--tail", "80", node_cid], timeout=15)
                for line in (result.stdout + result.stderr).splitlines():
                    if not re.search(r"(?i)error|exception|denied|fatal|failed|not found|permission",line):
                        continue
                    if re.search(r"(?i)private key|password|authorization|BEGIN |END ",line):
                        continue
                    if RAW_SENTINEL in line:
                        continue
                    print(line.replace(writer_password,"[redacted]").replace(analyst_password,"[redacted]")[:600],flush=True)
        finally:
            cleanup_errors = cleanup_resources(
                docker, token, containers, volumes, networks
            )

        if cleanup_errors:
            detail = "; ".join(cleanup_errors)
            if main_error is not None:
                raise RuntimeError(
                    f"acceptance failed ({type(main_error).__name__}: "
                    f"{main_error}); cleanup failed: {detail}"
                ) from main_error
            raise RuntimeError(f"cleanup failed: {detail}")
        if main_error is not None:
            raise main_error

    print(
        "PASS: isolated OpenSearch TLS/RBAC startup, plugins, strict template, "
        "retention policy, writer/analyst indexing, live Fluent Bit "
        "collector routing/rejection and Alerting monitor/alert checks passed"
    )


if __name__ == "__main__":
    main()
