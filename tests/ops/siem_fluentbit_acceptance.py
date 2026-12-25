#!/usr/bin/env python3
"""Synthetic, no-network Fluent Bit acceptance of the SIEM routing boundary."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "fluent/fluent-bit:4.2.2@sha256:7d727245767ae632eb296c2ff4d206bf2e205b5f244c1f37b8fdd61f9fb33985"
TAG = "kube.var.log.containers.gateway-pod_vault-chat_gateway-" + "a" * 64 + ".log"
POSTGRES = "kube.var.log.containers.chat-postgres-0_vault-chat_postgres-" + "b" * 64 + ".log"
UNKNOWN = TAG.replace("gateway-pod", "evil-pod").replace("_gateway-", "_evil-")
SENTINEL = "SYNTHETIC_SECRET_MUST_NOT_LEAK_77"


def run(host, inputs, script):
    docker = ["docker", "--host", host]
    opts = json.loads(subprocess.check_output(docker + ["info", "--format", "{{json .SecurityOptions}}"], text=True, timeout=30))
    assert any("rootless" in opt for opt in opts), "requires isolated rootless daemon"
    with tempfile.TemporaryDirectory(prefix="vault-siem-acceptance-") as dirname:
        directory = Path(dirname)
        os.chmod(directory, 0o755)
        config = "[SERVICE]\n    Flush 1\n    Grace 1\n    Log_Level error\n"
        for tag, record in inputs:
            config += f"\n[INPUT]\n    Name dummy\n    Tag {tag}\n    Dummy {json.dumps(record, separators=(',', ':'))}\n    Samples 1\n"
        config += """
[FILTER]
    Name record_modifier
    Match kube.*
    Remove_key vault_siem_schema
[FILTER]
    Name lua
    Match kube.*
    Script /lab/normalize.lua
    Call cb_normalize
    protected_mode true
[FILTER]
    Name rewrite_tag
    Match kube.*
    Rule $vault_siem_schema ^v1$ siem.normalized false
    Emitter_Name siem_emitter
    Emitter_Storage.type memory
[OUTPUT]
    Name stdout
    Match siem.normalized
    Format json_lines
"""
        (directory / "fluent-bit.conf").write_text(config)
        (directory / "normalize.lua").write_text(script)
        name = "vault-siem-accept-" + secrets.token_hex(6)
        proc = subprocess.Popen(docker + ["run", "--rm", "--name", name, "--network", "none", "--memory", "128m", "--cpus", ".5", "--read-only", "--tmpfs", "/tmp:size=8m", "--mount", f"type=bind,src={directory},dst=/lab,readonly", IMAGE, "-c", "/lab/fluent-bit.conf"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            stdout, stderr = proc.communicate(timeout=9)
        except subprocess.TimeoutExpired:
            # Exact generated name only; no other container can be stopped.
            subprocess.run(docker + ["stop", "--time", "1", name], check=False, capture_output=True, timeout=10)
            stdout, stderr = proc.communicate(timeout=15)
        if proc.returncode not in (0, 143):
            raise RuntimeError(f"Fluent Bit exited {proc.returncode}: {stderr[-1000:]}")
        assert SENTINEL not in stdout and SENTINEL not in stderr, "raw sentinel leaked"
        rows = [json.loads(line) for line in stdout.splitlines() if line.startswith("{")]
        return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--docker-host", required=True)
    args = parser.parse_args()
    assert args.docker_host.startswith("unix:///"), "local Unix socket required"
    meta = {"namespace_name": "vault-chat", "labels": {"app": "gateway"}}
    valid = {"kubernetes": meta, "log_fields": {"msg": "http request", "status": 503, "level": "ERROR", "error": SENTINEL, "vault_siem_schema": SENTINEL}, "log": SENTINEL}
    forged = {"kubernetes": meta, "vault_siem_schema": "v1", "log": SENTINEL}
    unknown = {"vault_siem_schema": "v1", "log_fields": {"msg": SENTINEL}}
    raw_pg = {"kubernetes": {"namespace_name": "vault-chat", "labels": {"app": "chat-postgres"}}, "log": "2026-12-24 12:00:00.000 UTC [42] WARNING: " + SENTINEL}
    acl_denial = {"kubernetes": meta, "log_fields": {"msg": "IP ACL deny", "status": 403, "level": "WARN", "request_id": "123e4567-e89b-42d3-a456-426614174000", "remote_ip": SENTINEL, "headers": {"X-Forwarded-For": SENTINEL}}}
    rows = run(args.docker_host, [(TAG, valid), (TAG, forged), (UNKNOWN, unknown), (POSTGRES, raw_pg), (TAG, acl_denial)], (ROOT / "deployments/siem/normalize.lua").read_text())
    assert len(rows) == 4, f"expected exactly 4 normalized records, received {len(rows)}"
    assert all(r.get("vault_siem_schema") == "v1" and r.get("service") in {"gateway", "chat-postgres"} and set(r) <= {"date", "timestamp", "severity", "service", "event", "outcome", "status", "request_id", "actor_id", "vault_siem_schema"} for r in rows)
    assert any(r.get("event") == "http_request" and r.get("status") == 503 and r.get("outcome") == "ERROR" for r in rows)
    assert any(r.get("event") == "malformed" and r.get("severity") == "UNKNOWN" for r in rows)
    assert any(r.get("service") == "chat-postgres" and r.get("event") == "database" and r.get("severity") == "WARN" for r in rows)
    assert any(r.get("event") == "ip_acl_denied" and r.get("status") == 403 and r.get("outcome") == "DENIED" and r.get("severity") == "WARN" for r in rows)
    rows = run(args.docker_host, [(TAG, forged)], "function cb_normalize(tag, timestamp, record) error('synthetic callback failure') end")
    assert rows == [], "callback failure forwarded an unsanitized record"
    print("PASS: real Fluent Bit normalization, unknown-source drop, forged marker, callback failure fail-closed")


if __name__ == "__main__":
    main()
