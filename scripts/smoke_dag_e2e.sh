#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"
exec python3 - <<'PY'
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

root = Path.cwd()

with tempfile.TemporaryDirectory(prefix="blockdawg-smoke-") as tmp:
    db = str(Path(tmp) / "trace.sqlite")
    packet_path = Path(tmp) / "packet.json"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = os.environ.copy()
    env.pop("BLOCKDAWG_ADMIN_TOKEN", None)
    env.update(
        BLOCKDAWG_LOCAL_TRACE="1",
        BLOCKDAWG_TRACE_DB=db,
        BLOCKDAWG_OBSERVATORY_DB=str(Path(tmp) / "observatory.sqlite"),
    )
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port), "--no-proxy-headers"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}/api/v2/observatory/trace"

    def request(path, payload=None, headers=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(
            base + path,
            data=data,
            headers={"Content-Type": "application/json", **(headers or {})},
            method="GET" if payload is None else "POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    try:
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("backend exited before becoming ready")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1):
                    break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        else:
            raise RuntimeError("backend did not become ready")

        status, _ = request("/presets", headers={"Host": "outside.example"})
        if status != 503:
            raise RuntimeError(f"trace auth did not fail closed (got HTTP {status})")
        status, body = request("/jobs", {
            "mode": "preset", "preset_id": "bridge", "chain_id": 1,
            "max_hops": 2, "max_budget": 50,
        })
        if status != 202:
            raise RuntimeError(f"could not start bridge preset: HTTP {status}: {body!r}")
        job_id = json.loads(body)["job_id"]
        for _ in range(100):
            status, body = request(f"/jobs/{job_id}")
            job = json.loads(body)
            if job["status"] in ("completed", "failed"):
                break
            time.sleep(0.1)
        if job["status"] != "completed":
            raise RuntimeError(f"bridge preset did not complete: {job.get('error')}")
        dag = job["dag"]
        node = next((n for n in dag["nodes"] if n["chain_id"] == 42161 and n["expandable"]), None)
        if node is None:
            raise RuntimeError("bridge preset has no expandable Arbitrum node")
        status, body = request(f"/jobs/{job_id}/expand", {
            "node_id": node["node_id"], "additional_hops": 2,
            "correlate_bridges": True, "budget": 50,
        })
        if status != 200:
            raise RuntimeError(f"Arbitrum expansion failed: HTTP {status}: {body!r}")
        expanded = json.loads(body)
        if len(expanded["edges"]) <= len(dag["edges"]):
            raise RuntimeError("expansion did not add any evidence")
        if not any(n["chain_id"] == 42161 for n in expanded["nodes"]):
            raise RuntimeError("expanded DAG lost the Arbitrum node")
        status, body = request(f"/jobs/{job_id}/freeze-packet?format=json", {})
        if status != 200:
            raise RuntimeError(f"packet export failed: HTTP {status}: {body!r}")
        packet_path.write_bytes(body)
        dag_path = Path(tmp) / "dag.json"
        dag_path.write_text(json.dumps(expanded), encoding="utf-8")
        packet = json.loads(body)
        if not packet.get("exchange_requests"):
            raise RuntimeError("exported packet contains no exchange request evidence")
        subprocess.run(
            [sys.executable, "-B", "-S", "-m", "tracer.verify_freeze_packet", "--packet", str(packet_path), "--dag", str(dag_path)],
            cwd=root,
            env=env,
            check=True,
        )
        print("Smoke OK: local auth, bridge preset, Arbitrum expansion, packet export and CLI verification")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
PY
