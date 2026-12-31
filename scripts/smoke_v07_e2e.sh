#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"
exec python3 -B -S - <<'PY'
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

base = os.environ.get("BASE_URL", "http://127.0.0.1:3000").rstrip("/")
scan = base + "/api/v2/observatory/scan"
trace = base + "/api/v2/observatory/trace"

def request(url, payload=None, method=None, timeout=12):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data is not None else "GET"),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} {url}: {exc.read()[:500]!r}") from exc

def get_json(url):
    return json.loads(request(url)[1])

with tempfile.TemporaryDirectory(prefix="blockdawg-v07-smoke-") as tmp:
    tmp = Path(tmp)
    # Run every evidence-only scan preset and verify canonical report bytes and pin.
    presets = get_json(scan + "/presets")["presets"]
    expected_presets = {"bridge", "destination", "loop_router", "commingling"}
    if {p.get("id") for p in presets} != expected_presets:
        raise RuntimeError("scan preset set differs from the shipped four presets")
    for preset in presets:
        _, body = request(scan + "/jobs", {"mode": "preset", "preset_id": preset["id"]})
        jid = json.loads(body)["job_id"]
        job = get_json(scan + "/jobs/" + jid)
        if job.get("status") != "completed":
            raise RuntimeError(f"scan job did not complete: {preset['id']}")
        report_path = tmp / (preset["id"] + ".json")
        report_path.write_bytes(request(scan + f"/jobs/{jid}/export?format=json")[1])
        subprocess.run([sys.executable, "-B", "-S", "-m", "scanner.verify_audit_report",
                        "--report", str(report_path)], check=True)
        sarif = json.loads(request(scan + f"/jobs/{jid}/export?format=sarif")[1])
        if sarif.get("version") != "2.1.0":
            raise RuntimeError(f"invalid SARIF export for {preset['id']}")
        if sarif.get("runs", [{}])[0].get("properties", {}).get("report_sha256") != job["report"]["content_sha256"]:
            raise RuntimeError(f"SARIF report pin mismatch for {preset['id']}")

    # Five normalized transfer history cases: exact pins, deterministic replay and conservation.
    card = get_json(trace + "/field-scorecard")
    if card.get("schema_version") != "field-scorecard/1" or len(card.get("cases", [])) != 5:
        raise RuntimeError("field scorecard must contain exactly five cases")
    pin = card.get("content_sha256")
    unsigned = {k: v for k, v in card.items() if k != "content_sha256"}
    import hashlib
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    if not isinstance(pin, str) or hashlib.sha256(canonical).hexdigest() != pin:
        raise RuntimeError("field scorecard content pin mismatch")
    from tracer.field_replay import scorecard
    if card != scorecard():
        raise RuntimeError("field scorecard differs from local deterministic replay")
    for case in card["cases"]:
        if not all(case.get(k) is True for k in ("fifo_conserved", "haircut_conserved", "reproducible")):
            raise RuntimeError(f"scorecard case failed conservation/replay: {case.get('id')}")
        for field in ("tape_sha256", "dag_sha256", "packet_sha256"):
            value = case.get(field)
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise RuntimeError(f"invalid {field} pin for {case.get('id')}")

    # Bridge preset, activate and stop a watch, then verify the exported packet offline.
    _, body = request(trace + "/jobs", {"mode": "preset", "preset_id": "bridge",
                                       "chain_id": 1, "max_hops": 12, "max_budget": 30})
    jid = json.loads(body)["job_id"]
    for _ in range(60):
        job = get_json(trace + "/jobs/" + jid)
        if job["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.5)
    if job["status"] != "completed" or not job.get("dag"):
        raise RuntimeError(f"bridge trace failed: {job.get('error')}")
    active = get_json(trace + f"/jobs/{jid}/watch")
    if not active.get("active"):
        request(trace + f"/jobs/{jid}/watch", {}, method="POST")
    else:
        request(trace + f"/jobs/{jid}/watch", {"node_ids": active["node_ids"]}, method="POST")
    if not get_json(trace + f"/jobs/{jid}/watch").get("active"):
        raise RuntimeError("trace watch did not activate")
    request(trace + f"/jobs/{jid}/watch", method="DELETE")
    if get_json(trace + f"/jobs/{jid}/watch").get("active"):
        raise RuntimeError("trace watch did not stop")
    dag_path, packet_path = tmp / "dag.json", tmp / "packet.json"
    dag_path.write_bytes(json.dumps(job["dag"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
    packet_path.write_bytes(request(trace + f"/jobs/{jid}/freeze-packet", {})[1])
    subprocess.run([sys.executable, "-B", "-S", "-m", "tracer.verify_freeze_packet",
                    "--packet", str(packet_path), "--dag", str(dag_path)], check=True)
print("v0.7 smoke OK: scan JSON/SARIF, five pinned synthetic cases, trace watch and freeze packet")
PY
