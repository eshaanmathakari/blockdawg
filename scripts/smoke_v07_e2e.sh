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

    health = get_json(trace + "/providers/health")
    providers = health.get("providers", [])
    chains = {1, 42161, 8453, 137, 56}
    if health.get("schema_version") != "provider-health/1":
        raise RuntimeError("unknown health schema")
    keyless = {(p["chain_id"], p["kind"]) for p in providers if p["mode"] == "keyless"}
    if not {(c, k) for c in chains for k in ("rpc", "indexer")} <= keyless:
        raise RuntimeError("missing keyless chain provider")
    for p in providers:
        if (not p["provider"] or p["mode"] not in ("keyless", "keyed")
                or p["state"] not in ("closed", "open", "half_open")
                or any(type(p[k]) is not int or p[k] < 0 for k in ("backoff_ms", "requests", "errors"))):
            raise RuntimeError("invalid provider telemetry")

    # Verify both collections independently, preserving the v0.7 cases alias.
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
    if card["cases"] != card["synthetic_scenarios"]:
        raise RuntimeError("legacy cases must only include synthetic scenarios")
    for name, size, provenance in (
        ("historical_verified_tapes", 4, "historical_verified"),
        ("synthetic_scenarios", 5, "synthetic_fixture"),
    ):
        group = card[name]
        if len(group) != size or any(x["provenance_class"] != provenance for x in group):
            raise RuntimeError(f"invalid {name} membership")
        raw = json.dumps(group, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        if hashlib.sha256(raw).hexdigest() != card[name + "_sha256"]:
            raise RuntimeError(f"{name} pin mismatch")
        print(name, card[name + "_sha256"])
    print("field-scorecard/1", pin)
    for case in card["cases"] + card["historical_verified_tapes"]:
        if not all(case.get(k) is True for k in ("fifo_conserved", "haircut_conserved", "reproducible")):
            raise RuntimeError(f"scorecard case failed conservation/replay: {case.get('id')}")
        for field in ("tape_sha256", "dag_sha256", "packet_sha256"):
            value = case.get(field)
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise RuntimeError(f"invalid {field} pin for {case.get('id')}")

    # Recreate the public two-swap trace through the API, then verify offline.
    case = next(t for t in card["historical_verified_tapes"] if t["id"] == "uniswap")
    status, body = request(trace + "/historical/uniswap", method="POST")
    url = trace + "/jobs/" + json.loads(body)["job_id"]
    job = get_json(url)
    dag = job["dag"]
    if status != 201 or job["status"] != "completed" or dag["content_sha256"] != case["dag_sha256"]:
        raise RuntimeError("historical swap job mismatch")
    swaps = [e for e in dag["edges"] if e["leg_type"] == "dex_swap"]
    if ([(e["asset_symbol"], e["metadata"]["asset_out_symbol"]) for e in swaps]
            != [("WETH", "USDC"), ("USDC", "USDT")]
            or dag["edges"][-1]["asset_symbol"] != "USDT"):
        raise RuntimeError("missing cross-asset conversion path")
    dag_path, packet_path = tmp / "swap-dag.json", tmp / "swap-packet.json"
    dag_path.write_text(json.dumps(dag), encoding="utf-8")
    packet_path.write_bytes(request(url + "/freeze-packet", {})[1])
    packet = json.loads(packet_path.read_bytes())
    if (packet["packet_sha256"] != case["packet_sha256"]
            or len(packet["incident_summary"]["conversions"]) != 2):
        raise RuntimeError("converted packet mismatch")
    subprocess.run([sys.executable, "-B", "-S", "-m", "tracer.verify_freeze_packet",
                    "--packet", str(packet_path), "--dag", str(dag_path)], check=True)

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
print("v0.7b smoke OK — scan JSON/SARIF, provider health, four historical tapes, five synthetic cases, watch and both packets")
PY
