"""Synthetic, evidence-only audit reports built from the trace demo DAGs."""

from __future__ import annotations

from tracer.dag_schema import pin
from tracer.demo_dags import build_demo

from .live_schema import VERSION, verify

_PRESETS = [
    {"id": "bridge", "title": "Bridge contract evidence"},
    {"id": "destination", "title": "Synthetic destination evidence"},
    {"id": "loop_router", "title": "Loop router evidence"},
    {"id": "commingling", "title": "Commingling evidence"},
]


def presets():
    return [dict(p) for p in _PRESETS]


def build_report(preset_id):
    spec = next((p for p in _PRESETS if p["id"] == preset_id), None)
    if spec is None:
        raise ValueError("unknown demo preset: " + str(preset_id))
    dag_preset = (
        "bridge"
        if preset_id in ("bridge", "destination")
        else ("loop" if preset_id == "loop_router" else "divergence")
    )
    dag = build_demo(dag_preset)
    addresses = {
        "bridge": (1, "0x" + f"{20:040x}"),
        "destination": (42161, "0x" + f"{900:040x}"),
        "loop_router": (1, "0x" + f"{902:040x}"),
        "commingling": (1, "0x" + f"{11:040x}"),
    }
    chain_id, address = addresses[preset_id]
    node_by_id = {n["node_id"]: n for n in dag["nodes"]}
    matched = [
        e
        for e in dag["edges"]
        if e["chain_id"] == chain_id
        and any(
            node_by_id[nid]["address"] == address
            for nid in (e["source_node_id"], e["target_node_id"])
        )
    ]
    refs = sorted({e["tx_hash"] for e in matched})
    report = {
        "schema_version": VERSION,
        "report_id": "demo-" + preset_id,
        "scanned_at_utc": dag["created_at_utc"],
        "mode": "demo_scenario",
        "provenance_class": "synthetic_fixture",
        "target": {"chain_id": chain_id, "address": address, "preset_id": preset_id},
        "findings": [],
        "live_checks": [],
        "anvil_verification": {
            "available": False,
            "executed": False,
            "mode": "skipped",
            "checks": [],
        },
        "coverage_gaps": [
            "Live chain state is unavailable because this report is derived from a synthetic demonstration DAG.",
            "Automated vulnerability analysis was not performed; this report records evidence only.",
            "Deployment verification was not performed; no Anvil or fork verification is included.",
        ],
        "exports": ["json", "sarif", "md", "html"],
        "evidence": {"dag_sha256": dag["content_sha256"], "transaction_refs": refs},
    }
    return verify(pin(report))
