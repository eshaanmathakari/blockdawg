"""Create deterministic, locally verifiable freeze packets from pinned DAGs."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import defaultdict

from .dag_schema import DISCLAIMER, PACKET_VERSION, digest, pin, require_fields


def _md_text(value):
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def _csv_safe(value):
    value = str(value)
    return (
        "'" + value if value.lstrip(" \t").startswith(("=", "+", "-", "@")) else value
    )


def _edge_index(dag):
    return {e["edge_id"]: e for e in dag.get("edges", [])}


def _path_edges(dag, node):
    ids = node.get("metadata", {}).get("shortest_path_edge_ids", [])
    if not ids:
        ids = (
            dag.get("metadata", {})
            .get("shortest_path_edge_ids", {})
            .get(node["node_id"], [])
        )
    edges = _edge_index(dag)
    return [edges[i] for i in ids if i in edges]


def _decimal(raw, places):
    digits = raw.zfill(places + 1)
    if not places:
        return raw
    return (digits[:-places] + "." + digits[-places:]).rstrip("0").rstrip(".")


def _converted_path(path):
    """Describe the observed shortest path, distinct from total allocations."""
    parts = []
    for edge in path:
        meta = edge.get("metadata") or {}
        if "token_out" in meta:
            parts.append(
                f"{meta['protocol']} {meta['amount_in_raw']} {meta['token_in']} → "
                f"{meta['amount_out_raw']} {meta['token_out']} "
                f"(ratio {meta['exact_ratio_num']}/{meta['exact_ratio_den']}, "
                f"FIFO {edge['fifo_allocated_raw']} → {meta['fifo_out_allocated_raw']}, "
                f"Haircut {edge['haircut_allocated_raw']} → {meta['haircut_out_allocated_raw']})"
            )
        else:
            parts.append(f"{edge['leg_type']} {edge['raw_amount']} {edge['asset']}")
    return " → ".join(parts)


def build_packet(dag):
    require_fields(dag, "dag")
    if dag != pin(dag) or digest(dag["tape"]) != dag["tape_sha256"]:
        raise ValueError("invalid evidence pin")
    if not dag["seeds"]:
        raise ValueError("no observed seed to report")
    grouped = defaultdict(list)
    nodes = {n["node_id"]: n for n in dag["nodes"]}
    targets = set(dag["summary"]["cex_targets"])
    for edge in dag["edges"]:
        if edge["target_node_id"] not in targets:
            continue
        node = nodes[edge["target_node_id"]]
        key = (
            node["label"],
            node["entity_class"],
            node["label_tier"],
            node["label_source"],
        )
        path = _path_edges(dag, node)
        if not path or path[-1] != edge:
            raise ValueError("missing deposit path")
        output = edge.get("metadata") or {}
        has_swap = any("token_out" in e.get("metadata", {}) for e in path)
        grouped[key].append(
            dict(
                chain_id=edge["chain_id"],
                tx_hash=edge["tx_hash"],
                block_number=edge["block_number"],
                timestamp_utc=edge["timestamp_utc"],
                from_address=edge["from_address"],
                deposit_address=node["address"],
                asset=output.get("token_out", edge["asset"]),
                asset_symbol=output.get("asset_out_symbol", edge["asset_symbol"]),
                raw_amount=output.get("amount_out_raw", edge["raw_amount"]),
                fifo_attributed_raw=output.get(
                    "fifo_out_allocated_raw", edge["fifo_allocated_raw"]
                ),
                haircut_attributed_raw=output.get(
                    "haircut_out_allocated_raw", edge["haircut_allocated_raw"]
                ),
                **({"converted_path": _converted_path(path)} if has_swap else {}),
                hop_distance=len(path) - 1,
                shortest_path_tx_hashes=[e["tx_hash"] for e in path],
                shortest_path_edge_ids=[e["edge_id"] for e in path],
            )
        )
    requests = []
    synthetic = dag["provenance_class"] == "synthetic_fixture"
    for (service, category, tier, source), deposits in sorted(grouped.items()):
        title = (
            ("[DEMO ONLY] " if synthetic else "")
            + "Preservation and freeze review request • "
            + dag["dag_id"]
        )
        text = [
            "SYNTHETIC EXERCISE — DO NOT SEND."
            if synthetic
            else "For compliance review. Please confirm the deposit labels and advise on the documentation required for a lawful hold.",
            "Please preserve relevant records and review the following transfers under your policies. No ownership or wrongdoing is asserted.",
            "Seed transactions: " + ", ".join(s["tx_hash"] for s in dag["seeds"]),
        ]
        for d in deposits:
            text.append(
                f"{d['timestamp_utc']} | chain {d['chain_id']} block {d['block_number']} | {d['tx_hash']} to {d['deposit_address']} | {d['asset']} base units: observed {d['raw_amount']}, FIFO {d['fifo_attributed_raw']}, Haircut {d['haircut_attributed_raw']}."
            )
            if "converted_path" in d:
                text.append(
                    "Observed shortest path (base units): " + d["converted_path"]
                )
        text.extend(
            [
                DISCLAIMER,
                "Coverage limitations: "
                + json.dumps(dag["summary"]["coverage_gaps"], sort_keys=True),
                "Evidence SHA-256: " + dag["content_sha256"],
            ]
        )
        requests.append(
            dict(
                service_name=service,
                service_category=category,
                confidence_tier=tier,
                label_source=source,
                deposit_addresses=sorted({d["deposit_address"] for d in deposits}),
                deposits=deposits,
                outreach_template_subject=title,
                outreach_template_body="\n".join(text),
            )
        )
    totals = dag.get("summary", {}).get("totals", [])
    conservation = dag.get("summary", {}).get("conservation_check", {})
    incident_summary = {
        "dag_id": dag["dag_id"],
        "mode": dag["mode"],
        "provenance_class": dag["provenance_class"],
        "seed_count": len(dag["seeds"]),
        "seeds": [
            dict(s, principal_decimal=_decimal(s["raw_amount"], s["decimals"]))
            for s in dag["seeds"]
        ],
        "coverage_gaps": dag["summary"]["coverage_gaps"],
        "totals": totals,
        "cex_targets": dag.get("summary", {}).get("cex_targets", []),
        "held_and_gaps": conservation.get("details", []),
        "fifo_balanced": conservation.get("fifo_balanced"),
        "haircut_balanced": conservation.get("haircut_balanced"),
    }
    if dag["summary"].get("conversions"):
        incident_summary["conversions"] = dag["summary"]["conversions"]
    packet = {
        "schema_version": PACKET_VERSION,
        "packet_id": "freeze-" + dag["dag_id"] + "-" + dag.get("tape_sha256", "")[:12],
        "dag_id": dag["dag_id"],
        "dag_content_sha256": dag["content_sha256"],
        "generated_at_utc": dag["created_at_utc"],
        "provenance_class": dag["provenance_class"],
        "methodology_disclaimer": DISCLAIMER,
        "incident_summary": incident_summary,
        "exchange_requests": requests,
        "evidence_appendix": {
            "tape": dag["tape"],
            "tape_sha256": dag.get("tape_sha256", ""),
            "dag_sha256": dag["content_sha256"],
            "offline_verification": "python3 -B -S -m tracer.verify_freeze_packet --packet FILE --dag FILE",
        },
    }
    return pin(packet, "packet_sha256")


def _md(packet):
    out = [
        "# Freeze packet",
        "",
        f"Packet: `{packet['packet_id']}`",
        f"DAG SHA-256: `{packet['dag_content_sha256']}`",
        "",
        "## Incident summary",
        "",
        "```json",
        json.dumps(packet["incident_summary"], indent=2, ensure_ascii=False),
        "```",
        "",
        "## Exchange requests",
        "",
    ]
    for req in packet["exchange_requests"]:
        out += [
            f"### {_md_text(req['service_name'])}",
            "",
            f"Addresses: {', '.join(req['deposit_addresses'])}",
            "",
            "| UTC | Tx hash | Asset | Raw amount | FIFO | Haircut |",
            "|---|---|---|---:|---:|---:|",
        ]
        for d in req["deposits"]:
            out.append(
                f"| {_md_text(d['timestamp_utc'])} | `{_md_text(d['tx_hash'])}` | {_md_text(d['asset_symbol'])} | {d['raw_amount']} | {d['fifo_attributed_raw']} | {d['haircut_attributed_raw']} |"
            )
        out += ["", html.escape(req["outreach_template_body"]), ""]
    out += [
        "## Methodology",
        "",
        _md_text(packet["methodology_disclaimer"]),
        "",
        "## Evidence appendix",
        "",
        json.dumps(
            {k: v for k, v in packet["evidence_appendix"].items() if k != "tape"},
            indent=2,
        ),
    ]
    return "\n".join(out) + "\n"


def _csv(packet):
    f = io.StringIO(newline="")
    fields = "packet_sha256 methodology_disclaimer coverage_gaps service_name chain_id tx_hash block_number timestamp_utc deposit_address asset asset_symbol raw_amount fifo_attributed_raw haircut_attributed_raw hop_distance shortest_path_tx_hashes shortest_path_edge_ids".split()
    if "conversions" in packet["incident_summary"]:
        fields.extend(["record_type", "converted_path"])
    w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for swap in packet["incident_summary"].get("conversions", []):
        # Keep swap observations visible even when no CEX has been identified.
        row = {
            "record_type": "dex_swap",
            "packet_sha256": packet["packet_sha256"],
            "methodology_disclaimer": DISCLAIMER,
            "coverage_gaps": json.dumps(
                packet["incident_summary"]["coverage_gaps"], sort_keys=True
            ),
            "chain_id": swap["chain_id"],
            "tx_hash": swap["tx_hash"],
            "asset": swap["token_out"],
            "asset_symbol": swap["asset_out_symbol"],
            "raw_amount": swap["amount_out_raw"],
            "fifo_attributed_raw": swap["fifo_out_allocated_raw"],
            "haircut_attributed_raw": swap["haircut_out_allocated_raw"],
            "converted_path": _converted_path([dict(swap, metadata=swap)]),
        }
        w.writerow({k: _csv_safe(v) for k, v in row.items()})
    for r in packet["exchange_requests"]:
        for d in r["deposits"]:
            row = {
                "packet_sha256": packet["packet_sha256"],
                "methodology_disclaimer": DISCLAIMER,
                "coverage_gaps": json.dumps(
                    packet["incident_summary"]["coverage_gaps"], sort_keys=True
                ),
                "service_name": r["service_name"],
                "record_type": "deposit",
                **d,
                "shortest_path_tx_hashes": " ".join(d["shortest_path_tx_hashes"]),
                "shortest_path_edge_ids": " ".join(d["shortest_path_edge_ids"]),
            }
            w.writerow({k: _csv_safe(v) for k, v in row.items()})
    return f.getvalue()


from .freeze_html import render_html


def export_packet(packet, fmt):
    if fmt == "json":
        return json.dumps(packet, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if fmt == "md":
        return _md(packet)
    if fmt == "csv":
        return _csv(packet)
    if fmt == "html":
        return render_html(packet)
    raise ValueError("format must be json, md, csv, or html")
