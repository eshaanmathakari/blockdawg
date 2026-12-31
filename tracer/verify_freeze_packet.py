"""Offline integrity, replay, conservation and path checks for freeze packets."""

from __future__ import annotations

import argparse
from collections import deque
import json
import sys
from pathlib import Path

from .dag_schema import DISCLAIMER, digest, pin, require_fields


def verify(packet, dag=None):
    require_fields(packet, "packet")
    if packet["methodology_disclaimer"] != DISCLAIMER:
        raise ValueError("methodology disclaimer mismatch")
    if pin(packet, "packet_sha256")["packet_sha256"] != packet["packet_sha256"]:
        raise ValueError("packet SHA-256 mismatch")
    if dag is None:
        from .dag_engine import replay_dag

        dag = replay_dag(packet["evidence_appendix"]["tape"])
    require_fields(dag, "dag")
    if pin(dag)["content_sha256"] != dag["content_sha256"]:
        raise ValueError("DAG SHA-256 mismatch")
    if (
        packet["dag_id"] != dag["dag_id"]
        or packet["dag_content_sha256"] != dag["content_sha256"]
    ):
        raise ValueError("packet does not pin supplied DAG")
    if dag.get("tape_sha256") != digest(dag.get("tape", {})):
        raise ValueError("tape SHA-256 mismatch")
    check = dag.get("summary", {}).get("conservation_check", {})
    if (
        check.get("fifo_balanced") is not True
        or check.get("haircut_balanced") is not True
    ):
        raise ValueError("DAG conservation failed")
    nodes = {n["node_id"]: n for n in dag.get("nodes", [])}
    edges = {e["edge_id"]: e for e in dag.get("edges", [])}
    for req in packet["exchange_requests"]:
        for d in req["deposits"]:
            ids = d["shortest_path_edge_ids"]
            if not ids or any(i not in edges for i in ids):
                raise ValueError("deposit path references missing edge")
            chain = [edges[i] for i in ids]
            seeds = dag.get("seeds", [])
            seed_by_tx = {s["tx_hash"]: s for s in seeds}
            if chain[0]["tx_hash"] not in seed_by_tx:
                raise ValueError("deposit path does not begin with a seed edge")
            seed = seed_by_tx[chain[0]["tx_hash"]]
            if (
                nodes[chain[0]["source_node_id"]]["address"].lower()
                != seed["from_address"].lower()
            ):
                raise ValueError("deposit path seed source mismatch")
            if chain[0].get("leg_type") == "dex_swap":
                from .conversion_accounting import conversion_ratio

                conversion_ratio(chain[0])
                if seed.get("leg_type") != "dex_swap" or not seed.get("metadata"):
                    raise ValueError("missing swap seed evidence")
            elif chain[0].get("leg_type") not in (
                "seed",
                "native",
                "erc20",
                "internal",
                "bridge_out",
            ):
                # Engine edge schemas may represent the originating seed as a normal transfer.
                raise ValueError("deposit path does not begin at a seed edge")
            if any(
                a["target_node_id"] != b["source_node_id"]
                for a, b in zip(chain, chain[1:])
            ):
                raise ValueError("deposit path is not connected")
            if chain[-1]["target_node_id"] not in nodes:
                raise ValueError("path terminal node missing")
            outgoing = {}
            for edge in dag.get("edges", []):
                outgoing.setdefault(edge["source_node_id"], []).append(
                    edge["target_node_id"]
                )
            start = chain[0]["source_node_id"]
            distance = {start: 0}
            queue = deque([start])
            while queue:
                current = queue.popleft()
                for nxt in outgoing.get(current, []):
                    if nxt not in distance:
                        distance[nxt] = distance[current] + 1
                        queue.append(nxt)
            if distance.get(chain[-1]["target_node_id"]) != len(chain):
                raise ValueError("deposit path is not shortest")
            if d["shortest_path_tx_hashes"] != [e["tx_hash"] for e in chain]:
                raise ValueError("path transaction hashes mismatch")
    # Deterministic replay catches edits that preserve only outer hashes.
    try:
        from .dag_engine import replay_dag

        replayed = replay_dag(dag["tape"])
        if replayed != dag:
            raise ValueError("offline DAG replay differs")
    except ImportError:
        raise ValueError("dag_engine unavailable for replay")
    from .freeze_packet import build_packet

    if packet != build_packet(dag):
        raise ValueError("packet does not reproduce from evidence")
    return [
        "packet and DAG hashes verified",
        "tape digest verified",
        "FIFO and haircut conservation verified",
        "shortest paths verified",
        "offline replay identical",
    ]


def _unique(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", required=True, type=Path)
    parser.add_argument("--dag", type=Path)
    args = parser.parse_args(argv)
    try:
        packet = json.loads(
            args.packet.read_text(encoding="utf-8"), object_pairs_hook=_unique
        )
        dag = (
            json.loads(args.dag.read_text(encoding="utf-8"), object_pairs_hook=_unique)
            if args.dag
            else None
        )
        for line in verify(packet, dag):
            print("OK:", line)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print("INVALID:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
