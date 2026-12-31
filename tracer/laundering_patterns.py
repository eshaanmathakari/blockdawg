"""Deterministic structural tags for fund-flow DAGs."""

from collections import defaultdict


def detect_patterns(nodes, edges):
    incoming, outgoing = defaultdict(list), defaultdict(list)
    for e in edges:
        outgoing[e["source_node_id"]].append(e)
        incoming[e["target_node_id"]].append(e)
    result = []

    def add(kind, nids, eids, metrics=None):
        result.append(
            {
                "pattern_type": kind,
                "node_ids": list(dict.fromkeys(nids)),
                "edge_ids": list(dict.fromkeys(eids)),
                "metrics": metrics or {},
            }
        )

    for nid, n in nodes.items():
        ins, outs = incoming[nid], outgoing[nid]
        if len(outs) >= 2:
            add(
                "fan_out",
                [nid] + [x["target_node_id"] for x in outs],
                [x["edge_id"] for x in outs],
                {"out_degree": len(outs)},
            )
        if len(ins) >= 2:
            add(
                "fan_in",
                [x["source_node_id"] for x in ins] + [nid],
                [x["edge_id"] for x in ins],
                {"in_degree": len(ins)},
            )
        if n.get("is_loopback"):
            add("round_trip_loop", [nid], [x["edge_id"] for x in ins + outs])
        if (
            n.get("entity_class") == "cex_hot_wallet"
            or n.get("entity_class") == "cex_deposit"
        ):
            for e in ins:
                add("cex_cashout", [e["source_node_id"], nid], [e["edge_id"]])
    for e in edges:
        tag = (
            "cross_chain_bridge"
            if e.get("leg_type", "").startswith("bridge")
            and e.get("bridge_correlated", True)
            else (
                "mixer_exit"
                if nodes.get(e["source_node_id"], {}).get("entity_class") == "mixer"
                or e.get("leg_type") == "mixer_in"
                else None
            )
        )
        if tag:
            add(
                tag,
                [e["source_node_id"], e["target_node_id"]],
                [e["edge_id"]],
                {
                    "leg_type": e.get("leg_type"),
                    "scope": "exit_from_visible_graph"
                    if tag == "mixer_exit"
                    else "linked_message",
                },
            )
        if (
            nodes.get(e["source_node_id"], {}).get("entity_class") == "dex_router"
            or e.get("leg_type") == "dex_swap"
        ):
            add("dex_hop", [e["source_node_id"], e["target_node_id"]], [e["edge_id"]])
    # Peel chain is a path of at least three transfers through one-out/one-in wallets.
    for start in nodes:
        path = []
        cur = start
        seen = set()
        while cur not in seen and len(outgoing[cur]) == 1 and len(path) < 64:
            seen.add(cur)
            edge = outgoing[cur][0]
            path.append(edge)
            cur = edge["target_node_id"]
            if len(path) == 3:
                add(
                    "peel_chain",
                    [start] + [x["target_node_id"] for x in path],
                    [x["edge_id"] for x in path],
                    {"length": len(path)},
                )
    return sorted(
        result, key=lambda p: (p["pattern_type"], p["edge_ids"], p["node_ids"])
    )
