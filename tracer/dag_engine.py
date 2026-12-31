"""Causal projection of exact per-seed dual ledgers over normalized evidence."""

from collections import defaultdict, deque
from datetime import datetime
from fractions import Fraction
import re

from .bridge_stitcher import stitch
from .dag_schema import (
    CHAINS,
    DAG_VERSION,
    DISCLAIMER,
    ENTITIES,
    LEGS,
    check_numbers,
    digest,
    pin,
    require_fields,
)
from .conversion_accounting import AssetBook, allocate, conversion_ratio, unit
from .dual_accounting import trace_dual
from .laundering_patterns import detect_patterns

METHODS = ("fifo", "haircut")
CEX = {"cex_hot_wallet", "cex_deposit"}
BUCKETS = ("terminal_raw", "held_raw", "fees_raw", "gap_raw")


def _time(ts):
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise ValueError("UTC timestamp required")
    return datetime.fromisoformat(ts)


def _validate(row, seed):
    check_numbers(row)
    if seed:
        require_fields(row, "seed")
    for field in (
        "chain_id",
        "block_number",
        "decimals",
        "log_index",
        "transaction_index",
    ):
        if type(row.get(field, 0)) is not int:
            raise ValueError(field)
    if (
        row["chain_id"] not in CHAINS
        or not 0 <= row["decimals"] <= 255
        or row["block_number"] < 1
    ):
        raise ValueError("invalid chain/block/decimals")
    for field, size in (("tx_hash", 64), ("from_address", 40), ("to_address", 40)):
        if not re.fullmatch("0x[0-9a-fA-F]{" + str(size) + "}", row[field]):
            raise ValueError(field)
        row[field] = row[field].lower()
    if not int(row["raw_amount"]) or row.get("leg_type", "native") not in LEGS:
        raise ValueError("invalid transfer")
    if row.get("leg_type") == "dex_swap" and "metadata" in row:
        conversion_ratio(row)
    _time(row["timestamp_utc"])


def _order(r):
    return (
        _time(r["timestamp_utc"]),
        r["chain_id"],
        r["block_number"],
        r.get("transaction_index", 0),
        r.get("log_index", -1),
        r["tx_hash"],
    )


def _account(row, side):
    asset = row["asset"]
    if side == "to" and _swap(row):
        asset = row["metadata"]["token_out"]
    return (row["chain_id"], row[side + "_address"], asset)


def _swap(row):
    # v0.6 demos used dex_swap as a same-asset tag.
    return row.get("leg_type") == "dex_swap" and "metadata" in row


def _ledger(rows, labels, max_hops):
    """Map independent asset accounts to isolated ledger addresses.

    Matched bridges and explicit swaps may join ledgers. Internal aliases and
    monotone sequence numbers never replace real transaction evidence in output.
    Each run treats all other seed credits as exogenous clean input.
    """
    aliases = {}
    normalized = []
    endpoints = []
    bridges = {}
    sinks = {}

    def alias(key):
        return aliases.setdefault(key, "0x" + digest(key)[:40])

    for i, r in enumerate(rows):
        src, dst = _account(r, "from"), _account(r, "to")
        leg = r.get("leg_type", "native")
        cid = r.get("bridge_correlation_id")
        cls = labels.get(dst[:2], {}).get("entity_class")
        if "seed_id" in r:
            src = (*src, "credit", i)
        if leg == "bridge_out":
            dst = (*dst, "bridge", i)
            if cid and r.get("bridge_correlated"):
                bridges[cid] = (dst, r)
            sinks[dst] = "gap_raw"
        elif leg == "bridge_in":
            pair = bridges.pop(cid, None)
            if (
                pair
                and r.get("bridge_correlated")
                and pair[1]["decimals"] == r["decimals"]
                and pair[1]["asset_symbol"] == r["asset_symbol"]
                and pair[1]["chain_id"] != r["chain_id"]
                and pair[1]["bridge_protocol"] == r["bridge_protocol"]
            ):
                src = pair[0]
                sinks[src] = "fees_raw"
            else:
                src = (*src, "unmatched", i)
        if leg == "fee":
            dst = (*dst, "fee", i)
            sinks[dst] = "fees_raw"
        elif leg != "bridge_out" and (cls in CEX | {"mixer"} or leg == "mixer_in"):
            dst = (*dst, "terminal", i)
            sinks[dst] = "cex_raw" if cls in CEX else "terminal_raw"
        endpoints.append((src, dst))
        normalized.append(
            dict(
                tx=r["tx_hash"],
                block=i + 1,
                location="outer",
                asset="ETH",
                raw=r["raw_amount"],
                to=alias(dst),
                **{"from": alias(src)},
            )
        )
    if any(map(_swap, rows)):
        return allocate(rows, endpoints, max_hops), endpoints, sinks
    flows = defaultdict(dict)
    for idx, seed in enumerate(rows):
        if "seed_id" not in seed:
            continue
        sid = seed["seed_id"]
        # Synthetic ledger tx IDs disambiguate repeated logs in one receipt.
        txs = [dict(t, tx="0x" + f"{j + 1:064x}") for j, t in enumerate(normalized)]
        report = trace_dual(
            {
                "version": "historical-graph-slice/1",
                "chainId": 1,
                "seedTransfers": [txs[idx]],
                "transfers": txs,
            },
            {},
            max_hops=max_hops,
        )
        if not report["conserved"]:
            raise ValueError("unbalanced source ledger")
        flows[idx][sid] = (Fraction(seed["raw_amount"]),) * 2
        for e in report["methods"]["fifo"]["edges"]:
            flows[e["block"] - 1][sid] = (
                Fraction(e["fifoTaintedRaw"]),
                Fraction(e["haircutTaintedFraction"]),
            )
    return flows, endpoints, sinks


def topological_order(nodes, edges):
    indegree = dict.fromkeys(nodes, 0)
    adj = defaultdict(list)
    for e in edges:
        u, v = e["source_node_id"], e["target_node_id"]
        indegree[v] += 1
        adj[u].append(v)
    queue = deque(k for k, v in indegree.items() if not v)
    order = []
    while queue:
        u = queue.popleft()
        order.append(u)
        for v in adj[u]:
            indegree[v] -= 1
            if not indegree[v]:
                queue.append(v)
    if len(order) != len(nodes):
        raise ValueError("cyclic DAG")
    return order


def build_dag(
    seeds,
    transfers,
    *,
    labels=None,
    gaps=None,
    mode="demo_scenario",
    max_hops=12,
    service_registry=None,
    deferred=None,
    expanded_nodes=None,
):
    if (
        type(max_hops) is not int
        or not 1 <= max_hops <= 64
        or mode not in ("demo_scenario", "live", "replay")
    ):
        raise ValueError("mode or max_hops")
    seeds = [dict(s) for s in seeds]
    transfers = [dict(t) for t in transfers]
    for s in seeds:
        _validate(s, True)
    for t in transfers:
        if "seed_id" in t:
            raise ValueError("unexpected seed")
        _validate(t, False)
    if len({s["seed_id"] for s in seeds}) != len(seeds):
        raise ValueError("duplicate seed")
    all_rows = seeds + transfers
    if len(
        {
            (
                r["chain_id"],
                r["tx_hash"],
                r.get("log_index", -1),
                r.get("leg_type", "native"),
            )
            for r in all_rows
        }
    ) != len(all_rows):
        raise ValueError("duplicate transfer")
    if mode != "demo_scenario" and any(
        r.get("leg_type") == "dex_swap" and not _swap(r) for r in all_rows
    ):
        raise ValueError("unverified swap")
    # A collapsed swap consumes its two observations exactly once.
    used = set()
    for row in all_rows:
        indices = [row.get("log_index", -1)]
        if _swap(row):
            indices.extend(
                row["metadata"][k]
                for k in ("input_log_index", "output_log_index", "wrapped_log_index")
                if k in row["metadata"]
            )
        for index in indices:
            key = row["chain_id"], row["tx_hash"], index
            if type(index) is not int or key in used:
                raise ValueError("duplicate or invalid evidence index")
            used.add(key)
    observed = {
        (r["chain_id"], r[side])
        for r in all_rows
        for side in ("from_address", "to_address")
    }
    labels = {
        (c, a.lower()): dict(l)
        for (c, a), l in (labels or {}).items()
        if (c, a.lower()) in observed
    }
    if service_registry and seeds:
        from .first_responder import sr

        for chain in sorted({r["chain_id"] for r in all_rows}):
            events = [r for r in all_rows if r["chain_id"] == chain]
            end = max(r["timestamp_utc"] for r in events)
            knowledge = max(
                r.get("observation_time", r["timestamp_utc"]) for r in events
            )
            resolved, excluded = sr.resolve_tiered(
                service_registry,
                dict(
                    chainId=chain,
                    asOf=knowledge,
                    accounting=dict(
                        credits=[
                            {"blockTime": min(r["timestamp_utc"] for r in events)}
                        ],
                        lastBlockTime=end,
                        endings=[r["to_address"] for r in events],
                    ),
                ),
            )
            for address in excluded:
                labels.pop((chain, address), None)
            for address, claim in resolved.items():
                if not claim["verified"]:
                    continue
                category = claim["category"]
                source = claim["entry"]["categorySource"]
                labels[chain, address] = dict(
                    entity_class="cex_hot_wallet"
                    if category == "exchange"
                    else category,
                    label=category,
                    label_tier=claim["tier"],
                    label_source=source["source"],
                    observation_time=claim["observedAt"],
                    publication_time=claim["observedAt"],
                )
    for (c, a), l in labels.items():
        if (
            type(c) is not int
            or l["entity_class"] not in ENTITIES
            or not l.get("label_source")
            or not l.get("label_tier")
        ):
            raise ValueError("unsourced label")
    seeds.sort(key=_order)
    transfers.sort(key=_order)
    tape = dict(
        seeds=seeds,
        transfers=transfers,
        labels={f"{c}:{a}": l for (c, a), l in labels.items()},
        gaps=list(gaps or []),
        mode=mode,
        max_hops=max_hops,
    )
    if deferred:
        tape["deferred"] = sorted(deferred)
    if expanded_nodes:
        tape["expanded_nodes"] = sorted(expanded_nodes)
    deferred_set = set(deferred or [])
    included = [t for t in transfers if digest(t) not in deferred_set]
    legs, warnings = stitch(seeds + included, list(gaps or []))
    rows = sorted(legs, key=_order)
    flows, endpoints, sinks = _ledger(rows, labels, max_hops)
    nodes = {}
    edges = []
    latest = {}
    paths = {}
    depths = {}
    seen = set()
    balances = defaultdict(Fraction)
    byseed = defaultdict(Fraction)
    book = AssetBook() if any(map(_swap, rows)) else None

    def make(key, r, layer, loop=False):
        chain, addr, asset = key[:3]
        label = labels.get((chain, addr), {})
        entity = f"{chain}:{addr}"
        nid = f"{entity}:{layer}"
        while nid in nodes:
            layer += 1
            nid = f"{entity}:{layer}"
        ts = r["timestamp_utc"]
        meta = (
            r["metadata"] if _swap(r) and asset == r["metadata"]["token_out"] else None
        )
        node = dict(
            node_id=nid,
            entity_id=entity,
            chain_id=chain,
            address=addr,
            layer=layer,
            hop_min=layer,
            hop_max=layer,
            first_seen_ts=ts,
            last_seen_ts=ts,
            entity_class=label.get("entity_class", "unlabelled"),
            label=label.get("label", ""),
            label_tier=label.get("label_tier", ""),
            label_source=label.get("label_source", ""),
            is_loopback=loop,
            coverage_gaps=[],
            expandable=False,
            expanded=False,
            metadata=dict(
                asset=asset,
                asset_symbol=meta["asset_out_symbol"] if meta else r["asset_symbol"],
                decimals=meta["decimals_out"] if meta else r["decimals"],
            ),
        )
        for method in METHODS:
            for side in ("incoming", "outgoing", "remaining"):
                node[f"{side}_raw_{method}"] = "0"
        nodes[nid] = node
        latest[key] = nid
        seen.add(key[:3])
        return nid

    for i, alloc in sorted(flows.items()):
        r = rows[i]
        src, dst = endpoints[i]
        ts = r["timestamp_utc"]
        if "seed_id" in r:
            u = make(src, r, 0)
            paths[u] = []
            depths[u] = 0
        else:
            u = latest[src]
        source = nodes[u]
        source["last_seen_ts"] = ts
        source["expanded"] = True
        v = latest.get(dst)
        if v is None or nodes[v]["layer"] <= source["layer"] or nodes[v]["expanded"]:
            old = v
            v = make(dst, r, source["layer"] + 1, dst[:3] in seen and dst not in sinks)
            if old:
                # Carry residual balances across epochs, never invent a transaction.
                for m in METHODS:
                    amount = balances[old, m]
                    balances[v, m] += amount
                    balances[old, m] = Fraction()
                    nodes[v]["metadata"]["carry_in_raw_" + m] = str(amount)
                    nodes[old]["metadata"]["carry_out_raw_" + m] = str(amount)
        target = nodes[v]
        target["last_seen_ts"] = ts
        eid = (
            "e-"
            + digest(
                [
                    r["chain_id"],
                    r["tx_hash"],
                    r.get("log_index", -1),
                    r.get("leg_type", "native"),
                ]
            )[:24]
        )
        path = paths[u] + [eid]
        if v not in paths or len(path) < len(paths[v]):
            paths[v] = path
        depths[v] = max(depths.get(v, 0), depths[u] + 1)
        target.update(hop_min=len(paths[v]), hop_max=depths[v])
        target["metadata"]["shortest_path_edge_ids"] = paths[v]
        amounts = []
        ratio = conversion_ratio(r) if _swap(r) else Fraction(1)
        for j, m in enumerate(METHODS):
            value = sum((pair[j] for pair in alloc.values()), Fraction())
            amounts.append(value)
            if "seed_id" not in r:
                balances[u, m] -= value
            balances[v, m] += value * ratio
            for sid, pair in alloc.items():
                if "seed_id" not in r:
                    byseed[sid, src, m] -= pair[j]
                byseed[sid, dst, m] += pair[j] * ratio
                if book:
                    book.record(sid, m, r, src, dst, pair[j], pair[j] * ratio)
            for n, side in ((source, "outgoing"), (target, "incoming")):
                field = f"{side}_raw_{m}"
                n[field] = str(
                    Fraction(n[field])
                    + (value if side == "outgoing" else value * ratio)
                )
        edge = {
            k: r[k]
            for k in (
                "chain_id",
                "tx_hash",
                "block_number",
                "timestamp_utc",
                "asset",
                "asset_symbol",
                "decimals",
                "raw_amount",
                "from_address",
                "to_address",
            )
        }
        edge.update(
            edge_id=eid,
            source_node_id=u,
            target_node_id=v,
            log_index=r.get("log_index", -1),
            leg_type=r.get("leg_type", "native"),
            fifo_allocated_raw=str(amounts[0]),
            haircut_allocated_raw=str(amounts[1]),
            accounting_delta_raw=str(amounts[0] - amounts[1]),
            confidence="synthetic" if mode == "demo_scenario" else "observed",
            bridge_correlated=r.get("bridge_correlated", False),
            bridge_protocol=r.get("bridge_protocol"),
            bridge_correlation_id=r.get("bridge_correlation_id"),
            pattern_tags=[],
            evidence_refs=[r["tx_hash"]],
            seed_allocations={
                sid: dict(zip(METHODS, map(str, pair))) for sid, pair in alloc.items()
            },
        )
        if _swap(r):
            edge["metadata"] = dict(
                r["metadata"],
                fifo_out_allocated_raw=str(amounts[0] * ratio),
                haircut_out_allocated_raw=str(amounts[1] * ratio),
            )
        edges.append(edge)
    topological_order(nodes, edges)
    for key, kind in sinks.items():
        if (
            kind == "gap_raw"
            and key in latest
            and any(balances[latest[key], m] for m in METHODS)
        ):
            row = rows[key[-1]]
            if not any(g.get("tx_hash") == row["tx_hash"] for g in warnings):
                warnings.append(
                    dict(
                        reason="unresolved_bridge",
                        chain_id=key[0],
                        address=key[1],
                        tx_hash=row["tx_hash"],
                    )
                )
    for nid, n in nodes.items():
        n["coverage_gaps"] = [
            g
            for g in warnings
            if g.get("chain_id") == n["chain_id"]
            and g.get("address", "") == n["address"]
        ]
        for m in METHODS:
            if balances[nid, m] < 0:
                raise ValueError("negative wallet balance")
            n["remaining_raw_" + m] = str(balances[nid, m])
        n["expandable"] = n["entity_class"] not in CEX | {"mixer"} and any(
            balances[nid, m] for m in METHODS
        )
        if nid in (expanded_nodes or ()):
            n["expanded"] = True
    details = []
    totals = defaultdict(lambda: defaultdict(Fraction))
    for s in seeds:
        sid = s["seed_id"]
        detail = dict(seed_id=sid, principal_raw=s["raw_amount"])
        for m in METHODS:
            summary = dict.fromkeys((*BUCKETS, "cex_raw"), Fraction())
            for (credit, key, method), amount in byseed.items():
                if credit != sid or method != m or not amount:
                    continue
                if amount < 0:
                    raise ValueError("negative allocation")
                bucket = sinks.get(key, "held_raw")
                if bucket == "held_raw" and nodes[latest[key]]["coverage_gaps"]:
                    bucket = "gap_raw"
                for b in (
                    ("terminal_raw", "cex_raw") if bucket == "cex_raw" else (bucket,)
                ):
                    if book:
                        book.entries[sid, m][unit(key)][b] += amount
                    else:
                        summary[b] += amount
                    totals[key[0], key[2], m][b] += amount
            if book:
                detail[m] = {"by_asset": book.report(s, m, BUCKETS)}
                continue
            if sum(summary[b] for b in BUCKETS) != int(s["raw_amount"]):
                raise ValueError("unbalanced " + m)
            detail[m] = {k: str(v) for k, v in summary.items()}
        details.append(detail)
    grouped = [
        dict(
            chain_id=c,
            asset=a,
            **{
                m: {b: str(totals[c, a, m][b]) for b in (*BUCKETS, "cex_raw")}
                for m in METHODS
            },
        )
        for c, a in sorted({(c, a) for c, a, m in totals})
    ]
    patterns = detect_patterns(nodes, edges)
    byid = {e["edge_id"]: e for e in edges}
    for p in patterns:
        for eid in p["edge_ids"]:
            tags = byid[eid]["pattern_tags"]
            if p["pattern_type"] not in tags:
                tags.append(p["pattern_type"])
    differences = [
        dict(
            edge_id=e["edge_id"],
            node_id=e["target_node_id"],
            delta_raw=e["accounting_delta_raw"],
        )
        for e in edges
        if e["accounting_delta_raw"] != "0"
    ]
    differences.sort(key=lambda d: -abs(Fraction(d["delta_raw"])))
    summary = dict(
        totals=grouped,
        disagreement_summary=differences,
        cex_targets=[
            k
            for k, n in nodes.items()
            if n["entity_class"] in CEX and k in paths and paths[k]
        ],
        coverage_gaps=warnings,
        unresolved_bridges=[
            g
            for g in warnings
            if "bridge" in g["reason"].lower() or "thorchain" in g["reason"].lower()
        ],
        conservation_check=dict(
            details=details, fifo_balanced=True, haircut_balanced=True
        ),
    )
    if book:
        summary["conversions"] = [
            dict(
                e["metadata"],
                edge_id=e["edge_id"],
                chain_id=e["chain_id"],
                tx_hash=e["tx_hash"],
                fifo_allocated_raw=e["fifo_allocated_raw"],
                haircut_allocated_raw=e["haircut_allocated_raw"],
            )
            for e in edges
            if _swap(e)
        ]
    return pin(
        dict(
            schema_version=DAG_VERSION,
            dag_id="dag-" + digest(seeds)[:24],
            created_at_utc=max(
                (r.get("observation_time") or r["timestamp_utc"] for r in rows),
                default=None,
            ),
            mode=mode,
            provenance_class="synthetic_fixture"
            if mode == "demo_scenario"
            else "user_submitted_unverified",
            methodology_disclaimer=DISCLAIMER,
            scenario_kind="synthetic_scenario" if mode == "demo_scenario" else None,
            seeds=seeds,
            nodes=list(nodes.values()),
            edges=edges,
            patterns=patterns,
            summary=summary,
            tape=tape,
            tape_sha256=digest(tape),
        )
    )


def replay_dag(tape):
    labels = {}
    for key, value in tape["labels"].items():
        chain, address = key.split(":", 1)
        labels[int(chain), address] = value
    return build_dag(**{**tape, "labels": labels})


def snapshot_as_of(dag, cutoff_ts_or_hop):
    tape = dict(dag["tape"])
    hidden = set(tape.pop("deferred", []))
    tape.pop("expanded_nodes", None)
    tape["transfers"] = [r for r in tape["transfers"] if digest(r) not in hidden]
    if type(cutoff_ts_or_hop) is int:
        limit = cutoff_ts_or_hop
        if not 1 <= limit <= 64:
            raise ValueError("hop cutoff")
        visible = {n["node_id"] for n in dag["nodes"] if n["hop_min"] <= limit}
        keys = {
            (e["chain_id"], e["tx_hash"], e["log_index"])
            for e in dag["edges"]
            if e["target_node_id"] in visible
        }
        traced = {(e["chain_id"], e["tx_hash"], e["log_index"]) for e in dag["edges"]}
        last = max(
            (
                _time(e["timestamp_utc"])
                for e in dag["edges"]
                if e["target_node_id"] in visible
            ),
            default=None,
        )
        tape["transfers"] = [
            r
            for r in tape["transfers"]
            if (r["chain_id"], r["tx_hash"], r.get("log_index", -1)) in keys
            or (
                last
                and _time(r["timestamp_utc"]) <= last
                and (r["chain_id"], r["tx_hash"], r.get("log_index", -1)) not in traced
            )
        ]
        tape["max_hops"] = limit
        cutoff = max(
            (_time(r["timestamp_utc"]) for r in tape["seeds"] + tape["transfers"]),
            default=None,
        )
    else:
        cutoff = _time(cutoff_ts_or_hop)

    def visible_at(r):
        event = r.get("timestamp_utc", r.get("event_time"))
        observed = r.get("observation_time") or event
        return bool(
            cutoff
            and observed
            and _time(observed) <= cutoff
            and (not event or _time(event) <= cutoff)
        )

    for k in ("seeds", "transfers", "gaps"):
        tape[k] = [r for r in tape[k] if visible_at(r)]
    addresses = {
        str(r["chain_id"]) + ":" + r[k]
        for r in tape["seeds"] + tape["transfers"]
        for k in ("from_address", "to_address")
    }
    tape["labels"] = {
        k: v
        for k, v in tape["labels"].items()
        if k in addresses
        and (
            (
                v.get("label_tier") == "synthetic"
                and tape["mode"] == "demo_scenario"
                and not v.get("is_retrospective")
                and all(
                    not v.get(clock) or _time(v[clock]) <= cutoff
                    for clock in ("observation_time", "event_time", "publication_time")
                )
            )
            or (
                visible_at(v)
                and not v.get("is_retrospective")
                and v.get("publication_time")
                and _time(v["publication_time"]) <= cutoff
            )
        )
    }
    return replay_dag(tape)
