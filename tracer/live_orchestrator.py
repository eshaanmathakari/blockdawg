"""Bounded acquisition. Only normalized observations enter the replay tape."""

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .dag_engine import build_dag, replay_dag
from .dag_schema import CHAINS, pin, digest
from .networks import NETWORKS, hosts
from .open_labels import load_labels, SPOKES, TOKENS
from . import bridge_correlate as bc

ENV = {1: "ETH", 42161: "ARB", 8453: "BASE", 137: "POLYGON", 56: "BSC"}
ALCHEMY = {1: "eth", 42161: "arb", 8453: "base", 137: "polygon", 56: "bnb"}
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


class Gap(Exception):
    pass


def _request(url, payload=None):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode() if payload else None,
        headers={"Content-Type": "application/json", "User-Agent": "BlockDawg/0.6"},
    )
    with urllib.request.urlopen(req, timeout=8) as response:
        data = response.read(8_000_001)
        if len(data) > 8_000_000:
            raise Gap("truncated_page")
        return json.loads(data)


def _int(x):
    if type(x) is int and x >= 0:
        return x
    if not isinstance(x, str) or not re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", x):
        raise ValueError("invalid quantity")
    return int(x, 16 if x.startswith("0x") else 10)


def _utc(seconds):
    return (
        datetime.fromtimestamp(_int(seconds), timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


class Client:
    def __init__(self, budget, cancelled):
        if type(budget) is not int or not 1 <= budget <= 500:
            raise ValueError("budget")
        self.remaining = budget
        self.failures = []
        self.cancelled = cancelled

    def read(self, url, payload=None):
        if self.cancelled():
            raise Gap("cancelled")
        if not self.remaining:
            raise Gap("budget_exhausted")
        self.remaining -= 1
        try:
            return _request(url, payload)
        except urllib.error.HTTPError as exc:
            raise Gap(
                "rate_limit" if exc.code == 429 else "provider_http_error"
            ) from None
        except (OSError, ValueError):
            raise Gap("provider_failure") from None

    def rpc(self, c, method, args):
        urls = [os.getenv("BLOCKDAWG_RPC_" + ENV[c])]
        key = os.getenv("ALCHEMY_API_KEY")
        if key:
            urls.append(f"https://{ALCHEMY[c]}-mainnet.g.alchemy.com/v2/{key}")
        urls.extend([hosts(c)["PublicNode"], hosts(c)["dRPC"]])
        error = "rpc_unavailable"
        for url in filter(None, urls):
            try:
                reply = self.read(
                    url, dict(jsonrpc="2.0", id=1, method=method, params=args)
                )
                if isinstance(reply, dict) and reply.get("result") is not None:
                    return reply["result"]
            except Gap as exc:
                error = str(exc)
                if not self.remaining or self.cancelled():
                    break
        raise Gap(error)

    def history(self, c, address, asset, start, end):
        limit = 100
        params = dict(
            module="account",
            action="tokentx" if asset.startswith("0x") else "txlist",
            address=address,
            startblock=start,
            endblock=end or 999999999,
            page=1,
            offset=limit,
            sort="asc",
        )
        if asset.startswith("0x"):
            params["contractaddress"] = asset
        key = os.getenv("ETHERSCAN_API_KEY")
        urls = [(hosts(c)["Routescan"], params)]
        explorer = {1: "eth", 8453: "base", 42161: "arbitrum", 137: "polygon"}.get(c)
        if explorer:
            urls.append((f"https://{explorer}.blockscout.com/api", params))
        if key:
            urls.insert(
                0,
                (
                    "https://api.etherscan.io/v2/api",
                    dict(params, chainid=c, apikey=key),
                ),
            )
        for base, query in urls:
            try:
                data = self.read(base + "?" + urllib.parse.urlencode(query))
                result = data.get("result")
                if isinstance(result, list):
                    return result, len(result) >= limit
                error = (
                    "rate_limit"
                    if "rate limit" in str(result).lower()
                    else "indexer_unavailable"
                )
            except Gap as exc:
                error = str(exc)
        self.failures.append(dict(chain_id=c, address=address, reason=error))
        if not self.remaining or self.cancelled():
            raise Gap(error)
        # Public RPCs have no native address index. Scan a bounded, declared
        # window and require successful receipts before counting any value.
        head = end or _int(self.rpc(c, "eth_blockNumber", []))
        lo = start or max(1, head - 3)
        hi = min(head, lo + 3)
        self.failures.append(
            dict(
                chain_id=c,
                address=address,
                reason="bounded_rpc_window",
                from_block=lo,
                through_block=hi,
            )
        )
        result = []
        if asset.startswith("0x"):
            topic = "0x" + address[2:].rjust(64, "0")
            decimals = self.rpc(
                c, "eth_call", [dict(to=asset, data="0x313ce567"), hex(lo)]
            )
            for topics in ([TRANSFER, topic], [TRANSFER, None, topic]):
                logs = self.rpc(
                    c,
                    "eth_getLogs",
                    [
                        dict(
                            address=asset,
                            fromBlock=hex(lo),
                            toBlock=hex(hi),
                            topics=topics,
                        )
                    ],
                )
                for log in logs[:limit]:
                    if log.get("removed") or len(log["topics"]) != 3:
                        continue
                    blk = self.rpc(
                        c, "eth_getBlockByNumber", [log["blockNumber"], False]
                    )
                    if blk["hash"] != log["blockHash"]:
                        raise Gap("block_hash_mismatch")
                    result.append(
                        dict(
                            log,
                            hash=log["transactionHash"],
                            timeStamp=blk["timestamp"],
                            value=log["data"],
                            tokenSymbol=asset,
                            tokenDecimal=decimals,
                            contractAddress=asset,
                            **{
                                "from": "0x" + log["topics"][1][-40:],
                                "to": "0x" + log["topics"][2][-40:],
                            },
                        )
                    )
        else:
            for number in range(lo, hi + 1):
                block = self.rpc(c, "eth_getBlockByNumber", [hex(number), True])
                for tx in block["transactions"]:
                    if address not in (tx["from"], tx["to"]) or not _int(tx["value"]):
                        continue
                    receipt = self.rpc(c, "eth_getTransactionReceipt", [tx["hash"]])
                    if receipt["blockHash"] != block["hash"]:
                        raise Gap("block_hash_mismatch")
                    if _int(receipt["status"]) == 1:
                        result.append(dict(tx, timeStamp=block["timestamp"]))
        result.sort(
            key=lambda t: (
                _int(t["blockNumber"]),
                _int(t["transactionIndex"]),
                _int(t.get("logIndex", 0)),
            )
        )
        return result[:limit], len(result) >= limit or not start or hi < head


def _row(c, row, asset):
    if (
        row.get("isError", "0") != "0"
        or row.get("txreceipt_status") == "0"
        or not row.get("to")
        or not _int(row["value"])
    ):
        return None
    token = asset.startswith("0x")
    if token and row["contractAddress"].lower() != asset:
        return None
    if token and "logIndex" not in row:
        raise Gap("missing_token_log_index")
    return dict(
        chain_id=c,
        tx_hash=row["hash"].lower(),
        block_number=_int(row["blockNumber"]),
        timestamp_utc=_utc(row["timeStamp"]),
        from_address=row["from"].lower(),
        to_address=row["to"].lower(),
        asset=asset,
        asset_symbol=TOKENS.get((c, asset), row["tokenSymbol"])
        if token
        else NETWORKS[c].native,
        decimals=_int(row["tokenDecimal"]) if token else 18,
        raw_amount=str(_int(row["value"])),
        log_index=_int(row["logIndex"]) if token else -1,
        transaction_index=_int(row.get("transactionIndex", "0")),
        leg_type="erc20" if token else "native",
    )


def _transaction(client, c, txid, asset):
    tx = client.rpc(c, "eth_getTransactionByHash", [txid])
    receipt = client.rpc(c, "eth_getTransactionReceipt", [txid])
    if (
        tx["hash"].lower() != txid
        or receipt["transactionHash"].lower() != txid
        or _int(receipt["status"]) != 1
        or tx["blockHash"] != receipt["blockHash"]
    ):
        raise Gap("failed_or_inconsistent_receipt")
    block = client.rpc(c, "eth_getBlockByNumber", [tx["blockNumber"], False])
    if block["hash"] != tx["blockHash"]:
        raise Gap("block_hash_mismatch")
    row = dict(tx, timeStamp=block["timestamp"])
    if asset.startswith("0x"):
        logs = [
            l
            for l in receipt["logs"]
            if l["address"].lower() == asset
            and len(l["topics"]) == 3
            and l["topics"][0].lower() == TRANSFER
            and _int(l["data"])
        ]
        if len(logs) != 1:
            raise Gap("ambiguous_or_missing_token_credit")
        log = logs[0]
        decimals = client.rpc(
            c, "eth_call", [dict(to=asset, data="0x313ce567"), tx["blockNumber"]]
        )
        row.update(
            {
                "from": "0x" + log["topics"][1][-40:],
                "to": "0x" + log["topics"][2][-40:],
                "value": log["data"],
                "contractAddress": asset,
                "tokenSymbol": asset,
                "tokenDecimal": decimals,
                "logIndex": log["logIndex"],
            }
        )
    result = _row(c, row, asset)
    if not result:
        raise Gap("no_supported_credit")
    # Keep receipt evidence separate from the ledger. A swap topic alone
    # cannot establish that this particular credit funded the conversion.
    from .dex_decoder import decode_receipt
    from .live_bridges import decode_receipt_logs

    try:
        swaps = decode_receipt(receipt, tx=txid)
        if swaps:
            result["swap_logs"] = swaps
            client.failures.append(
                dict(chain_id=c, tx_hash=txid, reason="swap_asset_link_unverified")
            )
    except Gap:
        client.failures.append(
            dict(chain_id=c, tx_hash=txid, reason="invalid_swap_evidence")
        )
    try:
        legs = decode_receipt_logs(receipt, c)
        if legs:
            result["bridge_logs"] = [
                dict(
                    protocol=l.protocol,
                    direction=l.direction,
                    log_index=l.log_index,
                    correlation_key=l.correlation_key,
                    raw_amount=l.raw_amount,
                )
                for l in legs
            ]
            if any(
                l.direction == "source" and l.protocol != bc.PROTOCOL_ACROSS
                for l in legs
            ):
                client.failures.append(
                    dict(chain_id=c, tx_hash=txid, reason="unresolved_bridge")
                )
    except (Gap, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        client.failures.append(
            dict(chain_id=c, tx_hash=txid, reason="invalid_bridge_evidence")
        )
    return result


def _key(t):
    return (t["chain_id"], t["tx_hash"], t["log_index"])


def _across(client, row):
    """Treat the index as a locator. Verify both canonical emitters and receipts."""
    c = row["chain_id"]
    receipt = client.rpc(c, "eth_getTransactionReceipt", [row["tx_hash"]])
    if (
        _int(receipt["status"]) != 1
        or receipt["transactionHash"].lower() != row["tx_hash"]
    ):
        raise Gap("invalid_bridge_receipt")

    if _int(receipt["blockNumber"]) != row["block_number"]:
        raise Gap("bridge_block_mismatch")
    source_block = client.rpc(
        c, "eth_getBlockByNumber", [receipt["blockNumber"], False]
    )
    if (
        source_block["hash"] != receipt["blockHash"]
        or _utc(source_block["timestamp"]) != row["timestamp_utc"]
    ):
        raise Gap("bridge_clock_or_fork_mismatch")

    def legs(receipt, chain, topic):
        return [
            bc.extract_leg_from_log(log, chain)
            for log in receipt["logs"]
            if log["address"].lower() == SPOKES[chain]
            and log["topics"][:1] == [topic]
            and log["transactionHash"] == receipt["transactionHash"]
            and _int(log["blockNumber"]) == _int(receipt["blockNumber"])
            and log.get("blockHash", receipt["blockHash"]) == receipt["blockHash"]
        ]

    found = [
        leg
        for leg in legs(receipt, c, bc.TOPIC_ACROSS_V3_DEPOSITED)
        if leg.sender == row["from_address"] and leg.raw_amount == row["raw_amount"]
    ]
    if len(found) != 1:
        raise Gap("unresolved_bridge")
    source = found[0]
    dest = source.dest_chain_id
    if dest not in SPOKES or dest == c:
        raise Gap("unsupported_bridge_destination")
    symbol = TOKENS.get((c, source.asset))
    if not symbol or row["asset"] != source.asset:
        raise Gap("unverified_bridge_unit")
    query = urllib.parse.urlencode(
        dict(originChainId=c, depositId=source.metadata["depositId"])
    )
    status = client.read("https://app.across.to/api/deposit/status?" + query)
    tx = status.get("fillTx") or status.get("fillTxHash")
    if not isinstance(tx, str) or not re.fullmatch(r"0x[a-fA-F0-9]{64}", tx):
        raise Gap("unresolved_bridge")
    fill = client.rpc(dest, "eth_getTransactionReceipt", [tx])
    if fill["transactionHash"].lower() != tx.lower() or _int(fill["status"]) != 1:
        raise Gap("invalid_bridge_receipt")
    matches = bc.correlate_legs([source], legs(fill, dest, bc.TOPIC_ACROSS_V3_FILLED))
    hop = matches.hops[0]
    if hop.status != "matched":
        raise Gap("unresolved_bridge")
    dst = hop.destination
    if TOKENS.get((dest, dst.asset)) != symbol or int(dst.raw_amount) > int(
        source.raw_amount
    ):
        raise Gap("unverified_bridge_unit")
    block = client.rpc(dest, "eth_getBlockByNumber", [fill["blockNumber"], False])
    if (
        block["hash"] != fill["blockHash"]
        or _utc(block["timestamp"]) < row["timestamp_utc"]
    ):
        raise Gap("bridge_clock_or_fork_mismatch")
    meta = dict(
        bridge_correlation_id=source.correlation_key,
        bridge_protocol=source.protocol,
        bridge_recipient=dst.recipient,
        source_chain_id=c,
        dest_chain_id=dest,
        dest_asset=dst.asset,
    )
    row.update(
        meta,
        leg_type="bridge_out",
        bridge_contract=source.contract,
        bridge_log_index=source.log_index,
    )
    return dict(
        meta,
        chain_id=dest,
        tx_hash=dst.tx,
        block_number=dst.block,
        log_index=dst.log_index,
        leg_type="bridge_in",
        timestamp_utc=_utc(block["timestamp"]),
        transaction_index=_int(fill["transactionIndex"]),
        from_address=dst.contract,
        to_address=dst.recipient,
        asset=dst.asset,
        asset_symbol=symbol,
        decimals=row["decimals"],
        raw_amount=dst.raw_amount,
        bridge_contract=dst.contract,
    )


def _walk(
    client, seeds, rows, labels, gaps, frontier, hops, limit, end, emit, correlate=True
):
    seen = {_key(t) for t in seeds + rows}
    visited = set()

    def warn(reason, c, address):
        gap = dict(reason=reason, chain_id=c, address=address)
        if gap not in gaps:
            gaps.append(gap)
            emit("gap_recorded", gap)

    def checkpoint():
        for failure in client.failures:
            if failure not in gaps:
                gaps.append(failure)
                emit("gap_recorded", failure)
        dag = build_dag(
            seeds, rows, labels=labels, gaps=gaps, mode="live", max_hops=limit
        )
        emit("dag_updated", {"dag": dag})
        return dag

    dag = checkpoint()
    for hop in range(hops):
        if not frontier or client.cancelled():
            break
        emit("hop_started", dict(hop=hop + 1, budget_remaining=client.remaining))
        following = []
        for c, address, asset, start in frontier:
            if client.cancelled():
                break
            if (c, address, asset) in visited:
                continue
            visited.add((c, address, asset))
            cls = labels.get((c, address), {}).get("entity_class")
            if cls in ("cex_hot_wallet", "cex_deposit", "mixer"):
                continue
            if cls == "bridge":
                if correlate and address == SPOKES.get(c):
                    for observed in list(seeds) + list(rows):
                        if (
                            observed["chain_id"] != c
                            or observed["to_address"] != address
                            or observed.get("leg_type") == "bridge_out"
                        ):
                            continue
                        try:
                            inbound = _across(client, observed)
                            if _key(inbound) not in seen:
                                seen.add(_key(inbound))
                                rows.append(inbound)
                                following.append(
                                    (
                                        inbound["chain_id"],
                                        inbound["to_address"],
                                        inbound["asset"],
                                        inbound["block_number"],
                                    )
                                )
                                emit(
                                    "bridge_correlated",
                                    {
                                        "tx_hash": inbound["tx_hash"],
                                        "chain_id": inbound["chain_id"],
                                    },
                                )
                        except Gap as exc:
                            warn(str(exc), c, address)
                        except (
                            TypeError,
                            KeyError,
                            ValueError,
                            AttributeError,
                            OverflowError,
                        ):
                            warn("invalid_bridge_record", c, address)
                    if any(
                        t.get("leg_type") == "bridge_out" and t["to_address"] == address
                        for t in seeds + rows
                    ):
                        continue
                warn(
                    "unresolved_bridge" if correlate else "bridge_correlation_disabled",
                    c,
                    address,
                )
                continue
            warn(
                "missing_internal_trace"
                if not asset.startswith("0x")
                else "prior_balance_unknown",
                c,
                address,
            )
            try:
                page, full = client.history(
                    c, address, asset, start, end if c == seeds[0]["chain_id"] else None
                )
                if full:
                    warn("truncated_page", c, address)
                for raw in page:
                    t = _row(c, raw, asset)
                    if (
                        not t
                        or _key(t) in seen
                        or t["block_number"] < start
                        or (
                            end
                            and c == seeds[0]["chain_id"]
                            and t["block_number"] > end
                        )
                    ):
                        continue
                    if address not in (t["from_address"], t["to_address"]):
                        continue
                    if len(rows) >= 2500:
                        warn("transfer_limit", c, address)
                        break
                    seen.add(_key(t))
                    rows.append(t)
                    if t["from_address"] == address:
                        following.append((c, t["to_address"], asset, t["block_number"]))
                        emit(
                            "node_discovered",
                            dict(address=t["to_address"], chain_id=c, hop=hop + 1),
                        )
            except Gap as exc:
                warn(str(exc), c, address)
            except (TypeError, KeyError, ValueError, AttributeError, OverflowError):
                warn("invalid_provider_record", c, address)
        dag = checkpoint()
        active = {(n["chain_id"], n["address"]) for n in dag["nodes"]}
        frontier = [item for item in following if item[:2] in active]
    return dag


def run_live(request, emit, cancelled):
    c = request["chain_id"]
    hops = request.get("max_hops", 4)
    if (
        type(c) is not int
        or c not in CHAINS
        or type(hops) is not int
        or not 1 <= hops <= 12
    ):
        raise ValueError("chain or hops")
    client = Client(request.get("max_budget", 100), cancelled)
    tx = request.get("tx_hash")
    address = request.get("address")
    end = request.get("through_block")
    if bool(tx) == bool(address) or not re.fullmatch(
        "0x[0-9a-fA-F]{" + str(64 if tx else 40) + "}", tx or address
    ):
        raise ValueError("one seed required")
    if end is not None and (type(end) is not int or end < 1):
        raise ValueError("through_block")
    asset = request.get("asset") or NETWORKS[c].native
    if asset in ("native", NETWORKS[c].native):
        asset = NETWORKS[c].native
    elif re.fullmatch("0x[0-9a-fA-F]{40}", asset):
        asset = asset.lower()
    else:
        raise ValueError("asset must be native or a token address")
    gaps = []
    try:
        if tx:
            seed = _transaction(client, c, tx.lower(), asset)
        else:
            page, full = client.history(c, address.lower(), asset, 0, end)
            if full:
                gaps.append(
                    dict(chain_id=c, address=address.lower(), reason="truncated_page")
                )
            seed = next(
                (
                    t
                    for raw in page
                    if (t := _row(c, raw, asset)) and t["to_address"] == address.lower()
                ),
                None,
            )
            if not seed:
                raise Gap("no_observed_inbound_credit")
            gaps.append(
                dict(
                    chain_id=c,
                    address=address.lower(),
                    reason="address_seed_first_observed_inbound_only",
                )
            )
        if end and seed["block_number"] > end:
            raise Gap("seed_after_cutoff")
    except (Gap, KeyError, ValueError, TypeError, AttributeError, OverflowError) as exc:
        gap = dict(
            chain_id=c,
            reason=str(exc) if isinstance(exc, Gap) else "invalid_provider_record",
            address=address or "",
            tx_hash=tx,
        )
        emit("gap_recorded", gap)
        return build_dag(
            [], [], gaps=gaps + client.failures + [gap], mode="live", max_hops=hops
        )
    seed.update(seed_id="seed-" + seed["tx_hash"], through_block=end)
    return _walk(
        client,
        [seed],
        [],
        load_labels(os.getenv("BLOCKDAWG_LABELS_CSV")),
        gaps,
        [(c, seed["to_address"], asset, seed["block_number"])],
        hops,
        hops,
        end,
        emit,
    )


def expand_node(
    dag, node_id, additional_hops, correlate_bridges, budget, emit, cancelled
):
    client = Client(budget, cancelled)
    if (
        type(additional_hops) is not int
        or additional_hops not in (1, 2)
        or type(correlate_bridges) is not bool
    ):
        raise ValueError("expansion options")
    if pin(dag) != dag:
        raise ValueError("DAG pin")
    node = next((n for n in dag["nodes"] if n["node_id"] == node_id), None)
    if not node:
        raise ValueError("unknown node")
    tape = dag["tape"]
    limit = min(64, tape["max_hops"] + additional_hops)
    if dag["mode"] != "live":
        emit("hop_started", {"node_id": node_id, "hop": limit})
        # Recompute against the complete saved tape, then admit only newly
        # reachable legs downstream of the selected epoch. Clean context stays.
        candidate = replay_dag(dict(tape, max_hops=limit, deferred=[]))
        visible = {_key(e) for e in dag["edges"]}
        possible = {_key(e) for e in candidate["edges"]}
        frontier = {node_id}
        for _ in range(additional_hops):
            reached = set()
            for edge in candidate["edges"]:
                if edge["source_node_id"] not in frontier:
                    continue
                if not correlate_bridges and edge["leg_type"] == "bridge_in":
                    continue
                if _key(edge) not in visible:
                    if not client.remaining or cancelled():
                        break
                    client.remaining -= 1
                    visible.add(_key(edge))
                    emit("node_discovered", {"node_id": edge["target_node_id"]})
                reached.add(edge["target_node_id"])
            frontier = reached
        deferred = [
            digest(r) for r in tape["transfers"] if _key(r) in possible - visible
        ]
        result = replay_dag(
            dict(
                tape,
                max_hops=limit,
                deferred=deferred,
                expanded_nodes=sorted(set(tape.get("expanded_nodes", [])) | {node_id}),
            )
        )
        emit("dag_updated", {"dag": result})
        return result
    labels = {
        (int(k.split(":")[0]), k.split(":")[1]): v for k, v in tape["labels"].items()
    }
    labels = {**load_labels(os.getenv("BLOCKDAWG_LABELS_CSV")), **labels}
    start = min(
        e["block_number"]
        for e in dag["edges"]
        if node_id in (e["source_node_id"], e["target_node_id"])
    )
    frontier = [(node["chain_id"], node["address"], node["metadata"]["asset"], start)]
    return _walk(
        client,
        [dict(s) for s in tape["seeds"]],
        [dict(t) for t in tape["transfers"]],
        labels,
        list(tape["gaps"]),
        frontier,
        additional_hops,
        limit,
        tape["seeds"][0].get("through_block"),
        emit,
        correlate_bridges,
    )
