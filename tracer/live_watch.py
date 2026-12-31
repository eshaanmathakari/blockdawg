"""Bounded read-only observation polling for active trace wallet watches."""

import os

from . import bridge_correlate as bc
from .dex_decoder import conversions
from .live_bridges import (
    OFT_POOLS,
    ROUTERS,
    TRANSFER_OUT,
    TRANSMITTER,
    _outbound,
    decode_receipt_logs,
)
from .live_orchestrator import TRANSFER, Client, Gap, _int, _row
from .open_labels import SPOKES, TOKENS, load_labels


def classify_edge(edge):
    kinds = {"dex_swap": "dex_swap_detected", "bridge_in": "bridge_exit_detected"}
    return kinds.get(edge.get("leg_type")) if edge.get("tx_hash") else None


def _enrich(client, row, address, labels):
    chain, tx = row["chain_id"], row["tx_hash"]
    # Standard native account histories expose external calls, not internal
    # swap payouts. Only inspect native calls initiated by the watched wallet.
    if row["leg_type"] == "native" and row["from_address"] != address:
        return
    receipt = client.rpc(chain, "eth_getTransactionReceipt", [tx])
    if (
        receipt["transactionHash"].lower() != tx
        or _int(receipt["status"]) != 1
        or _int(receipt["blockNumber"]) != row["block_number"]
    ):
        raise Gap("watch_receipt_mismatch")
    if row["leg_type"] == "erc20":
        matches = [
            log for log in receipt["logs"] if _int(log["logIndex"]) == row["log_index"]
        ]
        if len(matches) != 1:
            raise Gap("watch_transfer_mismatch")
        log = matches[0]
        if (
            log.get("removed")
            or log["transactionHash"].lower() != tx
            or log["blockHash"] != receipt["blockHash"]
            or log["address"].lower() != row["asset"]
            or log["topics"]
            != [
                TRANSFER,
                *["0x" + row[k][2:].zfill(64) for k in ("from_address", "to_address")],
            ]
            or _int(log["data"]) != int(row["raw_amount"])
        ):
            raise Gap("watch_transfer_mismatch")
    else:
        call = client.rpc(chain, "eth_getTransactionByHash", [tx])
        if (
            call["hash"].lower() != tx
            or call["blockHash"] != receipt["blockHash"]
            or call["from"].lower() != address
            or call["to"].lower() != row["to_address"]
            or _int(call["value"]) != int(row["raw_amount"])
        ):
            raise Gap("watch_transaction_mismatch")
        receipt = {**receipt, **{k: call[k] for k in ("from", "to", "value")}}
    # Alerts describe observed events only. They do not establish attribution
    # to a source chain without a separate exact correlation.
    if labels.get((chain, row["to_address"]), {}).get("entity_class") in (
        "cex_hot_wallet",
        "cex_deposit",
    ):
        row["event_type"] = "cex_deposit_detected"
        return
    legs = decode_receipt_logs(receipt, chain)
    for log in receipt["logs"]:
        if log["topics"][:1] == [TRANSFER_OUT] and log[
            "address"
        ].lower() in ROUTERS.get(chain, []):
            payout = _outbound(log, chain)
            if (
                payout is not None
                and payout.tx == tx
                and log["blockHash"] == receipt["blockHash"]
                and not log.get("removed")
            ):
                legs.append(payout)
    exits = []
    for leg in legs:
        symbol = TOKENS.get((chain, row["asset"]))
        trusted = (
            (
                leg.protocol == bc.PROTOCOL_ACROSS
                and leg.contract == SPOKES.get(chain)
                and leg.sender == row["from_address"]
                and leg.asset == row["asset"]
            )
            or (
                leg.protocol == bc.PROTOCOL_CCTP
                and leg.contract == TRANSMITTER.get(chain)
                and symbol == "USDC"
                and row["from_address"] == bc.ZERO_ADDRESS
            )
            or (
                leg.protocol == bc.PROTOCOL_OFT
                and leg.contract == OFT_POOLS.get((chain, symbol))
                and row["from_address"] == leg.contract
            )
            or (
                leg.protocol == bc.PROTOCOL_THORCHAIN
                and leg.contract in ROUTERS.get(chain, [])
                and leg.asset == row["asset"]
                and leg.sender == row["from_address"]
            )
        )
        if (
            leg.direction == "destination"
            and leg.recipient == row["to_address"] == address
            and leg.raw_amount == row["raw_amount"]
            and trusted
        ):
            exits.append(leg)
    if len(exits) == 1:
        leg = exits[0]
        row.update(
            event_type="bridge_exit_detected",
            bridge_protocol=leg.protocol,
            bridge_correlation_id=leg.correlation_key,
        )
        return
    if len(exits) > 1:
        row["coverage_gap"] = "ambiguous_bridge_exit"
        return
    for swap in conversions(receipt, chain):
        meta = swap["metadata"]
        for side, direction in (("input", "from_address"), ("output", "to_address")):
            if (
                swap[direction] == address
                and meta[side + "_log_index"] == row["log_index"]
            ):
                row.update(event_type="dex_swap_detected", metadata=meta)
                return


def poll_node(node, after_block, *, request_budget=12, cancelled=lambda: False):
    """Read at most four new blocks for one watched node; never submits a transaction."""
    chain = node.get("chain_id")
    address = (node.get("address") or "").lower()
    asset = (node.get("metadata") or {}).get("asset")
    if type(chain) is not int or not address or not asset:
        return [], after_block, "watch_node_missing_chain_address_or_asset"
    if type(after_block) is not int or after_block < 0:
        raise ValueError("invalid cursor")
    client = Client(request_budget, cancelled)
    try:
        head = _int(client.rpc(chain, "eth_blockNumber", []))
        start = max(0, after_block + 1)
        if start > head:
            return [], after_block, None
        end = min(head, start + 3)
        rows, full = client.history(chain, address, asset, start, end)
        events = []
        labels = load_labels(os.getenv("BLOCKDAWG_LABELS_CSV"))
        if not isinstance(rows, list):
            return [], after_block, "watch_invalid_provider_record"
        for raw in rows:
            if not isinstance(raw, dict):
                return [], after_block, "watch_invalid_provider_record"
            observed = _row(chain, raw, asset)
            if observed and not start <= observed["block_number"] <= end:
                return [], after_block, "watch_record_outside_window"
            if observed and address in (
                observed["from_address"],
                observed["to_address"],
            ):
                try:
                    _enrich(client, observed, address, labels)
                except Gap as exc:
                    if str(exc) != "ambiguous_swap":
                        raise
                    # Retain the raw transfer. A terminal ambiguity must not
                    # block every later watch window.
                    observed["coverage_gap"] = "ambiguous_swap"
                events.append(observed)
        # A full page may have omitted data, so retain its cursor and surface no false completeness.
        return (
            events,
            (after_block if full else end),
            (
                "watch_transfer_page_truncated"
                if full
                else next(
                    (r["coverage_gap"] for r in events if "coverage_gap" in r), None
                )
            ),
        )
    except (
        Gap,
        ValueError,
        TypeError,
        RuntimeError,
        OSError,
        AttributeError,
        KeyError,
        OverflowError,
    ) as exc:
        return (
            [],
            after_block,
            str(exc) if isinstance(exc, Gap) else "watch_invalid_provider_record",
        )
