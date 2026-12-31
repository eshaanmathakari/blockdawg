"""Bounded read-only observation polling for active trace wallet watches."""

from .live_orchestrator import Client, Gap, _int, _row


def classify_edge(edge):
    kinds = {"dex_swap": "dex_swap_detected", "bridge_in": "bridge_exit_detected"}
    return kinds.get(edge.get("leg_type")) if edge.get("tx_hash") else None


def poll_node(node, after_block, *, request_budget=12):
    """Read at most four new blocks for one watched node; never submits a transaction."""
    chain = node.get("chain_id")
    address = (node.get("address") or "").lower()
    asset = (node.get("metadata") or {}).get("asset")
    if type(chain) is not int or not address or not asset:
        return [], after_block, "watch_node_missing_chain_address_or_asset"
    client = Client(request_budget, lambda: False)
    try:
        head = _int(client.rpc(chain, "eth_blockNumber", []))
        start = max(0, after_block + 1)
        if start > head:
            return [], after_block, None
        end = min(head, start + 3)
        rows, full = client.history(chain, address, asset, start, end)
        events = []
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
                events.append(observed)
        # A full page may have omitted data, so retain its cursor and surface no false completeness.
        return (
            events,
            (after_block if full else end),
            ("watch_transfer_page_truncated" if full else None),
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
