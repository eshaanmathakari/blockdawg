"""Bridge stitching adapters around the audited cross-chain correlator."""

try:
    import bridge_correlate as bc
except ImportError:  # pragma: no cover
    from tracer import bridge_correlate as bc


def stitch(transfers, gaps=None):
    """Return normalized transfer legs and explicit unresolved bridge gaps.

    Inputs can contain already-normalized bridge_protocol/correlation ids or
    extractor-shaped records understood by bridge_correlate. Correlations are
    intentionally conservative: absent source/destination logs stay gaps.
    """
    aliases = {
        "oft": bc.PROTOCOL_OFT,
        "layerzero": bc.PROTOCOL_OFT,
        "layerzero-oft": bc.PROTOCOL_OFT,
        "cctp": bc.PROTOCOL_CCTP,
        "cctp-v1": bc.PROTOCOL_CCTP,
        "across": bc.PROTOCOL_ACROSS,
        "across-v3": bc.PROTOCOL_ACROSS,
        "thorchain": bc.PROTOCOL_THORCHAIN,
    }
    rows = [
        {k: v for k, v in dict(t).items() if k != "bridge_correlated"}
        for t in transfers
    ]
    unresolved = []
    # Build typed legs only from complete, explicit protocol correlations. Never
    # synthesize a correlation key from proximity or matching amounts.
    leg_to_row = {}
    sources = []
    destinations = []
    for t in rows:
        cid = t.get("bridge_correlation_id") or t.get("bridgeCorrelationId")
        proto = aliases.get(
            str(t.get("bridge_protocol", "")).lower(), t.get("bridge_protocol")
        )
        if (
            cid
            and proto
            and t.get("tx_hash")
            and t.get("leg_type") in ("bridge_in", "bridge_out")
        ):
            try:
                direction = (
                    "source" if t.get("leg_type") == "bridge_out" else "destination"
                )
                # The normalized transfer contract does not require bridge_contract;
                # use the observed bridge counterparty address when omitted.
                contract = str(
                    t.get("bridge_contract")
                    or (t["to_address"] if direction == "source" else t["from_address"])
                ).lower()
                leg = bc.CrossChainLeg(
                    protocol=proto,
                    direction=direction,
                    chain_id=int(t["chain_id"]),
                    tx=str(t["tx_hash"]),
                    block=int(t["block_number"]),
                    log_index=int(t.get("log_index", 0)),
                    contract=contract,
                    asset=str(t["asset"]),
                    sender=str(t["from_address"]).lower(),
                    recipient=str(t.get("bridge_recipient") or t["to_address"]).lower(),
                    raw_amount=str(t["raw_amount"]),
                    correlation_key=str(cid),
                    source_chain_id=t.get("source_chain_id"),
                    dest_chain_id=t.get("dest_chain_id"),
                    dest_asset=t.get("dest_asset"),
                    expected_amount=t.get("expected_amount"),
                )
                leg_to_row[leg.leg_id] = t
                (sources if direction == "source" else destinations).append(leg)
            except (ValueError, KeyError, TypeError):
                continue
    result = (
        bc.correlate_legs(sources, destinations) if sources or destinations else None
    )
    matched = set()
    if result:
        for hop in result.hops:
            if getattr(hop, "status", None) == "matched":
                matched.add(hop.source.leg_id)
                matched.add(hop.destination.leg_id)
    for lid in matched:
        t = leg_to_row.get(lid)
        if t:
            t["bridge_correlated"] = True
    for t in rows:
        if t.get("leg_type") in ("bridge_out", "bridge_in") and not t.get(
            "bridge_correlated"
        ):
            unresolved.append(
                {
                    "reason": "unmatched_or_ambiguous_bridge_leg",
                    "bridge_protocol": t.get("bridge_protocol"),
                    "timestamp_utc": t.get("timestamp_utc"),
                    "chain_id": t.get("chain_id"),
                    "address": t.get("to_address") or t.get("from_address"),
                    "tx_hash": t.get("tx_hash"),
                }
            )
    return rows, (list(gaps or []) + unresolved)
