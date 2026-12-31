"""Conservative decoding of supported DEX swap logs from successful EVM receipts."""

import re

from .live_orchestrator import Gap, _int

# Uniswap V2 Pair Swap(address,uint256,uint256,uint256,uint256,address)
V2_SWAP = "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822"
# Uniswap V3 Pool Swap(address,address,int256,int256,uint160,uint128,int24)
V3_SWAP = "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67"


# Curve TokenExchange and TokenExchangeUnderlying (int128 coin IDs).
CURVE = "0x8b3e96f2b889fa771c53c981b40daf005f63f637f1869f707052d15a3dd97140"
UNDERLYING = "0xd013ca23e77a65003c2c659c5442c00c805371b7fc1ebd4c206c41d1536bd90b"
# Event families, never an attribution to the operator of the emitting contract.
FAMILIES = {
    V2_SWAP: "uniswap_v2",
    V3_SWAP: "uniswap_v3",
    CURVE: "curve",
    UNDERLYING: "curve_underlying",
}


def _legs(sig, values):
    if sig == V2_SWAP:
        received = [(i, v) for i, v in enumerate(values[:2]) if v]
        paid = [(i, v) for i, v in enumerate(values[2:]) if v]
        if len(received) != 1 or len(paid) != 1:
            raise Gap("ambiguous_swap")
        (src, spent), (dst, out) = received[0], paid[0]
    elif sig == V3_SWAP:
        a, b = values[:2]
        if a * b >= 0:
            raise Gap("ambiguous_swap")
        src, spent, dst, out = (0, a, 1, -b) if a > 0 else (1, b, 0, -a)
    else:
        src, spent, dst, out = values
        if max(src, dst) >= 1 << 127:
            raise Gap("invalid_coin_index")
    if src == dst or not spent or not out:
        raise Gap("ambiguous_swap")
    return {
        "token_in_index": src,
        "token_out_index": dst,
        "amount_in_raw": str(spent),
        "amount_out_raw": str(out),
    }


def decode_receipt(receipt, *, tx=None):
    """Return supported swap evidence; malformed/failed receipts raise Gap.

    This identifies event signatures only. It does not assign token identities or
    claim a router/pool identity beyond the observed emitting address.
    """
    try:
        if _int(receipt["status"]) != 1:
            raise Gap("failed_receipt")
        txhash = receipt["transactionHash"].lower()
        if tx is not None and tx.lower() != txhash:
            raise Gap("receipt_transaction_mismatch")
        out = []
        for log in receipt.get("logs", []):
            topics = log.get("topics", [])
            if not topics:
                continue
            sig = topics[0].lower()
            if sig not in FAMILIES:
                continue
            if (
                log.get("removed")
                or log.get("transactionHash", txhash).lower() != txhash
                or not re.fullmatch("0x[0-9a-f]{64}", txhash)
                or not re.fullmatch("0x[0-9a-fA-F]{40}", log["address"])
                or (
                    "blockNumber" in receipt
                    and _int(log["blockNumber"]) != _int(receipt["blockNumber"])
                )
            ):
                raise Gap("inconsistent_swap_log")
            data = log.get("data", "0x")
            if (
                not isinstance(data, str)
                or not re.fullmatch("0x[0-9a-fA-F]+", data)
                or (len(data) - 2) % 64
            ):
                raise Gap("malformed_swap_log")
            words = [data[i : i + 64] for i in range(2, len(data), 64)]
            need = 5 if sig == V3_SWAP else 4
            if len(words) != need:
                raise Gap("malformed_swap_log")
            vals = []
            for w in words[:need]:
                n = int(w, 16)
                if sig == V3_SWAP and len(vals) < 2 and n >= 1 << 255:
                    n -= 1 << 256
                vals.append(str(n))
            out.append(
                dict(
                    protocol=FAMILIES[sig],
                    **_legs(sig, list(map(int, vals))),
                    tx_hash=txhash,
                    log_index=_int(log["logIndex"]),
                    block_number=_int(log["blockNumber"]),
                    pool=log["address"].lower(),
                    event_topic=sig,
                    amounts=vals,
                    evidence="receipt_log",
                )
            )
        return out
    except (KeyError, TypeError, ValueError, AttributeError):
        raise Gap("invalid_swap_receipt") from None
