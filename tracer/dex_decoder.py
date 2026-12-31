"""Conservative decoding of supported DEX swap logs from successful EVM receipts."""

import re
from fractions import Fraction

from .live_orchestrator import Gap, _int
from .networks import NETWORKS
from .open_labels import TOKENS

# Uniswap V2 Pair Swap(address,uint256,uint256,uint256,uint256,address)
V2_SWAP = "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822"
# Uniswap V3 Pool Swap(address,address,int256,int256,uint160,uint128,int24)
V3_SWAP = "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67"


# Curve TokenExchange and TokenExchangeUnderlying (int128 coin IDs).
CURVE = "0x8b3e96f2b889fa771c53c981b40daf005f63f637f1869f707052d15a3dd97140"
UNDERLYING = "0xd013ca23e77a65003c2c659c5442c00c805371b7fc1ebd4c206c41d1536bd90b"
# IVault.Swap, 1inch Swapped (V2/V3), 0x Exchange Proxy events.
BALANCER_SWAP = "0x2170c741c41531aec20e7c107c24eecfdd15e69c9bb0a8dd37b1840b9e0b207b"
ONEINCH_SWAPPED = "0xd6d4f5681c246c9f42c203e287975af1601f8df8035a9251f79aab5c8f09e2f8"
ONEINCH_V2 = "0x76af224a143865a50b41496e1a73622698692c565c1214bc862f18e22d829c5e"
TRANSFORMED_ERC20 = "0x0f6672f78a59ba8e5e5b5d38df3ebc67f3c792e2c9259b8d97d7f00dd78ba1b3"
RFQ_ORDER_FILLED = "0x829fa99d94dc4636925b38632e625736a614c154d55006b7ab6bea979c210c32"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
DEPOSIT = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c"
WITHDRAWAL = "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65"
# Event families, never an attribution to the operator of the emitting contract.
FAMILIES = {
    BALANCER_SWAP: "balancer_v2",
    ONEINCH_SWAPPED: "1inch",
    ONEINCH_V2: "1inch",
    TRANSFORMED_ERC20: "0x",
    RFQ_ORDER_FILLED: "0x",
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


def _address(word):
    if not re.fullmatch("0x0{24}[0-9a-fA-F]{40}", word):
        raise Gap("ambiguous_swap")
    return "0x" + word[-40:].lower()


def _decode(sig, topics, words):
    if sig in (V2_SWAP, V3_SWAP, CURVE, UNDERLYING):
        return _legs(sig, list(map(int, words)))
    data = ["0x" + f"{int(v):064x}" for v in words]
    args = topics[1:]
    extras = {}
    if sig == BALANCER_SWAP and len(args) == 3:
        if not re.fullmatch("0x[0-9a-fA-F]{64}", args[0]):
            raise Gap("ambiguous_swap")
        extras["pool_id"] = args[0].lower()
        src, dst = args[1:]
        amount, result = words
    elif sig in (ONEINCH_SWAPPED, ONEINCH_V2):
        # Some versions index the first three addresses. Only a full
        # ABI layout is accepted, never a search for amounts in data.
        sender, src, dst, receiver = (args + data)[:4]
        extras.update(payer=_address(sender), beneficiary=_address(receiver))
        amount, result = words[-2:] if sig == ONEINCH_SWAPPED else words[2:4]
        if sig == ONEINCH_V2 and int(amount) > int(words[1]):
            raise Gap("ambiguous_swap")
    elif sig == TRANSFORMED_ERC20 and len(args) == 1:
        taker = _address(args[0])
        extras.update(payer=taker, beneficiary=taker)
        src, dst = data[:2]
        amount, result = words[2:4]
    elif sig == RFQ_ORDER_FILLED and not args:
        taker = _address(data[2])
        extras.update(payer=taker, beneficiary=taker, maker=_address(data[1]))
        dst, src = data[3:5]
        amount, result = words[5:7]
        if max(int(amount), int(result)) >= 2**128:
            raise Gap("ambiguous_swap")
    else:
        raise Gap("ambiguous_swap")
    src, dst = _address(src), _address(dst)
    if src == dst or not int(amount) or not int(result):
        raise Gap("ambiguous_swap")
    return dict(
        token_in=src,
        token_out=dst,
        amount_in_raw=amount,
        amount_out_raw=result,
        **extras,
    )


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
                or (
                    "blockHash" in receipt
                    and log.get("blockHash", receipt["blockHash"])
                    != receipt["blockHash"]
                )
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
            need = {
                V3_SWAP: 5,
                BALANCER_SWAP: 2,
                ONEINCH_V2: 7,
                ONEINCH_SWAPPED: 6 if len(topics) == 1 else 3,
                RFQ_ORDER_FILLED: 8,
            }.get(sig, 4)
            if (sig == ONEINCH_V2 and len(topics) != 4) or (
                sig == ONEINCH_SWAPPED and len(topics) not in (1, 4)
            ):
                raise Gap("ambiguous_swap")
            if len(words) != need:
                raise Gap("malformed_swap_log")
            vals = []
            for w in words[:need]:
                n = int(w, 16)
                if sig == V3_SWAP and len(vals) < 2 and n >= 1 << 255:
                    n -= 1 << 256
                vals.append(str(n))
            indexed = {}
            if sig in (V2_SWAP, V3_SWAP) and len(topics) > 1:
                if len(topics) != 3:
                    raise Gap("ambiguous_swap")
                indexed.update(
                    sender=_address(topics[1]), recipient=_address(topics[2])
                )
            if sig in (CURVE, UNDERLYING) and len(topics) > 1:
                if len(topics) != 2:
                    raise Gap("ambiguous_swap")
                indexed.update(buyer=_address(topics[1]))
            out.append(
                dict(
                    **indexed,
                    protocol=FAMILIES[sig],
                    **_decode(sig, topics, vals),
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


def _movement_logs(receipt, chain, event):
    transfers, wraps = [], []
    indices = {event["log_index"]}
    for log in receipt["logs"]:
        topics = log.get("topics") or []
        if not topics or topics[0].lower() not in (TRANSFER, DEPOSIT, WITHDRAWAL):
            continue
        sig = topics[0].lower()
        token = log["address"].lower()
        if sig != TRANSFER and (
            chain not in (1, 42161, 8453) or TOKENS.get((chain, token)) != "WETH"
        ):
            continue
        # ERC721 uses the same topic with an indexed token ID.
        if sig == TRANSFER and len(topics) == 4 and log.get("data") == "0x":
            continue
        index = _int(log["logIndex"])
        if (
            log.get("removed")
            or index in indices
            or log.get("transactionHash", event["tx_hash"]).lower() != event["tx_hash"]
            or _int(log["blockNumber"]) != event["block_number"]
            or (
                "blockHash" in receipt
                and log.get("blockHash", receipt["blockHash"]) != receipt["blockHash"]
            )
            or not re.fullmatch("0x[0-9a-f]{40}", token)
            or not re.fullmatch("0x[0-9a-fA-F]{64}", log["data"])
            or len(topics) != (3 if sig == TRANSFER else 2)
        ):
            raise Gap("ambiguous_swap")
        indices.add(index)
        quantity = str(_int(log["data"]))
        if sig == TRANSFER:
            transfers.append(
                (token, _address(topics[1]), _address(topics[2]), quantity, index)
            )
        else:
            wraps.append((token, _address(topics[1]), sig, quantity, index))
    return transfers, wraps


def _one(matches):
    if len(matches) != 1:
        raise Gap("ambiguous_swap")
    return matches[0]


def _pair(event, transfers):
    def matches(row, incoming):
        token, src, dst, quantity, _ = row
        side = "in" if incoming else "out"
        if quantity != event[f"amount_{side}_raw"] or token != event.get(
            "token_" + side, token
        ):
            return False
        wallet, counterparty = (src, dst) if incoming else (dst, src)
        if event.get("payer"):
            return wallet == event[
                "payer" if incoming else "beneficiary"
            ] and counterparty == event.get("maker", counterparty)
        return counterparty == event["pool"]

    incoming = _one([t for t in transfers if matches(t, True)])
    outgoing = _one([t for t in transfers if matches(t, False)])
    if (
        incoming[0] == outgoing[0]
        or incoming[1] == incoming[2]
        or outgoing[1] == outgoing[2]
    ):
        raise Gap("ambiguous_swap")
    if event["event_topic"] in (V2_SWAP, V3_SWAP):
        if event.get("recipient") != outgoing[2] or (incoming[0] < outgoing[0]) != (
            event["token_in_index"] == 0
        ):
            raise Gap("ambiguous_swap")
    if (
        event["event_topic"] in (CURVE, UNDERLYING)
        and event.get("buyer") != incoming[1]
    ):
        raise Gap("ambiguous_swap")
    if any(
        int(address, 16) == 0
        for movement in (incoming, outgoing)
        for address in movement[:3]
    ):
        raise Gap("ambiguous_swap")
    return incoming, outgoing


def conversions(receipt, chain_id):
    """Collapse a unique, exact swap pair. Never infer internal ETH payouts.

    A canonical WETH deposit can prove native input when the funding call
    paid the depositing router exactly. Withdrawal proves only the address
    that withdrew, not where a router sent the subsequent ETH.
    """
    if type(chain_id) is not int or chain_id not in NETWORKS:
        raise ValueError("chain_id")
    try:
        events = decode_receipt(receipt)
        if not events:
            return []
        event = _one(events)
        transfers, wraps = _movement_logs(receipt, chain_id, event)
        incoming, outgoing = _pair(event, transfers)
        src, payer, _, amount, index_in = incoming
        dst, _, beneficiary, result, index_out = outgoing
        native = NETWORKS[chain_id].native
        meta = {}
        for token, wallet, sig, value, index in wraps:
            if sig == DEPOSIT and (token, wallet, value) == (
                incoming[0],
                incoming[1],
                amount,
            ):
                if index >= index_in or "wrapped_log_index" in meta:
                    raise Gap("ambiguous_swap")
                if (
                    receipt.get("to", "").lower() == payer
                    and _int(receipt.get("value", 0)) == int(value)
                    and re.fullmatch("0x[0-9a-fA-F]{40}", receipt.get("from", ""))
                ):
                    meta.update(wrapped_log_index=index_in, deposit_log_index=index)
                    src, payer, index_in = native, receipt["from"].lower(), -1
            if sig == WITHDRAWAL and (token, wallet, value) == (
                outgoing[0],
                beneficiary,
                result,
            ):
                if index <= index_out or "withdrawal_log_index" in meta:
                    raise Gap("ambiguous_swap")
                meta["withdrawal_log_index"] = index
                dst = native
        if src == dst:
            raise Gap("ambiguous_swap")
        ratio = Fraction(int(result), int(amount))

        def describe(token):
            if token == native:
                return native, 18
            if chain_id == 1 and token == "0xdac17f958d2ee523a2206206994597c13d831ec7":
                return "USDT", 6
            symbol = TOKENS.get((chain_id, token))
            if symbol:
                return symbol, 6 if symbol == "USDC" else 18
            # Raw units only until the caller obtains an on-chain decimals result.
            meta.setdefault("unknown_decimals", []).append(token)
            return token, 0

        sym, decimals = describe(src)
        sym_out, decimals_out = describe(dst)
        meta.update(
            protocol=event["protocol"],
            pool_address=event["pool"],
            token_in=src,
            token_out=dst,
            amount_in_raw=amount,
            amount_out_raw=result,
            exact_ratio_num=str(ratio.numerator),
            exact_ratio_den=str(ratio.denominator),
            asset_out_symbol=sym_out,
            decimals_out=decimals_out,
            input_log_index=index_in,
            output_log_index=index_out,
            event_topic=event["event_topic"],
        )
        if "pool_id" in event:
            meta["pool_id"] = event["pool_id"]
        return [
            dict(
                chain_id=chain_id,
                tx_hash=event["tx_hash"],
                block_number=event["block_number"],
                log_index=event["log_index"],
                leg_type="dex_swap",
                from_address=payer,
                to_address=beneficiary,
                asset=src,
                asset_symbol=sym,
                decimals=decimals,
                raw_amount=amount,
                metadata=meta,
            )
        ]
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, Gap):
        raise Gap("ambiguous_swap") from None
