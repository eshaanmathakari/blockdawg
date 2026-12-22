"""Receipt-only fee and WETH9 accounting on historical Base. No calls to contracts."""
from collections import deque
import re

RUNTIME = "667c900c2c6da80d452501a9c6332e046384a0c438c3334ce6f71c86dd7b8735"
WETH = "0x4200000000000000000000000000000000000006"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
DEPOSIT = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c"
WITHDRAWAL = "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65"


ECOTONE_START = 1710374401  # 2024-03-14 00:00:01 UTC
ECOTONE_END = 1720627201    # 2024-07-10 16:00:01 UTC (Fjord activation)

# Official OP Stack / Base mainnet activation timestamps (UTC seconds).
# Tuple: (name, start_inclusive, end_exclusive_or_None, allows_operator_fee, operator_fee_formula)
FORK_SCHEDULE = (
    ("ecotone",  1710374401, 1720627201, False, None),
    ("fjord",    1720627201, 1726070401, False, None),
    ("granite",  1726070401, 1736445601, False, None),
    ("holocene", 1736445601, 1746806401, False, None),
    ("isthmus",  1746806401, 1764691201, True,  "isthmus"),
    ("jovian",   1764691201, 1783526401, True,  "jovian"),
    ("karst",    1783526401, None,       True,  "jovian"),
)
FORK_BY_NAME = {entry[0]: entry for entry in FORK_SCHEDULE}
OPERATOR_FEE_SCALAR_MAX = 2**32 - 1
OPERATOR_FEE_CONSTANT_MAX = 2**64 - 1


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def qty(value):
    if type(value) is int and 0 <= value < 2**256:
        return value
    check(type(value) is str and re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]{0,63})", value), "bad quantity")
    return int(value, 16)


def word(value):
    check(type(value) is str and re.fullmatch("0x[0-9a-f]{64}", value), "invalid word")
    return value


def address(topic):
    check(word(topic)[2:26] == "0"*24, "address padding")
    return "0x"+topic[26:]


def fork_for_timestamp(timestamp):
    """Return the Base mainnet fork entry tuple active at unix timestamp t."""
    check(type(timestamp) is int and timestamp >= ECOTONE_START, "outside historical fee schedule")
    for entry in FORK_SCHEDULE:
        _, start, end, _, _ = entry
        if timestamp >= start and (end is None or timestamp < end):
            return entry
    raise ValueError("outside historical fee schedule")


def _resolve_fork(timestamp, schedule):
    if schedule == "ecotone":
        check(ECOTONE_START <= timestamp < ECOTONE_END, "outside historical fee schedule")
        return FORK_BY_NAME["ecotone"]
    entry = fork_for_timestamp(timestamp)
    if schedule == "auto":
        return entry
    check(schedule in FORK_BY_NAME, "unsupported fee schedule")
    check(entry[0] == schedule, "outside historical fee schedule")
    return entry


def operator_fee(receipt, gas_used, fork_entry):
    """Compute exact integer operator fee in wei for the active Base fork."""
    _, _, _, allowed, formula = fork_entry
    raw_scalar = receipt.get("operatorFeeScalar")
    raw_constant = receipt.get("operatorFeeConstant")
    scalar = 0 if raw_scalar is None else qty(raw_scalar)
    constant = 0 if raw_constant is None else qty(raw_constant)
    if not allowed:
        check(scalar == 0 and constant == 0, "unexpected fee components")
        return 0
    check(scalar <= OPERATOR_FEE_SCALAR_MAX and constant <= OPERATOR_FEE_CONSTANT_MAX,
          "unexpected fee components")
    if formula == "isthmus":
        return constant + (gas_used * scalar // 1_000_000)
    if formula == "jovian":
        return constant + (gas_used * scalar * 100)
    raise ValueError("unsupported operator fee formula")


def fees(receipt, block, *, schedule="ecotone"):
    """Ordinary Base user transactions across Ecotone..Karst. Include failed execution.

    Defaults to schedule="ecotone" for strict backwards compatibility with pinned
    Ecotone-only captures. Pass schedule="auto" (or a fork name from FORK_SCHEDULE)
    for Fjord, Granite, Holocene, Isthmus, Jovian, Karst and current receipts.
    """
    t = qty(block["timestamp"])
    fork_entry = _resolve_fork(t, schedule)
    check(qty(receipt["type"]) in (0, 1, 2), "unsupported transaction type")
    check(qty(receipt["status"]) in (0, 1), "invalid receipt status")
    check(qty(receipt["blockNumber"]) == qty(block["number"]) and
          word(receipt["blockHash"]) == word(block["hash"]), "fee block mismatch")
    gas, price = qty(receipt["gasUsed"]), qty(receipt["effectiveGasPrice"])
    base = qty(block["baseFeePerGas"])
    check(gas > 0 and 0 < base <= price, "bad receipt gas or price")
    op_fee = operator_fee(receipt, gas, fork_entry)
    cost = gas * price
    data = None if receipt.get("l1Fee") is None else qty(receipt["l1Fee"])
    result = dict(l2Base=str(gas*base), l2Priority=str(gas*(price-base)), l2Execution=str(cost),
                  l1Data=None if data is None else str(data),
                  total=None if data is None else str(data + cost + op_fee))
    if schedule != "ecotone":
        result["fork"] = fork_entry[0]
        result["operatorFee"] = str(op_fee)
    return result


def event(log, wallet):
    check(log["address"] == WETH, "wrong network asset")
    topics = log["topics"]
    check(type(topics) is list and len(topics) in (2, 3), "malformed event topics")
    kind, a = topics[0], address(topics[1])
    if kind == TRANSFER:
        check(len(topics) == 3, "invalid transfer")
        b = address(topics[2])
        check(wallet in (a, b), "unrelated transfer")
        label = "self" if a == b else "out" if a == wallet else "in"
        peer = b if a == wallet else a
    else:
        check(kind in (DEPOSIT, WITHDRAWAL) and len(topics) == 2 and a == wallet, "unsupported WETH event")
        label, peer = ("deposit" if kind == DEPOSIT else "withdraw"), None
    return (qty(log["blockNumber"]), qty(log["transactionIndex"]), qty(log["logIndex"]),
            word(log["transactionHash"]), word(log["blockHash"]), label, peer, int(word(log["data"]), 16))


def account(events, selected, opening=None, closing=None):
    """Chronological selected-credits-first convention. Keeps the full observed ledger separate."""
    check(selected and all(type(v) is int and 0 < v < 2**256 for v in selected.values()), "invalid credit")
    stack, credits, entries = deque(), {}, []
    observed = 0 if opening is None else qty(opening)
    external = debits = withdrawals = sent = remaining = 0
    previous = None
    seen, positions = set(), set()
    for height, i, j, tx, block, kind, peer, raw in events:
        key = (tx, j)
        check(key not in seen and (height, j) not in positions, "repeated event")
        check(previous is None or ((height, i, j) > previous and
              (height != previous[0] or j > previous[2])), "event order")
        previous = (height, i, j)
        seen.add(key)
        positions.add((height, j))
        draws = []
        if key in selected:
            check(kind == "in" and selected[key] == raw, "credit identity mismatch")
            stack.append(key)
            credits[key] = raw
            remaining += raw
            observed += raw
        elif kind in ("in", "deposit"):
            external += raw
            observed += raw
        elif kind in ("out", "withdraw"):
            observed -= raw
            debits += raw
            left = raw
            while left and stack:
                k = stack[0]
                amount = min(left, credits[k])
                credits[k] -= amount
                remaining -= amount
                left -= amount
                if kind == "withdraw":
                    withdrawals += amount
                else:
                    sent += amount
                draws.append(dict(tx=k[0], log=k[1], raw=str(amount)))
                if not credits[k]:
                    stack.popleft()
        else:
            check(kind == "self", "unknown event")
        if opening is not None:
            check(0 <= remaining <= observed < 2**256, "running balance mismatch")
        entries.append(dict(height=height, blockHash=block, position=i, log=j, tx=tx,
                            operation=kind, peer=peer, raw=str(raw), draws=draws,
                            balance=None if opening is None else str(observed), selectedBalance=str(remaining)))
    check(credits.keys() == selected.keys(), "missing selected event")
    total = sum(selected.values())
    check(total == sent + withdrawals + remaining and sum(credits.values()) == remaining, "nonconservation")
    if closing is not None:
        check(qty(closing) >= remaining, "closing underflow")
        if opening is not None:
            check(observed == qty(closing), "closing mismatch")
    return dict(credits=[dict(tx=h, log=j, raw=str(selected[h,j]), left=str(v)) for (h,j),v in credits.items()],
                ledger=entries, selectedRaw=str(total), otherCredits=str(external), allDebits=str(debits),
                selectedTransferred=str(sent), selectedWithdrawn=str(withdrawals), selectedRemaining=str(remaining),
                opening=None if opening is None else str(opening), closing=None if closing is None else str(closing),
                state="balanced" if None not in (opening, closing) else "missing boundary")



def balance_key(wallet):
    try:
        from Crypto.Hash import keccak
    except ImportError as e:
        raise ValueError("Base balance verification requires pycryptodome") from e
    raw = bytes.fromhex(wallet[2:]).rjust(32, bytes(1)) + (3).to_bytes(32)
    return "0x" + keccak.new(digest_bits=256, data=raw).hexdigest()


def totals(rows):
    amounts = {}
    keys = ["l2Base", "l2Priority", "l2Execution", "l1Data", "total"]
    if any("operatorFee" in x["fees"] for x in rows):
        keys.append("operatorFee")
    for key in keys:
        values = [x["fees"].get(key) for x in rows]
        if key == "operatorFee":
            amounts[key] = str(sum(int(v) for v in values if v is not None))
        else:
            amounts[key] = None if None in values else str(sum(map(int, values)))
    return dict(attempted=len(rows), failed=sum(x["status"] == 0 for x in rows), **amounts)


def receipt_rows(tx, receipt, header, wallet, *, schedule="ecotone"):
    h = word(tx["hash"])
    b, i = qty(header["number"]), qty(tx["transactionIndex"])
    check(receipt and h == receipt["transactionHash"] and
          word(header["hash"]) == receipt["blockHash"] and qty(receipt["blockNumber"]) == b and
          i == qty(receipt["transactionIndex"]) and
          all(tx[k] == receipt[k] for k in ("from", "to")) and
          qty(tx["status"]) == qty(receipt["status"]) in (0, 1), "inconsistent receipt")
    check(re.fullmatch("0x[0-9a-f]{40}", tx["from"]) and
          (tx["to"] is None or re.fullmatch("0x[0-9a-f]{40}", tx["to"])), "transaction address")
    result = []
    for log in receipt["logs"]:
        check(log["removed"] is False and qty(tx["status"]) == 1, "removed or failed event")
        row = event(log, wallet)
        check(row[:2] == (b, i) and row[3:5] == (h, header["hash"]), "log position")
        result.append(row)
    check(result == sorted(result), "receipt event order")
    if tx["from"] != wallet:
        check(result, "unexpected transaction")
        return result, None
    check(all(qty(tx[k]) == qty(receipt[k]) for k in ("gasUsed", "effectiveGasPrice")), "gas disagreement")
    return result, dict(tx=h, height=b, index=i, status=qty(tx["status"]), nonce=qty(tx["nonce"]),
                        fees=fees(receipt, header, schedule=schedule))


def validate_scope(spec):
    check(spec["version"] == "base-weth/1" and spec["chainId"] == 8453 and
          spec["asset"] == WETH and re.fullmatch(r"0x[0-9a-f]{40}", spec["wallet"]), "scope")
    start, ends = spec["first"], spec["cutoffs"]
    check(type(start) is int and start > 0 and type(ends) is list and 1 <= len(ends) <= 2 and
          all(type(x) is int and start <= x < start + 5000 for x in ends) and
          ends == sorted(set(ends)), "block bounds")
    credits = spec["credits"]
    check(type(credits) is list and 1 <= len(credits) <= 256, "credit count")
    selected = {}
    for item in credits:
        check(set(item) == {"tx", "log", "raw"} and type(item["log"]) is int and
              re.fullmatch("[1-9][0-9]{0,77}", item["raw"]), "credit fields")
        key = word(item["tx"]), qty(item["log"])
        check(key not in selected, "repeated selection")
        selected[key] = int(item["raw"])
    return selected


def indexed(blocks, wallet, start, end, rpc, *, schedule="ecotone"):
    previous = start-1
    positions, hashes = set(), set()
    payments, debits = [], []
    for item in blocks:
        head = item["header"]
        height = qty(head["number"])
        check(previous < height <= end, "page order")
        previous = height
        indexed_logs = []
        observed = []
        for log in item.get("logs", []):
            check("removed" not in log and "blockNumber" not in log and "blockHash" not in log,
                  "unexpected index metadata")
            row = event(dict(log, blockNumber=height, blockHash=head["hash"]), wallet)
            indexed_logs.append(row)
        txs = item.get("transactions", [])
        if txs or indexed_logs or height == end:
            hdr = rpc("eth_getBlockByNumber", hex(height), False)
            check(hdr and qty(hdr["number"]) == height and word(hdr["hash"]) == head["hash"]
                  and qty(hdr["timestamp"]) == qty(head["timestamp"]), "block mismatch")
        for tx in txs:
            h, pos = word(tx["hash"]), (height, qty(tx["transactionIndex"]))
            check(h not in hashes and pos not in positions, "duplicate transaction")
            hashes.add(h)
            positions.add(pos)
            events, charge = receipt_rows(tx, rpc("eth_getTransactionReceipt", h), hdr, wallet, schedule=schedule)
            observed.extend(events)
            if charge is not None:
                debits.append(charge)
        check(sorted(indexed_logs) == sorted(observed), "receipt vs stream conflict")
        payments.extend(observed)
    check(previous == end, "history truncated")
    return sorted(payments), sorted(debits, key=lambda row: (row["height"], row["index"]))


def check_logs(wallet, start, end, events, rpc):
    topic = "0x" + wallet[2:].zfill(64)
    complete = True
    for topics, kinds in [([[TRANSFER, DEPOSIT, WITHDRAWAL], topic], ("out", "self", "deposit", "withdraw")),
                          ([TRANSFER, None, topic], ("in", "self"))]:
        for lo in range(start, end+1, 100):
            hi = min(lo+99, end)
            logs = rpc("eth_getLogs", dict(fromBlock=hex(lo), toBlock=hex(hi), address=WETH, topics=topics))
            if logs is None:
                complete = False
                continue
            check(type(logs) is list and all(log["removed"] is False for log in logs), "removed filter event")
            expected = [e for e in events if lo <= e[0] <= hi and e[5] in kinds]
            check(sorted(event(log, wallet) for log in logs) == expected, "log filter disagreement")
    return complete


def review(spec, blocks, rpc, *, schedule="ecotone"):
    selected = validate_scope(spec)
    start, ends, wallet = spec["first"], spec["cutoffs"], spec["wallet"]
    check(qty(rpc("eth_chainId")) == 8453 and qty(rpc("eth_blockNumber")) > ends[-1]+64, "chain or depth")
    events, fees_paid = indexed(blocks, wallet, start, ends[-1], rpc, schedule=schedule)
    full = check_logs(wallet, start, ends[-1], events, rpc)
    boundaries = {}
    for n in [start-1, *ends]:
        tag = hex(n)
        header = rpc("eth_getBlockByNumber", tag, False)
        check(header and qty(header["number"]) == n, "unsupported boundary")
        try:
            _resolve_fork(qty(header["timestamp"]), schedule)
        except ValueError as exc:
            raise ValueError("unsupported boundary") from exc
        nonce = rpc("eth_getTransactionCount", wallet, tag)
        runtime = rpc("eth_getCode", WETH, tag)
        balance = None
        if runtime is not None:
            check(runtime == RUNTIME, "unexpected WETH9 layout")
            data = rpc("eth_getStorageAt", WETH, balance_key(wallet), tag)
            if data is not None:
                balance = int(word(data), 16)
        boundaries[n] = dict(height=n, blockHash=word(header["hash"]), timestamp=qty(header["timestamp"]),
                             balance=None if balance is None else str(balance),
                             nonce=None if nonce is None else qty(nonce))
    heights = list(boundaries.values())
    check(all(a["timestamp"] < b["timestamp"] for a, b in zip(heights, heights[1:])), "boundary order")
    windows = []
    opening = boundaries[start-1]
    for n in ends:
        close = boundaries[n]
        payments = [e for e in events if e[0] <= n]
        current = {(e[3], e[2]): selected[e[3], e[2]] for e in payments if (e[3], e[2]) in selected}
        if n == ends[-1]:
            check(current == selected, "missing selected credit")
        ledger = account(payments, current, *(None if v["balance"] is None else int(v["balance"])
                                             for v in [opening, close]))
        charges = [x for x in fees_paid if x["height"] <= n]
        count = len(charges)
        known = opening["nonce"] is not None and close["nonce"] is not None
        if known:
            check(close["nonce"] == opening["nonce"]+count and
                  all(x["nonce"] == opening["nonce"]+i for i, x in enumerate(charges)), "external nonce mismatch")
        costs = totals(charges)
        selected_txs = {h for h, _ in current}
        subset = totals([x for x in charges if x["tx"] in selected_txs])
        gaps = [label for ok, label in ((known, "nonce boundary"), (full, "two log filters"),
                (ledger["state"] == "balanced", "WETH state"), (costs["total"] is not None, "L1 fees")) if not ok]
        windows.append(dict(status="partial" if gaps else "reconciled", missing=gaps,
                            start=opening, end=close, weth=ledger, senderFees=costs, charges=charges,
                            senderFeesOnSelectedTx=subset, logFiltersMatched=full, nonceMatched=True if known else None))
    return windows
