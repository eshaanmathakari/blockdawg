"""Offline second-interface checks for already reconciled direct token payments."""
from collections import Counter, defaultdict

from reconcile import CHAINS, number, require, token


def same_number(observed, expected):
    try:
        return number(observed) == expected
    except (ValueError, TypeError):
        return False


def indexed_fields(log, expected):
    """Only compare the canonical slot. A similar transfer elsewhere cannot substitute."""
    tx = expected["tx"]
    idx = expected["index"]
    issues = []
    if log.get("transactionHash") != tx or not same_number(log.get("transactionIndex"), idx):
        issues.append("log transaction")
    if not same_number(log.get("logIndex"), expected["sequence"]):
        issues.append("log index")
    if log.get("removed", False) is not False:
        issues.append("removed")
    try:
        actual = token(log)
    except (KeyError, TypeError, ValueError, AttributeError):
        issues.append("invalid Transfer")
    else:
        for field, value in zip(("asset", "from", "to", "raw"), actual, strict=True):
            if value != expected[field]:
                issues.append(field)
    return issues


def compare(rows, chain, used):
    """Reference side is the checked log/receipt pair. Only an exact SQD stream can add support."""
    rpc, dataset = CHAINS[chain]
    rpc_url = f"https://{rpc}.drpc.org"
    stream = f"https://portal.sqd.dev/datasets/{dataset}-mainnet/stream"
    # Always key the observation by log within a transaction. The accounting
    # caller still rejects multiple outgoing payments in one transaction.
    payments, positions, slots = {}, {}, {}
    by_tx, by_height = defaultdict(list), defaultdict(list)
    for p, _ in used:
        tx, b, seq = p["tx"], p["block"], p["sequence"]
        key = tx, seq
        require((b, seq) not in slots and key not in payments, "reused payment identity")
        require(positions.setdefault((b, p["index"]), tx) == tx, "reused transaction position")
        slots[b, seq] = key
        by_height[b].append(key)
        by_tx[tx].append(key)
        payments[key] = p
    receipts, observations = defaultdict(list), []
    for i, rec in enumerate(rows, 1):
        if rec["status"] != 200:
            continue
        q, v = rec["payload"], rec["value"]
        if (rec["provider"], rec["url"]) not in (("dRPC", rpc_url), ("SQD", stream)):
            continue
        require(same_number(rec.get("chainId", chain), chain), "capture chain conflict")
        if rec["provider"] == "dRPC":
            batch = zip(q, v, strict=True) if isinstance(q, list) else [(q, v)]
            for req, value in batch:
                if req["method"] == "eth_getTransactionReceipt" and req["params"][0] in by_tx:
                    receipts[req["params"][0]].append((i, value))
        else:
            for block in v:
                observations.append((i, q, block))

    evidence = {}
    for key, p in payments.items():
        tx = p["tx"]
        require(receipts[tx], "payment receipt absent")
        for _, receipt in receipts[tx]:
            require(number(receipt["status"]) == 1 and receipt["transactionHash"] == tx
                    and number(receipt["blockNumber"]) == p["block"]
                    and number(receipt["transactionIndex"]) == p["index"], "receipt identity")
            log, = [x for x in receipt["logs"] if number(x["logIndex"]) == p["sequence"]]
            require(all(same_number(o.get("chainId", chain), chain) for o in (receipt, log))
                    and log.get("transactionHash", tx) == tx
                    and log.get("blockHash", receipt["blockHash"]) == receipt["blockHash"]
                    and same_number(log.get("blockNumber", p["block"]), p["block"])
                    and same_number(log.get("transactionIndex", p["index"]), p["index"]),
                    "receipt log identity conflict")
            require(log.get("removed") is False and
                    token(log) == (p["asset"], p["from"], p["to"], p["raw"]),
                    "invalid canonical token log")
        evidence[key] = dict(chainId=chain, tx=tx, block=p["block"], blockHash=receipts[tx][0][1]["blockHash"],
                            transactionIndex=p["index"], logIndex=p["sequence"], token=p["asset"],
                            sender=p["from"], receiver=p["to"], raw=str(p["raw"]),
                            receiptRecords=[i for i, _ in receipts[tx]], observations=[])

    # Bound work for heavily overlapping captures. A repeated block can
    # carry a contradictory receipt even when a previous copy matched.
    comparisons = 0
    for i, q, block in observations:
        header = block["header"]
        b = header["number"]
        matches, logs, displaced = defaultdict(list), defaultdict(list), set()
        for top in block.get("transactions", []):
            if "transactionIndex" in top:
                owner = positions.get((b, number(top["transactionIndex"])))
                if owner and top["hash"] != owner:
                    displaced.add(owner)
            if top["hash"] in by_tx:
                matches[top["hash"]].append(top)
        for log in block.get("logs", []):
            pos = number(log["logIndex"])
            tx = log.get("transactionHash")
            targets = {slots.get((b, pos))}
            if (tx, pos) in payments:
                targets.add((tx, pos))
            for target in targets - {None}:
                logs[target].append(log)
        targets = {key for tx in matches for key in by_tx[tx]} | set(logs) | set(by_height.get(b, []))
        comparisons += len(targets)
        require(comparisons <= 100_000, "too many overlapping observations")
        for key in sorted(targets):
            tx = key[0]
            p, row = payments[key], evidence[key]
            issues = ["occupied transaction index"] if tx in displaced else []
            if any("chainId" in obj and not same_number(obj["chainId"], chain)
                   for obj in (q, header, *matches[tx], *logs[key])):
                issues.append("chain")
            if type(b) is not int or b != p["block"] or header.get("hash") != row["blockHash"]:
                issues.append("block")
            if (q.get("type") != "evm" or type(q["fromBlock"]) is not int or
                    type(q["toBlock"]) is not int or not q["fromBlock"] <= b <= q["toBlock"]):
                issues.append("request scope")
            tops, events = matches[tx], logs[key]
            if len(tops) > 1 or len(events) > 1:
                issues.append("duplicate identity")
            for top in tops:
                if (top.get("blockHash", row["blockHash"]) != row["blockHash"] or
                        not same_number(top.get("blockNumber", b), b)):
                    issues.append("transaction block")
                if not same_number(top.get("transactionIndex"), p["index"]):
                    issues.append("transaction index")
                if "status" in top and not same_number(top["status"], 1):
                    issues.append("execution status")
            for event in events:
                if (event.get("blockHash", row["blockHash"]) != row["blockHash"] or
                        not same_number(event.get("blockNumber", b), b)):
                    issues.append("log block")
                issues.extend(indexed_fields(event, p))
            complete = tops and events and "status" in tops[0]
            state = "conflict" if issues else "match" if complete else "missing"
            row["observations"].append(dict(provider="SQD", record=i, state=state, differences=sorted(set(issues))))

    counts = Counter()
    for row in evidence.values():
        states = {o["state"] for o in row["observations"]}
        state = "conflict" if "conflict" in states else "match" if "match" in states else "missing"
        row.update(state=state, interfaces=["dRPC", "SQD"] if state == "match" else ["dRPC"])
        counts[state] += 1
    status = ("conflict" if counts["conflict"] else "missing" if counts["missing"]
              else "matched" if evidence else "no payments")
    return dict(status=status, counts={k: counts[k] for k in ("match", "missing", "conflict")},
                payments=list(evidence.values()),
                scope="Observed Transfer events only. No change to allocation confidence or provenance.")
