"""Ethereum historical evidence: enumerate observations, then check them."""
import re
from collections import Counter

TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def require(condition, reason="provider disagreement"):
    if not condition:
        raise ValueError(reason)


def word(value, size=64):
    require(isinstance(value, str) and re.fullmatch(f"0x[0-9a-fA-F]{{{size}}}", value),
            "invalid address or hash")
    return value.lower()


def addr(x):
    return word(x, 40)


def qty(x):
    if isinstance(x, str):
        require(re.fullmatch(r"(0x[0-9a-fA-F]+|[0-9]+)", x), "invalid quantity")
        x = int(x, 16 if x.startswith("0x") else 10)
    require(type(x) is int and 0 <= x < 2**256, "invalid quantity")
    return x


def location(o, index="transactionIndex"):
    return (qty(o["blockNumber"]), qty(o[index]), word(o["blockHash"]))


def pair(o):
    return addr(o["from"]), addr(o["to"])


def transfer_logs(rows, h, loc, tokens, indexed=False):
    events = {}
    seen = set()
    for log in rows:
        require(word(log["transactionHash"]) == h and word(log["blockHash"]) == loc[2]
                and qty(log["blockNumber"]) == loc[0])
        if not indexed:
            require(log["removed"] is False and qty(log["transactionIndex"]) == loc[1],
                    "removed or misplaced event")
        i = qty(log["logIndex"])
        require(i not in seen, "duplicate log index")
        seen.add(i)
        token = addr(log["address"])
        topics = log["topics"]
        if token not in tokens or not topics or word(topics[0]) != TRANSFER:
            continue
        require(len(topics) == 3 and all(word(x).startswith("0x" + "0"*24) for x in topics[1:]),
                "unsupported Transfer shape")
        source, target = [addr("0x" + x[-40:]) for x in topics[1:]]
        events[f"log:{i}"] = (token, source, target, int(word(log["data"]), 16))
    return events


def discover(row, tokens):
    """Only successful value-changing calls and standard Transfer events."""
    tx, r, h = row["tx"], row["receipt"], word(row["hash"])
    loc = location(r)
    require(word(r["transactionHash"]) == h == word(tx["hash"]))
    require(pair(r) == pair(tx) and loc[:2] == (qty(tx["blockNumber"]), qty(tx["transactionIndex"])))
    if "blockHash" in tx:
        require(location(tx) == loc)
    if "chainId" in tx:
        require(qty(tx["chainId"]) == 1, "wrong chain")
    require(qty(r["status"]) == 1, "failed execution or missing success")
    require(qty(r["type"]) in (0, 1, 2, 3, 4), "unsupported fee type")
    fee = qty(r["gasUsed"]) * qty(r["effectiveGasPrice"])
    if qty(r["type"]) == 3:
        fee += qty(r["blobGasUsed"]) * qty(r["blobGasPrice"])
    events = {}
    if qty(tx["value"]):
        events["outer"] = ("ETH", *pair(tx), qty(tx["value"]))
    if row["kind"] != "window":
        events.update(transfer_logs(r["logs"], h, loc, tokens))
    if row["kind"] != "seed":
        return loc, fee, events
    frames = {}
    for t in row["trace"]:
        p = tuple(qty(n) for n in t["traceAddress"])
        require(p not in frames, "duplicate trace")
        require(word(t["transactionHash"]) == h and location(t, "transactionPosition") == loc)
        frames[p] = t
    require(() in frames, "missing trace root")
    failed = set()
    for p, t in sorted(frames.items()):
        count = qty(t["subtraces"])
        require(count <= len(frames) and all(p+(i,) in frames for i in range(count)),
                "incomplete trace")
        if p:
            require(p[:-1] in frames and p[-1] < qty(frames[p[:-1]]["subtraces"]),
                    "orphan trace")
        if t.get("error") or p[:-1] in failed:
            require(p, "failed root")
            failed.add(p)
            continue
        require(t["executed"] is True, "missing trace result")
        a = t["action"]
        require(t["type"] == "call" and a["callType"] in ("call", "staticcall", "delegatecall"),
                "unsupported trace operation")
        if not p:
            require(pair(tx) == pair(a) and qty(tx["value"]) == qty(a["value"])
                    and a["callType"] == "call")
        elif a["callType"] == "call" and qty(a["value"]):
            events["trace:" + ".".join(map(str, p))] = ("ETH", *pair(a), qty(a["value"]))
    return loc, fee, events


def corroborate(row, loc, events, tokens, live):
    h, r, tx = row["hash"], row["receipt"], row["tx"]
    if live:
        require(row["sources"] == sorted(["canonical", "chain", "finalized", "receipt",
                                         "transaction", "trace", "secondReceipt", "secondTx",
                                         "secondTrace"]), "incomplete source list")
        header = row["header"]
        require((qty(header["number"]), word(header["hash"])) == (loc[0], loc[2])
                and word(header["transactions"][loc[1]]) == h, "canonical block mismatch")
    elif "block" in row:
        require((qty(row["block"]["height"]), word(row["block"]["hash"])) == (loc[0], loc[2]))
    if row["kind"] == "window" or live:
        for other in [row["peerTx"]] + ([row["extraTx"]] if "extraTx" in row else []):
            if "chainId" in other:
                require(qty(other["chainId"]) == 1, "wrong network at peer")
            require(location(other) == loc and pair(other) == pair(tx) and word(other["hash"]) == h
                    and qty(other["value"]) == qty(tx["value"]))
        if not live:
            for other in (tx, row["peerTx"]):
                require(qty(other["isError"]) == 0 and qty(other["txreceipt_status"]) == 1
                        and qty(other["gasUsed"]) == qty(r["gasUsed"])
                        and qty(other["gasPrice"]) == qty(r["effectiveGasPrice"]))
    if "peer" in row or row["kind"] == "seed":
        peer = row["peer"]
        require(location(peer) == loc and word(peer["transactionHash"]) == h and pair(peer) == pair(r))
        for field in ("status", "gasUsed", "effectiveGasPrice", "type", "blobGasUsed", "blobGasPrice"):
            if field in r or field in peer:
                require(qty(peer[field]) == qty(r[field]))
    if row["kind"] != "window":
        indexed = row["kind"] == "token"
        peer_logs = row["peerLogs"] if indexed else row["peer"]["logs"]
        require(transfer_logs(peer_logs, h, loc, tokens, indexed) ==
                {k: v for k, v in events.items() if k.startswith("log:")})
    if row["kind"] == "seed":
        movements = Counter(v for k, v in events.items() if k.startswith("trace:"))
        for records in [row["other"]] + ([row["additional"]] if "additional" in row else []):
            require(len(records) < 100, "incomplete pagination")
            observed = Counter()
            for t in records:
                require(qty(t["blockNumber"]) == loc[0])
                if qty(t["isError"]) == 0 and qty(t["value"]):
                    require(t["type"] == "call", "unsupported peer operation")
                    observed[("ETH", *pair(t), qty(t["value"]))] += 1
            require(observed == movements, "internal transfer disagreement")


def validate_seed(seed):
    word(seed["tx"])
    addr(seed["focus"])
    require(re.fullmatch(r"[A-Za-z0-9 .-]{1,64}", seed["case"]), "invalid case")
    require(re.fullmatch(r"https://[A-Za-z0-9.-]+/[A-Za-z0-9_./%-]*", seed["lead"]), "invalid lead")
    require(isinstance(seed["tokens"], list), "tokens must be an explicit list")
    require(seed["focus"] == addr(seed["focus"]) and seed["tx"] == word(seed["tx"])
            and all(t == addr(t) for t in seed["tokens"]), "use lowercase seed identifiers")
    require(set(seed).issubset({"tx", "focus", "tokens", "case", "lead", "tokenTx"}),
            "unknown manifest fields")
    return set(seed["tokens"])


def analyze(bundle, end=False):
    seed = bundle["seed"]
    tokens = validate_seed(seed)
    focus = addr(seed["focus"])
    live = bundle["mode"] == "public-rpc"
    require(live or bundle["mode"] == "saved-bybit", "unknown input mode")
    require(not live or not end, "block-end option only applies to a saved window")
    warnings = ["Gateway agreement does not establish independent upstreams.",
                "Unknown provenance after pooling. No ownership or onward allocation inferred.",
                "Only listed transfers are covered. No swaps, bridges, rebases or total loss estimate."]
    issues = [key + " " + v["error"] for key, v in bundle["sources"].items() if "error" in v]
    if not live:
        issues.append("No finalized header or full canonical membership proof in saved capture.")
        warnings.append("ETH window covers outer principal and sender fees only. Token scope is one receipt.")
    else:
        warnings.append("Single transaction only. No address history. Trace paths from dRPC only.")
    rows, fees, seen, positions, rejected = [], [], {}, set(), []
    cutoff = None
    if not live:
        scope = bundle["window"]
        start, stop = qty(scope["start"]), qty(scope["stop"])
        require(start <= stop, "invalid saved window")
        cutoff = (stop, None if end else qty(scope["position"]))
    final = bundle.get("finalized")
    if bundle.get("chain") != "0x1" or not bundle.get("records"):
        issues.append("Missing Ethereum evidence or wrong network.")
    else:
        for row in bundle["records"]:
            h = word(row["hash"])
            if h in seen:
                require(row == seen[h], "conflicting duplicate")
                warnings.append("Identical duplicate ignored " + h)
                continue
            seen[h] = row
            try:
                kind = row["kind"]
                require(kind in ("seed", "window", "token") and (not live or kind == "seed"),
                        "out of scope")
                if kind != "window":
                    require(h == seed["tx" if kind == "seed" else "tokenTx"], "unexpected seed")
                require(row["sources"] and all(k in bundle["sources"] for k in row["sources"]),
                        "missing provenance")
                loc, fee, candidates = discover(row, tokens)
                require(loc[:2] not in positions, "duplicate position")
                positions.add(loc[:2])
                if not live:
                    require(start <= loc[0] <= stop, "outside window")
                corroborate(row, loc, candidates, tokens, live)
                if live:
                    cutoff = loc[:2]
                    if (not final or qty(final["number"]) < loc[0] or not word(final["hash"])
                            or (qty(final["number"]) == loc[0] and word(final["hash"]) != loc[2])):
                        issues.append("Missing or insufficient finalized height.")
                tx = row["tx"]
                base = dict(tx=h, block=loc[0], position=loc[1], blockHash=loc[2],
                            sources=sorted(row["sources"]), link="https://etherscan.io/tx/" + h)
                if kind == "window":
                    require(focus in pair(tx), "unrelated window transaction")
                fees.append(dict(**base, payer=addr(tx["from"]), wei=str(fee),
                                 outerWei=str(qty(tx["value"]))))
                for key, (asset, source, target, amount) in candidates.items():
                    relation = ("self" if source == target == focus else
                                "send" if source == focus else
                                "other credit" if target == focus and kind == "window" else
                                "seed credit" if target == focus else "context")
                    rows.append(dict(**base, id=f"1:{h}:{key}", location=key, asset=asset,
                                     source=source, target=target, raw=str(amount), relation=relation))
            except (ValueError, KeyError, IndexError, TypeError, AttributeError) as e:
                reason = str(e) if type(e) is ValueError else "missing or malformed evidence"
                rejected.append(dict(tx=h, reason=reason, link="https://etherscan.io/tx/" + h))
                issues.append(h + " " + reason)
    if seed["tx"] not in seen or (not live and (seed["tokenTx"] not in seen or len(seen) != qty(scope["count"]))):
        issues.append("Incomplete transaction set.")
    if not rows:
        issues.append("No corroborated movements.")
    elif not any(focus in (x["source"], x["target"]) and x["tx"] == seed["tx"] for x in rows):
        issues.append("Seed does not show a corroborated movement for this address.")

    def included(x):
        return live or end or (x["block"], x["position"]) <= cutoff

    def order(x):
        return x["block"], x["position"], x.get("id", "")

    fees.sort(key=order)
    rows.sort(key=order)
    selected = list(filter(included, rows))
    paid = list(filter(included, fees))

    def totals(moves, costs):
        values = Counter()
        for x in moves:
            if x["asset"] == "ETH":
                values[x["relation"]] += int(x["raw"])
        return dict(seedWei=str(values["seed credit"]), otherCreditsWei=str(values["other credit"]),
                    sendsWei=str(values["send"]),
                    feeWei=str(sum(int(x["wei"]) for x in costs if x["payer"] == focus)))

    sums = totals(selected, paid)
    balances = {}
    if not live:
        opening, after, closing = (qty(bundle["balances"][k]) for k in ("opening", "after-seed", "end-of-block"))

        def net(s):
            return opening + int(s["seedWei"]) + int(s["otherCreditsWei"]) - int(s["sendsWei"]) - int(s["feeWei"])

        balances = dict(opening=str(opening), seedBlockEnd=str(after), calculatedAtCutoff=str(net(sums)),
                        calculatedBlockEnd=str(net(totals(rows, fees))), observedBlockEnd=str(closing))
        if net(totals(rows, fees)) != closing or opening + int(sums["seedWei"]) != after:
            issues.append("Balances do not reconcile. Totals are partial.")
    return dict(schema="blockdawg.ethereum.v1", revision=1, visibility="private", chain=1,
                case=seed["case"], scope=seed, mode=bundle["mode"],
                cutoff=None if cutoff is None else dict(block=cutoff[0], position=cutoff[1]),
                status="held" if issues else "corroborated subset", issues=sorted(set(issues)),
                boundaries=warnings, pagination=bundle["pagination"], sources=bundle["sources"],
                finalized=final, ledger=selected, fees=paid, totals=sums, balances=balances,
                excluded=[x for x in rows if not included(x)], rejected=rejected,
                corrections=[], supersedes=None)
