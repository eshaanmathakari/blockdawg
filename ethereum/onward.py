"""Replay bounded discovery and verify each selected transaction. No network."""
import argparse
import json
from collections import Counter
from pathlib import Path

from capture import DRPC
from evidence import addr, location, pair, qty, require, transfer_logs, word
from history import (BAD, MAX_CALLS, MAX_TX, MIN_AGE, PAGES, PAGE_SIZE, URLS,
                     digest, discover_history, scope, streams)
from report import encode, markdown

GLOBAL = ["chain", "final", "seedBlock", "cutoffBefore", "cutoffAfter"]


def rpc(tape, key, method, params):
    entry = tape["reads"].get(key)
    require(entry and entry.get("http") == 200 and not entry.get("error")
            and entry.get("value") is not None, "missing RPC record " + key)
    require(entry["url"] == DRPC and entry["method"] == method and entry["params"] == params,
            "wrong RPC request " + key)
    return entry["value"]


def header(tape, key, number):
    tag = "finalized" if number is None else hex(number)
    obj = rpc(tape, key, "eth_getBlockByNumber", [tag, False])
    require(word(obj["hash"]) and (number is None or qty(obj["number"]) == number),
            "wrong header height")
    return obj


def anchor_check(tape, seed):
    q = tape["query"]
    require(rpc(tape, "chain", "eth_chainId", []) == "0x1", "wrong network")
    final = header(tape, "final", None)
    require(qty(final["number"]) >= q["end"] + MIN_AGE, "insufficient historical finality")
    first = header(tape, "seedBlock", q["start"])
    require(first["hash"] == seed["ledger"][0]["blockHash"] and
            first["transactions"][seed["cutoff"]["position"]] == seed["scope"]["tx"],
            "seed membership changed")
    a = header(tape, "cutoffBefore", q["end"])
    b = header(tape, "cutoffAfter", q["end"])
    require(a["hash"] == b["hash"], "cutoff reorg or provider disagreement")
    if q["start"] == q["end"]:
        require(a["hash"] == first["hash"], "cutoff conflicts with seed")
    return final


def index_agreement(items, limits, q):
    """Compare multiplicities even when an index omits the per-block log index."""
    for stream in streams(q):
        selected = [(k, key) for k, x, key in items if key.split(".")[1] == stream]
        if not selected:
            continue
        counts = [Counter(k for k, key in selected if key.startswith(host + "."))
                  for host in URLS]
        if counts[0] != counts[1]:
            for host, count in zip(URLS, counts):
                if not count and limits[host + "." + stream] < min(k[0] for k, _ in selected):
                    break  # Missing page. A directly corroborated observation can survive.
            else:
                return False
    return True


def check_tx(tape, seed, h, items):
    focus, q = seed["scope"]["focus"], tape["query"]
    tx = rpc(tape, h + ".tx", "eth_getTransactionByHash", [h])
    r = rpc(tape, h + ".receipt", "eth_getTransactionReceipt", [h])
    loc = location(r)
    height, position, bh = loc
    require(q["start"] <= height <= q["end"] and location(tx) == loc
            and word(tx["hash"]) == word(r["transactionHash"]) == h
            and pair(tx) == pair(r), "transaction and receipt mismatch")
    if tx.get("chainId") is not None:
        require(qty(tx["chainId"]) == 1, "wrong transaction network")
    keys = [h + ".tx", h + ".receipt", str(height) + ".canonical", str(height) + ".again"]
    block = header(tape, keys[2], height)
    require(word(block["hash"]) == bh == word(header(tape, keys[3], height)["hash"])
            and word(block["transactions"][position]) == h, "canonical membership or reorg")
    for name, boundary in (("seedBlock", q["start"]), ("cutoffAfter", q["end"])):
        if height == boundary:
            require(word(header(tape, name, boundary)["hash"]) == bh, "boundary reorg")
    status = qty(r["status"])
    require(status in (0, 1) and qty(r["type"]) in range(5), "unsupported execution")
    price, gas = qty(r["effectiveGasPrice"]), qty(r["gasUsed"])
    fee = price * gas
    if qty(r["type"]) == 3:
        fee += qty(r["blobGasPrice"]) * qty(r["blobGasUsed"])
    principal = qty(tx["value"])
    native = focus in pair(tx)
    events = {}
    if status and native and principal:
        events["outer"] = ("ETH", *pair(tx), principal)
    if q["token"] and status:
        logs = transfer_logs(r["logs"], h, loc, {q["token"]})
        events.update({k: v for k, v in logs.items() if focus in v[1:3]})
    require(status or not r["logs"], "events on failed transaction")
    seen_tokens = {host: Counter() for host in URLS}
    seen_native = set()
    for (number, _, asset, source, target, value), x, key in items:
        host = key.split(".")[0]
        require(number == height, "index height mismatch")
        if x.get("blockHash"):
            require(word(x["blockHash"]) == bh, "index block hash mismatch")
        if x.get("transactionIndex") not in (None, ""):
            require(qty(x["transactionIndex"]) == position, "index position mismatch")
        if asset == "ETH":
            require(pair(tx) == (source, target) and principal == value, "index amount or pair mismatch")
            for field, expected in (("gasUsed", gas), ("isError", 1-status), ("txreceipt_status", status)):
                if x.get(field) not in (None, ""):
                    require(qty(x[field]) == expected, "execution disagreement")
            require(host not in seen_native, "duplicate native index observation")
            seen_native.add(host)
        else:
            item = (asset, source, target, value)
            seen_tokens[host][item] += 1
            if x.get("logIndex") is not None:
                require(events.get("log:" + str(qty(x["logIndex"]))) == item, "log index disagreement")
    canonical = Counter(v for k, v in events.items() if k.startswith("log:"))
    for count in seen_tokens.values():
        if count:
            require(count == canonical, "indexed token events disagree with receipt")
    require(not canonical or any(seen_tokens.values()), "missing token history for receipt")
    require(not native or seen_native, "missing transaction history for receipt")
    base = dict(tx=h, block=height, position=position, blockHash=bh,
                link="https://etherscan.io/tx/" + h,
                sources=sorted(set(keys + GLOBAL + [k for _, _, k in items])))
    cost = dict(**base, payer=addr(tx["from"]), wei=str(fee), outerWei=str(principal))
    moves = []
    for key, (asset, source, target, raw) in events.items():
        relation = ("self" if source == target == focus else
                    "send" if source == focus else "other credit")
        moves.append(dict(**base, id=f"1:{h}:{key}", location=key, asset=asset,
                          source=source, target=target, raw=str(raw), relation=relation))
    return cost, moves, status


def reason(exc):
    return str(exc) if type(exc) is ValueError else "missing or malformed evidence"


def evaluate(tape):
    require(tape["format"] == "history-v1" and len(tape["reads"]) <= MAX_CALLS,
            "wrong capture format or budget exceeded")
    q = tape["query"]
    seed = scope(tape["anchor"], q)
    focus = seed["scope"]["focus"]
    start, end = q["start"], q["end"]
    grouped, ordered, limits, issues = discover_history(tape, seed)
    reads = tape["reads"]
    sources = {key: {k: v for k, v in entry.items() if k != "value"}
               for key, entry in reads.items()}
    for key, entry in reads.items():
        if entry.get("error"):
            issues.append(f"{key} {entry.get('http', 'skipped')} {entry['error']}")
    final = None
    try:
        final = anchor_check(tape, seed)
    except BAD as exc:
        issues.append(reason(exc))
    last_index = min(limits.values()) if final else start - 1
    last_verified = last_index
    ledger, fees, rejected, failed, earlier = [], [], [], [], []
    positions = set()
    for n, h in enumerate(ordered):
        items = grouped[h]
        first = min(x[0][0] for x in items)
        try:
            require(index_agreement(items, limits, q), "index disagreement")
            require(final is not None, "missing finality or stable boundary")
            require(n < MAX_TX, "transaction cap")
            cost, moves, status = check_tx(tape, seed, h, items)
            position = cost["block"], cost["position"]
            require(position not in positions, "conflicting canonical position")
            positions.add(position)
            if position <= (start, seed["cutoff"]["position"]):
                earlier.append(h)
                continue
            if not status:
                failed.append(h)
            fees.append(cost)
            ledger.extend(moves)
        except BAD as exc:
            why = reason(exc)
            if why == "index disagreement":
                last_index = min(last_index, first - 1)
            last_verified = min(last_verified, first - 1)
            rejected.append(dict(tx=h, reason=why, link="https://etherscan.io/tx/" + h))
    if rejected:
        issues.extend(f"{count} withheld · {why}" for why, count in
                      Counter(x["reason"] for x in rejected).items())
    if not any(m["relation"] == "send" and int(m["raw"]) for m in ledger):
        issues.append("No positive outgoing movement verified.")
    if last_verified < end:
        issues.append("Incomplete coverage. Totals include verified rows only. Missing amounts unknown.")

    def boundary(height):
        return height if height >= start else None

    def order(x):
        return x["block"], x["position"], x.get("id", "")

    def total(asset, relation):
        return str(sum(int(x["raw"]) for x in ledger
                       if x["asset"] == asset and x["relation"] == relation))

    ledger.sort(key=order)
    fees.sort(key=order)
    last = boundary(last_verified)
    def unchecked(direction):
        # A transaction may contain both directions. Do not add these to verified amounts.
        return sum(any(k[direction] == focus and k[3] != k[4] and k[5] > 0
                       for k, _, _ in grouped[item["tx"]]) for item in rejected)

    history = dict(start=start, afterPosition=seed["cutoff"]["position"], end=end,
                   hops=1, token=q["token"], anchorCaptureSha256=digest(tape["anchor"]),
                   lastIndexBlock=boundary(last_index), lastCompleteBlock=last,
                   indexThrough={k: boundary(v) for k, v in limits.items()},
                   candidates=len(ordered), verifiedTransactions=len(fees),
                   uncheckedCreditTransactions=unchecked(4), uncheckedSendTransactions=unchecked(3),
                   priorOrAtSeed=earlier, failedTransactions=failed,
                   tokenSentRaw=total(q["token"], "send"), tokenCreditsRaw=total(q["token"], "other credit"),
                   calls=sum("at" in e for e in reads.values()), maxCalls=MAX_CALLS,
                   maxPages=PAGES, pageSize=PAGE_SIZE, maxTransactions=MAX_TX)
    bounds = ["No unique origin assigned. Other credits, pooled balances and conversions can obscure provenance.",
              "Index and RPC agreement cannot prove independent upstreams or completeness.",
              "One hop, outer ETH and listed ERC-20 Transfer logs only. Internal calls, swaps, bridges, "
              "ownership and downstream allocation are outside this window.",
              "The seed and its costs are outside the totals. Fees include only checked transactions paid by the focus.",
              "Zero means none verified in this subset. Unchecked movements and fees are unknown."]
    pagination = (f"After {start} / {seed['cutoff']['position']} through {end} inclusive. "
                  f"Last complete block across both indexes and canonical checks: {last or 'unknown'}. "
                  f"{len(fees)} verified transactions from {len(ordered)} non-seed candidates. "
                  f"At most {PAGES} pages of {PAGE_SIZE} rows per index and stream.")
    if rejected:
        bounds.append(f"Unchecked candidate transactions showing possible credits: {unchecked(4)}. "
                      f"Possible sends: {unchecked(3)}. Neither enters verified amounts.")
    if q["token"]:
        bounds.append(f"Token {q['token']} observed sends {history['tokenSentRaw']} raw, "
                      f"other credits {history['tokenCreditsRaw']} raw.")
    return dict(schema="blockdawg.ethereum.v1", revision=1, visibility="private", chain=1,
                case=seed["case"] + " · onward history", mode="history",
                scope=dict(seed["scope"], tokens=[q["token"]] if q["token"] else []),
                cutoff=dict(block=end, position=None), history=history,
                status="held" if issues else "corroborated subset", issues=sorted(set(issues)),
                boundaries=bounds, pagination=pagination, sources=sources, finalized=final,
                ledger=ledger, fees=fees, balances={}, excluded=[], rejected=rejected,
                totals=dict(seedWei="0", sendsWei=total("ETH", "send"),
                            otherCreditsWei=total("ETH", "other credit"),
                            feeWei=str(sum(int(x["wei"]) for x in fees if x["payer"] == focus))),
                corrections=[], supersedes=None, captureSha256=digest(tape))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    tape = json.loads(args.replay.read_text())
    r = evaluate(tape)
    args.out.mkdir(parents=True, mode=0o700, exist_ok=False)
    (args.out / "capture.json").write_text(encode(tape))
    (args.out / "report.v1.json").write_text(encode(r))
    (args.out / "ledger.jsonl").write_text("".join(json.dumps(m, sort_keys=True) + "\n"
                                                  for m in r["ledger"]))
    body = markdown(r).replace("## Observed account totals in wei", "## Verified subset in wei after seed")
    body += "\n## Discovery limits and boundary\n\n" + chr(96)*3 + "json\n" + encode(r["history"]) + chr(96)*3 + "\n"
    (args.out / "report.v1.md").write_text(body)
    print(encode({k: r[k] for k in ("history", "totals", "issues", "status")}))
    return 2 if r["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
