"""Offline payment-capacity guard for joint or separately generated historical incident reports."""
import argparse
from collections import Counter, defaultdict
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import sys
import zlib
from urllib.parse import parse_qs

from exchange_check import exchange
from handoff import read_input
from multi_handoff import directory
from networks import hosts
from normalize import address, rpc_rows
from reconcile import LIMIT, number, parse, require
from reporting import WARNING

CAUTION = ("Do not add separately traced amounts or shares. Use one joint incident run. "
           "Payment capacity alone cannot establish attribution or a combined terminal total.")
ERRORS = (ValueError, TypeError, KeyError, AttributeError, IndexError, ArithmeticError,
          RecursionError, EOFError, zlib.error, OSError)


def raw(n):
    require(type(n) in (int, str) and re.fullmatch("[1-9][0-9]{0,77}", str(n))
            and int(n) < 2**256, "positive raw units required")
    return int(n)


def digest(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def pos(m):
    b, i = m["block"], m["index"]
    require(type(b) is int and type(i) is int and 0 < b < 2**63 and 0 <= i < 2**32,
            "invalid transaction position")
    return b, i


def identity(m):
    """Ignore provider ordinals when an RPC log position is available."""
    h, loc, kind = m["tx"], m["location"], m["kind"]
    require(re.fullmatch("0x[a-f0-9]{64}", h) and m["ok"] is True, "invalid movement")
    require(address(m["from"]) and address(m["to"]) and m["from"] != m["to"]
            and int(m["from"], 16) and int(m["to"], 16), "unsupported counterparties")
    require((kind == "log" and address(m["asset"]) and int(m["asset"], 16))
            or (kind in ("outer", "trace") and m["asset"] == "ETH"), "wrong payment unit")
    rpc = m.get("sources", {}).get("dRPC")
    if loc == "log:unindexed" and kind == "log" and rpc:
        loc = rpc
    require(rpc in (None, loc), "conflicting RPC identity")
    require((kind == "outer" and loc == "outer") or
            (kind == "log" and re.fullmatch("log:(0|[1-9][0-9]{0,9})", loc)) or
            (kind == "trace" and re.fullmatch(r"trace:(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*", loc)),
            "unresolved movement identity")
    return h, loc


def facts(m):
    return pos(m), m["from"], m["to"], m["asset"], raw(m["raw"])


def receipts(rows, originals=None, aliases=None, *, chain=1):
    """Read only transaction and successful receipt pairs on a chain-probed tape."""
    answers, blocks, slots = {}, {}, {}
    for row in rows:
        if aliases is not None and row["provider"] == "Routescan" and row["status"] == 200:
            base, _, query = row["url"].partition("?")
            if (base == "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api"
                    and parse_qs(query).get("action") == ["txlistinternal"] and type(row["value"]) is list):
                for item in row["value"]:
                    aliases[item["hash"]].append(item)
        if row["provider"] != "dRPC" or row["status"] != 200:
            continue
        require(row["url"] == hosts(chain)["dRPC"], "unexpected receipt route")
        q, v = row["payload"], row["value"]
        if type(q) is dict:
            q, v = [q], [v]
        for request, value in zip(q, v, strict=True):
            name = request["method"]
            if name not in ("eth_chainId", "eth_getTransactionByHash", "eth_getTransactionReceipt"):
                continue
            if not value or isinstance(value, dict) and "error" in value:
                continue
            key = name, tuple(request["params"])
            require(answers.setdefault(key, value) == value, "conflicting RPC answers")
    require(number(answers["eth_chainId", ()]) == chain, "wrong ledger")
    events, log_slots = {}, {}
    for (method, params), tx in answers.items():
        if method != "eth_getTransactionByHash":
            continue
        h, = params
        r = answers.get(("eth_getTransactionReceipt", params))
        if not r:
            continue
        require(tx["hash"] == h and re.fullmatch("0x[a-f0-9]{64}", tx["blockHash"]), "RPC identity")
        b, i = number(tx["blockNumber"]), number(tx["transactionIndex"])
        require(blocks.setdefault(b, tx["blockHash"]) == tx["blockHash"] and
                slots.setdefault((b, i), h) == h, "conflicting position")
        seen = set()
        for log in r["logs"]:
            j = number(log["logIndex"])
            require(j not in seen and log["removed"] is False and log.get("transactionHash", h) == h
                    and log.get("blockHash", tx["blockHash"]) == tx["blockHash"]
                    and number(log.get("blockNumber", b)) == b and number(log.get("transactionIndex", i)) == i,
                    "duplicate or detached receipt log")
            require(log_slots.setdefault((b, j), h) == h, "duplicate block log index")
            seen.add(j)
        if originals is not None:
            originals[h] = tx, r
        for m in rpc_rows(tx, r, []):
            if m["ok"] and m["raw"]:
                events[h, m["location"]] = m, tx["blockHash"]
    return events


def verified_swap(m, y, events, proof):
    """Only a complete, registered native-to-token pool exchange can release output."""
    payment, bh = events[identity(m)]
    output, oh = events[identity(y)]
    require(bh == oh and facts(payment) == facts(m) and facts(output) == facts(y), "receipt mismatch")
    row = proof["byTx"][m["tx"]]
    require(row["blockHash"] == bh and row["receipt"]["completeLogList"] is True, "receipt identity")
    part = dict(origin=1, tx=m["tx"], asset="ETH", amount=payment["raw"], basis=payment["raw"])
    result = exchange(payment, [part], row, proof["registry"])
    require(result["outputAsset"] == y["asset"] and int(result["outputRaw"]) == raw(y["raw"])
            and y["location"] == "log:" + str(result["transfers"][-1]), "wrong output")
    log = next(l for l in row["receipt"]["logs"] if number(l["logIndex"]) == result["transfers"][-1])
    require(log["topics"][1] == "0x" + "0"*24 + y["from"][2:], "wrong output source")
    return result["swap"]


def review(reports, rows, proof=None, *, packet_chain=None, seed_tape=None, withdrawals=False):
    """Check submitted claims atomically. Never trim a credit or choose a winning report."""
    require(1 <= len(reports) <= 64, "expected historical selections")
    require(not withdrawals or packet_chain == 1, "withdrawal packet scope")
    bound = {}
    originals, aliases = {}, defaultdict(list)
    chain = 1 if packet_chain is None else packet_chain
    require(type(chain) is int and chain in (1, 137) and (chain == 1 or proof is None), "review network")
    events = receipts(rows, originals if proof is not None or seed_tape is not None else None,
                      aliases if proof is not None else None, chain=chain)
    if seed_tape is not None:
        # Only the frozen intake has the separate source approval and index necessary
        # for a trace seed. Never authorize a downstream payment with this shortcut.
        from credit_records import checked
        tape, selected = seed_tape
        require(packet_chain == 1 and tape.chain == 1 and not tape.live and len(reports) == 1,
                "offline internal seed scope")
        for credit in selected:
            if credit["kind"] == "trace":
                m = checked(tape, credit)[0]
                # An outer amount of zero has no payment capacity of its own.
                tx, receipt = originals[m["tx"]]
                bh = tx["blockHash"]
                require(m["creditProof"]["blockHash"] == bh and number(receipt["status"]) == 1
                        and pos(m) == (number(tx["blockNumber"]), number(tx["transactionIndex"])),
                        "seed execution conflict")
                events[identity(m)] = m, bh
    if proof is not None:
        require(proof["version"] == "exchange-receipts/1", "exchange version")
        mapping = {r["tx"]: r for r in proof["records"]}
        require(len(mapping) == len(proof["records"]), "duplicate exchange")
        proof = dict(byTx=mapping, registry=proof["registry"])
    reasons, cutoffs, seeds, outputs = set(), set(), set(), set()
    slots, positions, observed, credits, claims, returns = {}, {}, {}, {}, defaultdict(Counter), {}
    principal = Counter()
    timeline = []
    cut_by_credit = {}
    missing = set()

    def observe(m):
        require(chain == 1 or m["kind"] == "log", "only direct token logs on Polygon")
        key = identity(m)
        h, loc = key
        p = pos(m)
        require(positions.setdefault(h, p) == p and slots.setdefault(p, h) == h,
                "conflicting transaction position")
        require(observed.setdefault(key, facts(m)) == facts(m), "conflicting payment")
        if key not in events:
            missing.add(key)
            reasons.add("missing successful receipt or unsupported execution path")
        else:
            require(facts(events[key][0]) == facts(m), "receipt mismatch")
        return key

    for report in reports:
        require(report["version"] == "incident-credits/1" and report["notice"] == WARNING
                and type(report["chainId"]) is int and report["chainId"] == chain, "wrong historical format")
        end = report["cutoff"]
        require(type(end) is int and 0 < end < 2**63, "invalid cutoff")
        cutoffs.add(end)
        require(type(report["issues"]) is list and type(report["movements"]) is list and
                type(report["credits"]) is list, "invalid collections")
        if chain == 137:
            require(report["issues"] == [
                "No general address history, service labels or native fee accounting in this view."],
                "expected direct token profile")
        elif report["issues"]:
            reasons.add("incomplete report")
        local = {}
        require(0 < len(report["credits"]) <= 1000, "credit count")
        for j, item in enumerate(report["credits"], 1):
            c = item["credit"]
            key = observe(c)
            require(c["tx"] not in seeds and type(item["origin"]) is int and item["origin"] == j
                    and c["block"] <= end, "duplicate or invalid credit")
            seeds.add(c["tx"])
            cp = c["creditProof"]
            require(cp["rpcLocation"] == key[1] and cp["indexLocation"] == key[1]
                    and key in events and cp["blockHash"] == events[key][1], "credit evidence mismatch")
            name = c["tx"] + "/" + key[1]
            local[j] = name
            credits[name] = c
            cut_by_credit[name] = end
            principal[c["asset"]] += raw(c["raw"])
            timeline.append((pos(c), name, c, None))
        last = (0, 0)
        for m in report["movements"]:
            key = observe(m)
            require(type(m["origin"]) is int and m["origin"] in local, "wrong origin")
            name = local[m["origin"]]
            c = credits[name]
            require(m["basisAsset"] == c["asset"] and pos(c) < pos(m) and last <= pos(m)
                    and m["block"] <= end, "credit chronology or unit")
            last = pos(m)
            amount = raw(m["amount"])
            claims[key][name] += amount
            y = None
            if any(k in m for k in ("swapOutput", "swapRaw", "outputEvidence")):
                require(chain == 1, "unsupported token conversion")
                y = m["outputEvidence"]
                reverse = y["kind"] == "trace" and m["kind"] == "log" and proof is not None
                out = identity(y) if reverse else observe(y)
                require(y["tx"] == m["tx"] and y["to"] == m["from"] and y["asset"] != m["asset"]
                        and y["asset"] == m["swapOutput"] and raw(m["swapRaw"]) <= raw(y["raw"]),
                        "conversion identity")
                require(key not in returns and out not in outputs, "ambiguous shared conversion")
                outputs.add(out)
                returns[key] = dict(location=out[1], asset=y["asset"], raw=str(y["raw"]), verified=False)
                try:
                    require(amount == raw(m["raw"]) and raw(m["swapRaw"]) == raw(y["raw"]),
                            "partial conversion")
                    if reverse:
                        import native_return
                        returns[key]["heldAt"] = "history"
                        payment, bh = events[key]
                        record = proof["byTx"][m["tx"]]
                        native_return.bind_history(*originals[m["tx"]], y, record, aliases[m["tx"]])
                        returns[key]["heldAt"] = "receipt"
                        fee = native_return.receipt(payment, bh, record)
                        returns[key].update(receiptMatched=True, networkFeeWei=str(fee), heldAt="event")
                        order, pair = native_return.router_events(payment, y, record, proof["registry"])
                        returns[key].update(swapLog=order, exchangeLog=pair, heldAt="execution")
                        if withdrawals:
                            bound[key] = payment, y, record, proof["registry"], order
                        details = native_return.execution(payment, y, bh, record, proof["registry"],
                                                          fee, order, pair, packet=packet_chain is not None)
                        canonical = m["tx"], details["canonicalLocation"]
                        if canonical != out:
                            require(canonical not in outputs, "duplicate canonical return")
                            outputs.add(canonical)
                        returns[key].update(details)
                        del returns[key]["heldAt"]
                    else:
                        event = verified_swap(m, y, events, proof)
                        returns[key].update(verified=True, swapLog=event)
                except ERRORS as error:
                    # Only emit known, fixed diagnostics. Provider strings and arbitrary keys stay private.
                    if packet_chain is not None:
                        known = ("failed payment or root", "unsupported or failed execution",
                                 "caller context missing", "incomplete execution evidence", "detached execution path",
                                 "unresolved native legs", "extra transfers", "unexplained token flow",
                                 "missing token execution", "conflicting return path")
                        reason = str(error)
                        returns[key]["issue"] = reason if reason in known else "incomplete or incompatible evidence"
                    reasons.add("unverified conversion")
                    y = None
            timeline.append((pos(m), name, m, y))

    require(len(credits) >= 2 or packet_chain is not None, "expected at least two original credits")
    require(not outputs.intersection(claims) and not any(h in seeds for h, _ in claims),
            "reused output or principal")
    if any(sum(claims[key].values()) != observed[key][-1] for key in returns):
        reasons.add("nonexclusive conversion input")
    if len(cutoffs) != 1:
        reasons.add("different cutoffs")
    # Only a later transaction may spend a received lot. Fees, openings and
    # endpoint balances are deliberately outside this upper-capacity check.
    balances, pending = Counter(), Counter()
    previous = None
    for p, name, m, y in sorted(timeline, key=lambda entry: entry[0]):
        if p != previous:
            balances.update(pending)
            pending.clear()
            previous = p
        if m is credits[name]:
            pending[name, m["to"], m["asset"]] += raw(m["raw"])
            continue
        src = name, m["from"], m["asset"]
        balances[src] -= raw(m["amount"])
        if balances[src] < 0:
            reasons.add("unsupported credit balance or order")
        if y:
            pending[name, y["to"], y["asset"]] += raw(y["raw"])
        elif "swapOutput" not in m:
            pending[name, m["to"], m["asset"]] += raw(m["amount"])

    payments = []
    for key, parts in sorted(claims.items(), key=lambda x: (observed[x[0]][0], x[0])):
        tx, loc = key
        (b, i), _, _, unit, cap = observed[key]
        total = sum(parts.values())
        if total > cap:
            reasons.add("payment capacity exceeded")
        payments.append(dict(tx=tx, location=loc, block=b, index=i, asset=unit,
                             receipt=key not in missing, capacity=str(cap), claimed=str(total),
                             excess=str(max(0, total-cap)), conversion=returns.get(key),
                             claims={n: str(x) for n, x in sorted(parts.items())}))
    if not payments and packet_chain is None:
        reasons.add("no observed payments")
    held = bool(reasons)
    version = "capacity-review/1" if packet_chain is None else "capacity-review/2"
    result = dict(version=version, notice=WARNING, warning=CAUTION, chainId=chain,
                status="held" if held else "within-capacity", reasons=sorted(reasons),
                combinedAmount=None, acceptedPayments=0 if held else len(payments),
                credits={n: dict(asset=c["asset"], raw=str(c["raw"]), creditBlock=c["block"], cutoff=cut_by_credit[n])
                         for n, c in sorted(credits.items())},
                unresolvedByAsset={k: str(v) for k, v in sorted(principal.items())} if held else {},
                payments=payments)
    if withdrawals:
        from withdrawal_review import report as observe_withdrawals
        result["withdrawals"] = observe_withdrawals(payments, bound)
    return result


def batch(root, pin, *, packet=False, withdrawals=False):
    directory(root.absolute())
    total = 0

    def read(path, expected, compressed=False):
        nonlocal total
        data = read_input(path, LIMIT)
        require(digest(expected) and sha256(data).hexdigest() == expected, "pin mismatch")
        if compressed:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                data = f.read(LIMIT+1)
        total += len(data)
        require(total <= 128_000_000, "oversized review")
        return parse(data)

    doc = read(root/"review.json", pin)
    require(set(doc) == {"version", "reports", "history", "exchange"}
            and doc["version"] == "payment-inputs/1", "unexpected manifest")
    require(type(doc["reports"]) is list and 1 <= len(doc["reports"]) <= 64
            and type(doc["history"]) is list and 1 <= len(doc["history"]) <= 5000,
            "invalid review size")
    directory((root/"history").absolute())
    reports = [read(root/f"{i:03}.json", h) for i, h in enumerate(doc["reports"], 1)]
    history = (read(root/"history"/f"{i:05}.gz", h, True) for i, h in enumerate(doc["history"], 1))
    proof = None if doc["exchange"] is None else read(root/"exchange.json", doc["exchange"])
    return dict(review(reports, history, proof, packet_chain=1 if packet else None,
                       withdrawals=withdrawals), inputSHA256=pin)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--pin", required=True)
    args = p.parse_args(argv)
    try:
        data = batch(args.root, args.pin)
        print(json.dumps(data, sort_keys=True, indent=2, allow_nan=False))
        return 2 if data["status"] == "held" else 0
    except ERRORS:
        print("Invalid capacity review. Check pins, receipt identity, units, credits and chronology. "
              "No totals accepted.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
