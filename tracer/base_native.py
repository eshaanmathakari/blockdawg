"""Independent Base ETH accounting for one isolated, direct WETH9 withdrawal."""
import re

from base_weth import WETH, TRANSFER, check, qty, word
from handoff import exact
from live import fields


def query(wallet, start, end):
    topic = "0x" + wallet[2:].zfill(64)
    return dict(type="evm", fromBlock=start, toBlock=end,
                transactions=[{k: [wallet]} for k in ("from", "to")],
                traces=[{k: [wallet], "transaction": True} for k in ("callFrom", "callTo")],
                logs=[{"topic0": [TRANSFER], k: [topic], "transaction": True} for k in ("topic1", "topic2")],
                fields=dict(block=fields("number hash timestamp"),
                            transaction=fields("transactionIndex hash from to value status gasUsed effectiveGasPrice nonce"),
                            log=fields("address topics data transactionIndex transactionHash logIndex"),
                            trace=fields("transactionIndex traceAddress type callType callFrom callTo callValue error")))


def binding(tx, rc, header, outer):
    """Bind native value to an outer transaction. A successful receipt alone has no value field."""
    check(outer and rc and header and qty(outer["chainId"]) == 8453 and qty(outer["type"]) in (0, 1, 2),
          "missing or unsupported native record")
    h, bh = word(tx["hash"]), word(header["hash"])
    for k in ("from", "to"):
        check(re.fullmatch("0x[0-9a-f]{40}", tx[k]) and tx[k] == outer[k] == rc[k], "transaction parties")
    check(h == outer["hash"] == rc["transactionHash"] and bh == outer["blockHash"] == rc["blockHash"] and
          qty(header["number"]) == qty(outer["blockNumber"]) == qty(rc["blockNumber"]) and
          qty(tx["transactionIndex"]) == qty(outer["transactionIndex"]) == qty(rc["transactionIndex"]) and
          qty(tx["nonce"]) == qty(outer["nonce"]) and qty(tx["value"]) == qty(outer["value"]) and
          qty(tx["status"]) == qty(rc["status"]) in (0, 1), "transaction position or amount")
    if rc.get("type") is not None:
        check(qty(rc["type"]) == qty(outer["type"]), "receipt type")


def trace_value(tx, traces, withdrawal, wallet):
    """Require a direct successful distinct child. Never count the root a second time."""
    paths = {}
    for tr in traces:
        path = tr["traceAddress"]
        check(type(path) is list and all(type(i) is int and i >= 0 for i in path)
              and tuple(path) not in paths and tr["type"] == "call"
              and tr["action"]["type"] == "call" and "error" in tr, "unsupported or duplicate trace")
        paths[tuple(path)] = tr
    root = paths.get(())
    check(root and (root["error"] is None) == bool(qty(tx["status"])) and
          all(root["action"][k] == tx[k] for k in ("from", "to")) and
          qty(root["action"]["value"]) == qty(tx["value"]), "root trace mismatch")
    if tx["hash"] != withdrawal["tx"]:
        check(len(paths) == 1, "additional internal movement unsupported")
        return 0
    check(set(paths) == {(), (0,)} and qty(tx["status"]) == 1 and tx["from"] == wallet and
          tx["to"] == WETH and qty(tx["value"]) == 0, "unsupported withdrawal shape")
    child = paths[(0,)]
    a = child["action"]
    amount = qty(a["value"])
    check(child["error"] is None and a["from"] == WETH and a["to"] == wallet and
          amount == int(withdrawal["raw"]) > 0, "uncorroborated or reverted internal credit")
    return amount


def journal(blocks, wallet, first, end, withdrawal, charges, rpc, token_rpc):
    by_tx = {x["tx"]: x for x in charges}
    check(len(by_tx) == len(charges), "duplicate charge")
    seen, entries, paid = set(), [], set()
    prior = first - 1
    for b in blocks:
        header = b["header"]
        n = qty(header["number"])
        check(prior < n <= end, "unordered native page")
        prior = n
        txs = {}
        for tx in b.get("transactions", []):
            idx, h = qty(tx["transactionIndex"]), word(tx["hash"])
            check(h not in seen and idx not in txs, "duplicate outer record")
            seen.add(h)
            txs[idx] = tx
        traces = {}
        for tr in b.get("traces", []):
            i = qty(tr["transactionIndex"])
            check(i in txs and wallet in (txs[i]["from"], txs[i]["to"]), "unbound internal history")
            traces.setdefault(i, []).append(tr)
        for i, tx in sorted(txs.items()):
            if wallet not in (tx["from"], tx["to"]):
                continue  # SQD also returns transactions linked only by token logs.
            sender = tx["from"] == wallet
            h = tx["hash"]
            source = token_rpc if sender else rpc
            hdr = source("eth_getBlockByNumber", hex(n), False)
            check(hdr and qty(hdr["number"]) == n and hdr["hash"] == header["hash"] and
                  qty(header["timestamp"]) == qty(hdr["timestamp"]), "native header mismatch")
            receipt = source("eth_getTransactionReceipt", h)
            binding(tx, receipt, hdr, rpc("eth_getTransactionByHash", h))
            internal = trace_value(tx, traces.get(i, []), withdrawal, wallet)
            if internal:
                check((n, i, hdr["hash"]) == (withdrawal["height"], withdrawal["position"],
                                               withdrawal["blockHash"]), "withdrawal location")
            charge = None
            if sender:
                charge = by_tx.get(h)
                check(charge and (n, i, qty(tx["nonce"]), qty(tx["status"])) ==
                      (charge["height"], charge["index"], charge["nonce"], charge["status"]) and
                      all(qty(tx[k]) == qty(receipt[k]) for k in ("gasUsed", "effectiveGasPrice")),
                      "missing or conflicting fee record")
                paid.add(h)
            value = qty(tx["value"]) if qty(tx["status"]) and tx["to"] != tx["from"] else 0
            entries.append(dict(height=n, index=i, tx=h, blockHash=hdr["hash"], sender=sender,
                                peer=tx["to"] if sender else tx["from"], status=qty(tx["status"]),
                                value=str(value), fee=charge["fees"]["total"] if charge else "0",
                                withdrawal=str(internal)))
    check(paid == by_tx.keys() and
          sum(int(x["withdrawal"]) > 0 for x in entries) == 1, "incomplete sender or withdrawal history")
    return entries


def settle(entries, checkpoints, code):
    """Net fees first, then outer value, then the observed withdrawal child."""
    balance = checkpoints[0]["balance"]
    tracked = gross = selected_fees = spent = other = fees = received = sent = 0
    cursor = 0
    rows = []
    next_wallet = None
    for point in checkpoints[1:]:
        while cursor < len(entries) and entries[cursor]["height"] <= point["height"]:
            e = entries[cursor]
            cursor += 1
            check(e["fee"] is not None, "unconfirmed fee")
            fee, value, amount = (int(e[k]) for k in ("fee", "value", "withdrawal"))
            check(min(fee, value, amount) >= 0 and balance >= fee, "fee underflow")
            cost = min(tracked, fee)
            tracked -= cost
            selected_fees += cost
            fees += fee
            balance -= fee
            draw = 0
            if e["sender"]:
                draw = min(tracked, value)
                tracked -= draw
                spent += draw
                sent += value
                balance -= value
                if draw and next_wallet is None:
                    has_code = code(e["peer"], e["height"])
                    check(type(has_code) is bool, "missing recipient code")
                    if not has_code and int(e['peer'], 16) > 65535:
                        next_wallet = dict(tx=e["tx"], height=e["height"], index=e["index"],
                                           address=e["peer"], observedRaw=str(value), allocatedRaw=str(draw),
                                           transfer="Confirmed", allocation="first-out estimate")
            else:
                received += value
                balance += value
            check(balance >= tracked, "payment underflow")
            if amount:
                check(gross == 0, "duplicate withdrawal")
                tracked = gross = amount
                balance += amount
            other = balance - tracked
            rows.append(dict(e, selectedFee=str(cost), selectedPayment=str(draw),
                             balance=str(balance), selectedBalance=str(tracked)))
        check(balance == point["balance"], "ETH boundary mismatch")
    check(cursor == len(entries) and gross > 0 and gross == selected_fees + spent + tracked, "nonconservation")
    return dict(ledger=rows, selectedCredit=str(gross), selectedFees=str(selected_fees),
                selectedPayments=str(spent), selectedRemaining=str(tracked), otherClosing=str(other),
                externalIn=str(received), externalOut=str(sent), totalFees=str(fees),
                nextWallet=next_wallet, nextStatus="observed" if next_wallet else "unresolved")


def evidence(spec, window, blocks, rpc, token_rpc):
    """No native continuation on a partial parent, unknown fee or missing state."""
    from reporting import WARNING
    check(window["status"] == "reconciled" and spec["chainId"] == 8453, "incomplete parent or wrong chain")
    wallet, end = spec["wallet"], window["end"]["height"]
    check(qty(rpc("eth_chainId")) == 8453 and qty(rpc("eth_blockNumber")) > end + 64, "native chain or depth")
    events = [x for x in window["weth"]["ledger"] if x["operation"] == "withdraw"]
    check(len(events) == 1, "expected one withdrawal")
    e = events[0]
    anchor = spec["withdrawal"]
    exact(anchor, "tx log", "withdrawal fields")
    check(type(anchor["log"]) is int and anchor == {"tx": e["tx"], "log": e["log"]} and
          sum(int(x["raw"]) for x in e["draws"]) == int(e["raw"]) > 0, "withdrawal selection")
    first, height = spec["first"], e["height"]
    check(qty(blocks[-1]["header"]["number"]) == spec["cutoffs"][-1], "missing native end")
    items = journal([b for b in blocks if qty(b["header"]["number"]) <= end],
                    wallet, first, end, e, window["charges"], rpc, token_rpc)
    check(sum(x["height"] == height for x in items) == 1, "withdrawal block is not isolated")
    points = []
    for n in sorted({first-1, height-1, height, end}):
        tag = hex(n)
        balance = rpc("eth_getBalance", wallet, tag)
        code = rpc("eth_getCode", wallet, tag)
        check(balance is not None and code is False, "missing balance or nonempty wallet code")
        nonce = rpc("eth_getTransactionCount", wallet, tag)
        if nonce is None:
            nonce = token_rpc("eth_getTransactionCount", wallet, tag)
        expected = window["start"]["nonce"] + sum(x["sender"] and x["height"] <= n for x in items)
        check(nonce is not None and qty(nonce) == expected, "native nonce boundary")
        hdr = token_rpc("eth_getBlockByNumber", tag, False)
        if hdr is None:
            hdr = rpc("eth_getBlockByNumber", tag, False)
        check(hdr and qty(hdr["number"]) == n, "missing native header")
        points.append(dict(height=n, blockHash=word(hdr["hash"]), nonce=expected,
                           balance=qty(balance), timestamp=qty(hdr["timestamp"])))
    check(all(b["timestamp"]-a["timestamp"] == 2*(b["height"]-a["height"])
              for a, b in zip(points, points[1:])), "Base block timing")
    result = settle(items, points, lambda peer, n: rpc("eth_getCode", peer, hex(n)))
    check(result["totalFees"] == window["senderFees"]["total"], "fee total")
    for point in points:
        point["balance"] = str(point["balance"])
    return dict(version="base-native-ledger/1", notice=WARNING, chainId=8453, wallet=wallet,
                through=end, checkpoints=points, withdrawalLog=anchor, traceAddress=[0],
                withdrawalEvent="Confirmed", internalTrace="Probable", externalValues="Confirmed",
                status="reconciled", **result)


def build(root, stage, spec, pin, children, inventory):
    from base_packet import observations, stream
    import base_weth
    from reporting import WARNING, write
    exact(spec, "version chainId asset wallet first cutoffs credits history nativeHistory withdrawal", "native fields")
    check(spec["version"] == "base-native/1", "native version")
    token = dict(spec, version="base-weth/1")
    base_weth.validate_scope(token)
    children(root, {"packet.json", "history", "native"})
    def load(name, pins):
        check(type(pins) is list and 1 <= len(pins) <= 1000, "capture count")
        children(root/name, {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
        return stream(root/name, pins)
    indexed, token_rpc = observations(token, load("history", spec["history"]))
    windows = base_weth.review(token, indexed, token_rpc)
    blocks, rpc = observations(spec, load("native", spec["nativeHistory"]), request=query)
    lines = ["# Historical Base native review", "", WARNING, "",
             "One selected WETH9 withdrawal. Raw amounts are wei. No claim about prior conversion,",
             "coin identity, ownership or completeness of all internal activity.",
             "The sender pays net fees first. The withdrawal credit enters after its own fee.",
             "Later fees and direct transfers draw from that credit first by convention.",
             "The withdrawal event and direct external values are Confirmed. The internal ETH",
             "credit is Probable from one indexed trace, with the isolated balance change checked.", ""]
    results = []
    for name, window in zip(("early", "update"), windows):
        result = evidence(spec, window, blocks, rpc, token_rpc)
        if results:
            prior = results[-1]["ledger"]
            check(result["ledger"][:len(prior)] == prior, "native revision changed history")
        results.append(result)
        write(stage/(name+".json"), dict(result, wrappedReview=window))
        tx = result["withdrawalLog"]["tx"]
        lines += [f'## Through block {result["through"]}',
                  f'[{tx}](https://basescan.org/tx/{tx}) · log {result["withdrawalLog"]["log"]} · trace [0]',
                  f'Selected {result["selectedCredit"]}, fees {result["selectedFees"]}, '
                  f'payments {result["selectedPayments"]}, remaining {result["selectedRemaining"]}.',
                  f'Other closing balance {result["otherClosing"]}. Total sender fees {result["totalFees"]}.']
        following = result["nextWallet"]
        if following:
            h = following["tx"]
            lines.append(f'First later payment to an empty-code address [{h}](https://basescan.org/tx/{h}) '
                         f'· observed {following["observedRaw"]} · first-out estimate {following["allocatedRaw"]}.')
        else:
            lines.append("Next wallet unresolved. No qualifying direct payment observed by this cutoff.")
        lines.append("")
    if len(results) == 2:
        a, b = results
        write(stage/"comparison.json", dict(version="base-native-changes/1", notice=WARNING,
              changes={k: str(int(b[k])-int(a[k])) for k in ("selectedFees", "selectedPayments",
                       "selectedRemaining", "externalIn", "externalOut", "totalFees")}))
    (stage/"REVIEW.md").write_text("\n".join(lines)+"\n")
    write(stage/"manifest.json", dict(version="base-native-review/1", notice=WARNING, packetPin=pin,
                                      outputs=inventory(stage), status="reconciled"))
    return "reconciled"
