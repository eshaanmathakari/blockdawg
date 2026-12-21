"""Join a direct token replay to Base WETH and ETH ledgers using exact receipt events."""
from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
from functools import lru_cache

import base_packet
import base_pair
from base_weth import TRANSFER, WETH, address, check, qty, word
from fetch import digest, encode, Missing
from handoff import capture, exact, read_input, sha
from incident_run import execute
from live import fields
from normalize import address as valid_address
from reconcile import parse
from reporting import WARNING, write, txlink
from multi_handoff import directory


@lru_cache(maxsize=1)
def topics():
    # Public IPool ABI. Event shape alone does not identify the issuer.
    from Crypto.Hash import keccak
    return tuple("0x" + keccak.new(data=s.encode(), digest_bits=256).hexdigest() for s in (
        "Fees(address,uint256,uint256)", "Swap(address,address,uint256,uint256,uint256,uint256)"))


def observed(log, tx, position, height, block, rpc):
    check(log["transactionHash"] == tx and qty(log["transactionIndex"]) == position,
          "detached log")
    if rpc:
        check(log["removed"] is False and qty(log["blockNumber"]) == height and
              log["blockHash"] == block, "removed or stale log")
    check(valid_address(log["address"]) and type(log["topics"]) is list, "malformed log")
    return qty(log["logIndex"]), log["address"], tuple(log["topics"]), log["data"]


def transfer(row, asset, sender, receiver, raw):
    _, emitter, tags, data = row
    check(len(tags) == 3 and tags[0] == TRANSFER and emitter == asset and
          address(tags[1]) == sender and address(tags[2]) == receiver and
          int(word(data), 16) == raw > 0, "transfer mismatch")


def amounts(row, emitter, signature, accounts, values):
    _, contract, tags, data = row
    check(contract == emitter and tags[0] == signature and
          tuple(address(t) for t in tags[1:]) == accounts and
          data == "0x" + "".join(format(n, "064x") for n in values), "settlement mismatch")


def bind(m, credit, receipt, indexed, router):
    """One full payment, one output back to its sender and one input-token charge."""
    wallet, pool, asset = m["from"], m["to"], m["asset"]
    tx, height, pos = m["tx"], m["block"], m["index"]
    block = credit["blockHash"]
    raw, received = int(m["raw"]), int(credit["raw"])
    check(m["kind"] == "log" and m["hop"] == 1 and m["confidence"] == "Confirmed" and
          int(m["amount"]) == raw and m["origin"] == 1, "partial or unverified debit")
    check((credit["tx"], credit["height"], credit["position"], credit["peer"], credit["operation"]) ==
          (tx, height, pos, pool, "in"), "wrong WETH credit")
    check(receipt["transactionHash"] == tx and qty(receipt["status"]) == 1 and
          qty(receipt["transactionIndex"]) == pos and receipt["blockHash"] == block and
          qty(receipt["blockNumber"]) == height and receipt["from"] == wallet and
          receipt["to"] == router, "wrong settlement receipt")
    logs = [observed(l, tx, pos, height, block, True) for l in receipt["logs"]]
    check(indexed == (height, block, pos, logs), "index and receipt disagree")
    check(len(logs) == 5 and [l[0] for l in logs] == sorted({l[0] for l in logs}),
          "ambiguous settlement legs")
    debit, output, charge, fees, swap = logs
    check(m["location"] == f"log:{debit[0]}" and credit["log"] == output[0], "event position")
    fee = int(word(charge[3]), 16)
    recipient = address(charge[2][2])
    parties = {recipient, wallet, pool, router, asset, WETH}
    check(len(parties) == 6 and all(int(a, 16) for a in parties) and 0 < fee < raw, "ambiguous fee")
    transfer(debit, asset, wallet, pool, raw)
    transfer(output, WETH, pool, wallet, received)
    transfer(charge, asset, pool, recipient, fee)
    fee_sig, swap_sig = topics()
    # Token ordering in the supported pair is ascending by address.
    inputs, outputs, costs = (raw, 0), (0, received), (fee, 0)
    if asset > WETH:
        inputs, outputs, costs = inputs[::-1], outputs[::-1], costs[::-1]
    amounts(fees, pool, fee_sig, (router,), costs)
    amounts(swap, pool, swap_sig, (router, wallet), inputs + outputs)
    return dict(tx=tx, block=height, blockHash=block, index=pos, sender=wallet, pool=pool,
                inputHop=1, inputLog=debit[0], inputRaw=str(raw), feeHop=2,
                feeLog=charge[0], feeRecipient=recipient,
                feeRaw=str(fee), netInputRaw=str(raw-fee), outputLog=output[0],
                outputWethRaw=str(received), feesEvent=fees[0], swapEvent=swap[0],
                movement="Confirmed", allocation="Probable")


def sources(records, spec, router, expected):
    """Read only the two supported historical projections. Reject duplicate successes."""
    cursor, end = spec["first"], spec["cutoffs"][-1]
    wallet = spec["wallet"]
    rpc, index = {}, {}
    for r in records:
        q, host = r["payload"], r["provider"]
        check(r["key"] == digest(encode([r["url"], q])), "capture key")
        if r["status"] != 200:
            continue
        if host == "dRPC":
            check(r["url"] == "https://base.drpc.org" and type(q) is list and
                  len(q) == len(r["value"]), "receipt envelope")
            for i, (request, receipt) in enumerate(zip(q, r["value"]), 1):
                tx = receipt["transactionHash"]
                check(request == dict(jsonrpc="2.0", id=i, method="eth_getTransactionReceipt",
                                      params=[tx]) and tx in expected and tx not in rpc, "receipt scope")
                rpc[tx] = receipt
            continue
        check(host == "SQD" and r["url"] == "https://portal.sqd.dev/datasets/base-mainnet/stream"
              and cursor <= end and q == dict(type="evm", fromBlock=cursor, toBlock=end,
              transactions=[{"from":[wallet], "to":[router], "logs":True}],
              fields=dict(block=fields("number hash"), transaction=fields("hash from to status transactionIndex"),
                          log=fields("address logIndex topics data transactionHash transactionIndex"))),
              "settlement stream scope")
        check(r["value"], "empty page")
        for b in r["value"]:
            n, block = qty(b["header"]["number"]), word(b["header"]["hash"])
            check(cursor <= n <= end, "stream order")
            cursor = n + 1
            transactions = {}
            for x in b.get("transactions", []):
                i = qty(x["transactionIndex"])
                check(i not in transactions and x["from"] == wallet and x["to"] == router, "index position")
                transactions[i] = x["hash"]
                if x["hash"] in expected:
                    check(qty(x["status"]) == 1 and x["hash"] not in index, "failed or repeated settlement")
                    index[x["hash"]] = (n, block, i, [])
            for log in b.get("logs", []):
                pos, tx = qty(log["transactionIndex"]), log["transactionHash"]
                check(transactions[pos] == tx, "unbound indexed log")
                if tx in expected:
                    index[tx][3].append(observed(log, tx, pos, n, block, False))
    if cursor != end+1 or rpc.keys() != expected or index.keys() != expected:
        raise Missing("missing settlement evidence")
    return rpc, index


def join(report, ledger, rpc, index, router):
    seed = report["credits"][0]["credit"]
    check(seed["to"] == ledger["wallet"] and ledger["asset"] == WETH and
          seed["asset"] != WETH, "wrong selection")
    weth = ledger["weth"]
    rows = [m for m in report["movements"] if m["block"] <= ledger["end"]["height"]]
    active = {(x["tx"], x["log"]): x for x in weth["credits"]}
    credits = [x for x in weth["ledger"] if (x["tx"], x["log"]) in active]
    check(len(credits) == len(rows) == len(active) == len({m["tx"] for m in rows}),
          "non-unique input or output")
    charges = {r["tx"]: r for r in ledger["charges"]}
    check(len(charges) == len(ledger["charges"]), "duplicate network fee")
    legs, used, allocated, fees = [], set(), 0, 0
    for m, credit in zip(rows, credits, strict=True):
        tx, log = credit["tx"], credit["log"]
        leg = bind(m, credit, rpc[tx], index[tx], router)
        for field in ("inputLog", "outputLog", "feeLog", "feesEvent", "swapEvent"):
            slot = leg["block"], leg[field]
            check(slot not in used, "reused settlement log")
            used.add(slot)
        cost = charges[tx]
        check((cost["height"], cost["index"], cost["status"]) == (m["block"], m["index"], 1),
              "unbound network fee")
        leg["networkFeeWei"] = cost["fees"]
        remaining = int(active[tx, log]["left"])
        draws = [dict(tx=x["tx"], log=x["log"], operation=x["operation"], raw=d["raw"])
                 for x in weth["ledger"] for d in x["draws"] if (d["tx"], d["log"]) == (tx, log)]
        check(remaining >= 0 and all(int(d["raw"]) > 0 for d in draws) and
              remaining + sum(int(d["raw"]) for d in draws) == int(leg["outputWethRaw"]),
              "unbalanced credit")
        legs.append(dict(leg, draws=draws, remainingWethRaw=str(remaining)))
        allocated += int(leg["inputRaw"])
        fees += int(leg["feeRaw"])
    selected = int(seed["raw"])
    check(sum(int(x["networkFeeWei"]["total"]) for x in legs) ==
          int(ledger["senderFeesOnSelectedTx"]["total"]), "network fee subset")
    check(allocated <= selected and sum(int(x["outputWethRaw"]) for x in legs) == int(weth["selectedRaw"])
          and sum(int(x["remainingWethRaw"]) for x in legs) == int(weth["selectedRemaining"]),
          "excess principal or unmatched output")
    return dict(through=ledger["end"]["height"], inputAsset=seed["asset"], selectedRaw=str(selected),
                seedTx=seed["tx"], seedLocation=seed["location"], allocatedRaw=str(allocated),
                unallocatedRaw=str(selected-allocated), feeRaw=str(fees), netInputRaw=str(allocated-fees),
                wethSelectedRaw=weth["selectedRaw"], wethRemainingRaw=weth["selectedRemaining"],
                wethWithdrawnRaw=weth["selectedWithdrawn"], senderFeesWei=ledger["senderFees"],
                payments=legs, combinedPrincipal=None, terminalShare=None)


def direct(root, work, stage, spec):
    """Replay only a pinned copy, with the ordinary CLI's one-hop implementation."""
    from fetch import Tape
    from credit_records import canonical

    raw = read_input(root/"manifest.json")
    check(sha(raw) == spec["creditPin"], "selection pin")
    parse(raw)
    manifest = work/"manifest.json"
    manifest.write_bytes(raw)
    history = work/"history"
    history.mkdir()
    seen, size = set(), 0
    for i, pin in enumerate(spec["history"], 1):
        name = f"{i:05d}.gz"
        data = read_input(root/"history"/name, 4_000_000)
        check(sha(data) == pin, "direct capture pin")
        record = capture(data)
        size += len(encode(record))
        check(size <= 32_000_000 and record["key"] not in seen, "oversize or repeated successful read")
        if record["status"] == 200:
            seen.add(record["key"])
        (history/name).write_bytes(data)
    with redirect_stdout(StringIO()):
        execute(Namespace(incident=manifest, replay=history, chain=8453, out=stage/"direct",
                asset=None, address=None, tx=None, block=None, recipient=None, history_only=False,
                live=None, bridge=None, native_bridge=None, index_fallback=False, through=None,
                pools=None, token_debits=False, paired_debits=True, budget=5000))
    report = parse(read_input(stage/"direct"/"incident.json", 40_000_000))
    tape = Tape(history, chain=8453)
    old = {}
    for m in report["movements"]:
        _, receipt, _, _ = canonical(tape, m)
        check(m["tx"] not in old, "one debit per transaction required")
        old[m["tx"]] = receipt
    return report, old


def overlap(old, receipts):
    for h, receipt in receipts.items():
        prior = old[h]
        check(all(receipt[k] == prior[k] for k in ("transactionHash", "blockHash", "blockNumber",
              "transactionIndex", "from", "to", "status")), "transaction changed")
        logs = [{k: l[k] for k in ("address", "topics", "logIndex", "data", "removed")}
                for l in receipt["logs"] if l["topics"][0] == TRANSFER]
        check(logs == prior["logs"], "earlier transfer evidence changed")


def markdown(status, windows, reasons):
    lines = ["# Direct settlement review", "", WARNING, "", f"Status · {status}", *reasons, ""]
    if not windows:
        return "\n".join(lines + ["Settlement quantities and final destinations are unknown.", ""])
    lines += [
             "The selected input is debited first. Hop 2 is the pool's same-transaction fee payment.",
             "That fee is included in hop 1. WETH output is a separate observed asset.",
             "Matching events support a Probable allocation. They establish neither coin origin nor control.",
             "Final destinations are unknown. See base/comparison.md for the separate withdrawal and ETH costs."]
    for key, w in windows.items():
        lines += ["", f"## {key.title()} through block {w['through']} · {w['throughUTC']}", "",
                  f"Selected {w['selectedRaw']} raw of {w['inputAsset']}. Unallocated {w['unallocatedRaw']}.",
                  f"Gross {w['allocatedRaw']}, including {w['feeRaw']} fee. Net input {w['netInputRaw']}.",
                  f"WETH raw received {w['wethSelectedRaw']}, withdrawn {w['wethWithdrawnRaw']}, "
                  f"remaining {w['wethRemainingRaw']}. Sender network fees {w['senderFeesWei']['total']} wei.",
                  f"Selected ETH after the withdrawal, in wei. Paid {w['ethWei']['selectedPayments']}, "
                  f"used for fees {w['ethWei']['selectedFees']}, remaining {w['ethWei']['selectedRemaining']}.",
                  "The network fee column is a subset of sender fees. Do not add the withdrawals or fees twice.",
                  "", "| Payment | Input | Included fee | Fee recipient | WETH received | Network fee (wei) |",
                  "|---|---:|---:|---|---:|---:|"]
        lines += [f"| {txlink(x['tx'],8453)} | {x['inputRaw']} | {x['feeRaw']} | "
                  f"{x['feeRecipient']} | {x['outputWethRaw']} | {x['networkFeeWei']['total']} |" for x in w["payments"]]
    return "\n".join(lines)+"\n"


def review(root, work, stage, spec, pin, children, inventory):
    exact(spec, "version chainId router pairPin creditPin history events", "settlement fields")
    children(root, {"packet.json", "base", "manifest.json", "events", "history"})
    check(spec["chainId"] == 8453 and valid_address(spec["router"]) and
          int(spec["router"], 16), "Base router required")
    for folder in ("history", "events"):
        pins = spec[folder]
        check(isinstance(pins, list) and 1 <= len(pins) <= 1000, "capture count")
        children(root/folder, {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
    directory(root/"base")
    raw = read_input(root/"base"/"packet.json")
    check(sha(raw) == spec["pairPin"], "base pin")
    base = parse(raw)
    records = list(base_packet.stream(root/"events", spec["events"]))
    status = base_pair.review(root/"base", stage/"base", base, spec["pairPin"], children, inventory)
    reasons, windows = [], {}
    if status != "reconciled":
        reasons.append("Incomplete underlying paired review. No combined allocation.")
    else:
        try:
            report, old = direct(root, work, stage, spec)
            scope = report["directReview"]
            check((scope["start"], scope["end"]) == (base["first"], base["cutoffs"][-1])
                  and report["credits"][0]["credit"]["to"] == base["wallet"], "scope mismatch")
            if not old:
                raise Missing("no payment")
            rpc, index = sources(records, base, spec["router"], old.keys())
            overlap(old, rpc)
            for name in ("early", "update"):
                source = stage/"base"/name/"check"
                ledger = parse(read_input(source/"weth.json", 40_000_000))
                if name == "update":
                    check(ledger["end"]["blockHash"] == scope["endHash"], "boundary conflict")
                row = join(report, ledger, rpc, index, spec["router"])
                snap = parse(read_input(source/"snapshot.json"))
                row.update(throughUTC=snap["throughUTC"], withdrawal=snap["withdrawal"], ethWei=snap["eth"])
                windows[name] = row
            prior = windows["early"]["payments"]
            # Draws and remaining WETH can change between observations.
            def stable(x):
                return {k:v for k,v in x.items() if k not in ("draws", "remainingWethRaw")}
            check(list(map(stable, prior)) == list(map(stable, windows["update"]["payments"][:len(prior)])),
                  "changed earlier settlement")
        except Missing:
            windows, status = {}, "partial"
            reasons.append("Missing historical payment evidence. No combined allocation.")
        except (ValueError, LookupError, TypeError, AttributeError):
            windows, status = {}, "held"
            reasons.append("Ambiguous, incompatible or disputed payment evidence. No combined allocation.")
    write(stage/"settlement.json", dict(version="base-settlement-review/1", notice=WARNING,
          status=status, reasons=reasons, chainId=8453, router=spec["router"], packetPin=pin,
          windows=windows, terminalShare=None, combinedPrincipal=None))
    (stage/"REVIEW.md").write_text(markdown(status, windows, reasons))
    write(stage/"manifest.json", dict(version="base-settlement-inventory/1", status=status,
          packetPin=pin, notice=WARNING, outputs=inventory(stage)))
    return status
