"""Prepare a direct token review from a frozen trace without accepting downstream hints."""
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import re
import tempfile
import time

import ledger_collection as ledger
import packet
import prepare_token
import token_review as check
from fetch import encode
from handoff import read_input, sha
from prepare_packet import INVALID, index
from reconcile import LIMIT, number, parse, require
from reporting import WARNING, write
from resume_packet import save


class Refused(Exception):
    pass


def batches(keys):
    return [[dict(method=m, params=list(params), id=i, jsonrpc="2.0")
             for i, (m, params) in enumerate(keys[offset:offset+3], 1)]
            for offset in range(0, len(keys), 3)]


def schedule(root, files, report):
    """Require the pinned seed and both histories before requesting historical state."""
    rows, tape, rpc = check.records(root, files)
    if any(r["provider"] == "dRPC" and r["status"] in (401, 403) for r in rows):
        raise Refused()
    seed, end = check.event(report["seed"]), report["cutoff"]
    asset = check.identifier(report["seed"]["asset"])
    start, wallet = seed["block"], seed["recipient"]
    require(report["version"] == "first-pass-1" and report["notice"] == WARNING and
            report["chainId"] == 1 and report["maxHops"] == 2 and report["aggregateFloor"] == "1/1000"
            and report["seed"]["ok"] is True and report["seed"]["confidence"] in ("Confirmed", "Probable")
            and type(end) is int and 0 < start <= end <= start+100000, "unsupported trace")
    header = rpc("eth_getBlockByNumber", hex(end), False)
    cutoff = check.identifier(header["hash"], 64)
    require(number(header["number"]) == end and number(rpc("eth_blockNumber")) > end+64 and
            0 < number(header["timestamp"]) <= datetime.now(timezone.utc).timestamp()-7*86400, "old cutoff")
    logs = check.indexed(rows, rpc, wallet, asset, start, end, cutoff)
    selected = [l for l in logs if check.binding(seed, l)]
    require(len(selected) == 1, "seed mismatch")
    check.receipt(tape, rpc, selected[0], asset)

    # Start only from independently enumerated transfers. The report cannot add RPC targets.
    claims = {}
    for m in report["movements"]:
        if m["asset"] == asset and m["from"] == wallet:
            k = check.identity(check.event(m))
            require(k not in claims, "duplicate first hop")
            claims[k] = m
    left = int(seed["raw"])
    carriers, first, events = Counter(), {wallet: (start, seed["index"])}, []
    for l in logs:
        n, i, h, a, dest, x, j, _ = l
        if (n, i) == (start, seed["index"]) and x and j != seed["log"]:
            raise ValueError("shared seed")
        if a != wallet or not x or not left or (n, i) <= (start, seed["index"]):
            continue
        m = claims.pop((h, j))
        amount = min(x, left)
        require(a != dest and m["hop"] == 1 and check.binding(check.credit(m), l)
                and number(m["amount"]) == number(m["basis"]) == amount, "root allocation")
        left -= amount
        events.append(l)
        # Do not expand through inferred conversions or unsupported first-hop receipts.
        if "swapOutput" not in m:
            rpc("eth_getTransactionReceipt", h)
            rpc("eth_getTransactionByHash", h)
            if check.event_receipt(tape, l, asset)[0]:
                carriers[dest] += amount
                first.setdefault(dest, (n, i))
    require(not claims, "unknown root payment")
    wallets = [wallet]+check.recipients(carriers, seed, report)
    for w in wallets[1:]:
        history = check.indexed(rows, rpc, w, asset, start, end, cutoff)
        require(all(l in history for l in logs if l[3:5] == (wallet, w) and l[5]), "credit disagreement")
        events.extend(l for l in history if l[3] == w and l[:2] >= first[w] and l[5])

    keys = {}
    for n, i, h, a, dest, x, j, bh in sorted(events):
        check.identifier(h, 64)
        require(start <= n <= end, "out of scope")
        for method in ("eth_getTransactionByHash", "eth_getTransactionReceipt"):
            keys[method, (h,)] = None
        keys["eth_getBlockByNumber", (hex(n), False)] = bh
    for w in wallets:
        for height in (first[w][0]-1, end):
            keys["eth_getCode", (check.identifier(w), hex(height))] = False
    pending = []
    for k, expected in keys.items():
        if not tape.answers.get(k):
            pending.append(k)
            continue
        value = rpc(k[0], *k[1])
        require(not isinstance(value, dict) or "error" not in value, "cached error")
        if k[0] == "eth_getBlockByNumber":
            require(value["hash"] == expected and number(value["number"]) == number(k[1][0]), "header mismatch")
        elif k[0] == "eth_getCode":
            require(value is False, "unsupported wallet")
    for l in events:
        if all(tape.answers.get((m, (l[2],))) for m in ("eth_getTransactionByHash", "eth_getTransactionReceipt")):
            check.event_receipt(tape, l, asset)

    doc = dict(chainId=1, credits=[seed], cutoff=end, blockHash=cutoff, asset=asset)
    return doc, batches(pending), len(keys)-len(pending), wallets


def copy_base(source, pin, target):
    actual, bnb, files = check.inputs(source)
    require(actual == pin and not bnb, "expected pinned Ethereum history")
    target.mkdir()
    for name in ["history", "support"]:
        (target/name).mkdir()
    (target/"report.json").write_bytes(read_input(check.report_path(source), LIMIT))
    for name in files:
        (target/name).write_bytes(read_input(source/name, LIMIT))
    require(check.inputs(target)[0] == pin, "input changed")
    return files


def collect(a, target, files):
    report = parse(read_input(target/"report.json", LIMIT))
    try:
        doc, tasks, cached, wallets = schedule(target, files, report)
    except Refused:
        require(not a.ledger_from, "unusable base")
        return dict(stop="provider-refusal")
    except (check.MissingRecord, LookupError):
        require(not a.ledger_from, "unusable base")
        return dict(stop="missing-prerequisite")
    except INVALID:
        require(not a.ledger_from, "unusable base")
        return dict(stop="conflict-or-unsupported")
    budget = a.collect_ledger
    if budget is None:
        budget = ledger.read(a.ledger_from/"plan.json")["budget"]
    require(type(budget) is int and budget > 0, "invalid budget")
    prior = sum(name.startswith("support/") for name in files)
    require(budget+prior <= 500, "supplement cap")
    plan = dict(version="token-collection/1", budget=budget, inputPin=a.pin, scope=doc, wallets=wallets,
                requestsPin=sha(encode(tasks)))
    prefix = ([], [], 0, None)
    if a.ledger_from:
        prefix = ledger.restore(a.ledger_from.absolute(), a.ledger_pin, plan, tasks)
    root = a.out.absolute()/"ledger"
    root.mkdir(mode=0o700)
    save(root/"plan.json", encode(plan))
    before = len(prefix[1])
    calls = (a.ledger_calls or budget) if a.supplement else 0
    # Re-check sealed evidence before spending any more calls. No rewriting the old tape.
    for i, body in enumerate(prefix[0], prior+1):
        save(target/"support"/f"{i:05d}.gz", body)
    if calls and before and not prefix[3]:
        try:
            schedule(target, check.inputs(target)[2], report)
        except (Refused, *INVALID):
            calls = 0
            prefix = (*prefix[:3], "prefix-conflict")
    if not tasks or prefix[3] or prefix[2] == len(tasks):
        calls = 0
    start = time.monotonic()
    pin = ledger.advance(root, doc, plan, tasks, prefix, calls)
    elapsed = int(1000*(time.monotonic()-start)) if calls else 0
    raw, attempts, done, reason = ledger.restore(root, pin, plan, tasks)
    for i, body in enumerate(raw[before:], prior+before+1):
        save(target/"support"/f"{i:05d}.gz", body)
    reason = reason or prefix[3]
    if not reason and done < len(tasks):
        reason = "attempt-budget" if len(attempts) >= budget else "checkpoint"
    return dict(stop=reason, ledgerPin=pin, batches=len(tasks), pendingBatches=len(tasks)-done,
                cachedMethods=cached, plannedMethods=sum(map(len, tasks)), resumedAttempts=before,
                newAttempts=len(attempts)-before, acquisitionMs=elapsed)


def from_bnb(source, pin, target, work):
    # The processor replays the original approval and its exact ordered request sequence.
    packet.children(source, {"plan.json", "history", "capture.json"})
    require(sha(read_input(source/"capture.json")) == pin, "BNB capture pin")
    target.mkdir()
    bundle = target/"evidence"
    bundle.mkdir()
    for name in ("plan.json", "capture.json"):
        (bundle/name).write_bytes(read_input(source/name))
    index(source/"history", 500, bundle/"history")
    output = work/"base"
    output.mkdir()
    meta = prepare_token.process(bundle, pin, output)
    if "reportSHA256" not in meta:
        return meta.get("reason") or "missing-base-report"
    (output/"report.json").rename(target/"report.json")
    return None


def run(a):
    online = a.supplement is not None
    require(not (a.acquire or a.packet or a.bnb or a.compare_indexes)
            and not (a.bnb_token and (online or a.ledger_from))
            and re.fullmatch("[a-f0-9]{64}", a.pin), "token profile")
    source, out = (a.supplement or a.replay).absolute(), a.out.absolute()
    packet.private(source)
    packet.private(out.parent)
    require(not out.exists() and not out.is_symlink() and out.name != ".git"
            and not out.is_relative_to(source), "fresh output required")
    start = time.monotonic()
    detail = dict(stop=None, newAttempts=0, acquisitionMs=0)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        work = Path(temp)
        target = work/"evidence"
        if a.bnb_token:
            reason = from_bnb(source, a.pin, target, work)
            if reason:
                out.mkdir(mode=0o700)
                held = dict(version="token-preparation/1", notice=WARNING, status="held",
                            reason=reason, capturePin=a.pin, newAttempts=0)
                write(out/"preparation.json", held)
                return dict(held, offlineMs=int(1000*(time.monotonic()-start)), acquisitionMs=0)
        elif online or a.ledger_from:
            files = copy_base(source, a.pin, target)
            out.mkdir(mode=0o700)
            detail.update(collect(a, target, files))
        else:
            target = source
        checkpoint, bnb, files = check.inputs(target)
        if target == source:
            require(checkpoint == a.pin, "checkpoint mismatch")
            out.mkdir(mode=0o700)
        else:
            if a.bnb_token:
                out.mkdir(mode=0o700)
            target = target.rename(out/"evidence")
        dest = work/"review"
        status = packet.run(target, checkpoint, dest, builder=check.build)
        raw = read_input(dest/"summary.json", LIMIT)
        summary = parse(raw)
        reason = summary["reason"]
        if detail["stop"] and reason is None:
            # A failed prerequisite cannot authorize release of a less restrictive standalone review.
            held = dict(version="token-preparation/1", notice=WARNING, status="held",
                        reason=detail["stop"], packetPin=checkpoint)
            write(out/"preparation.json", held)
            total = int(1000*(time.monotonic()-start))
            return dict(held, **detail, offlineMs=total-detail["acquisitionMs"])
        dest.rename(out/"review")
        meta = dict(version="token-preparation/1", notice=WARNING, status=status, reason=reason,
                    chainId=56 if bnb else 1, packetPin=checkpoint, summaryPin=sha(raw),
                    capturedAttempts=sum(path.endswith(".gz") for path in files))
        write(out/"preparation.json", meta)
        total = int(1000*(time.monotonic()-start))
        return dict(meta, **detail, offlineMs=total-detail["acquisitionMs"])
