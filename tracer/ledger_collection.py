"""Bounded follow-up evidence for an already checked, frozen Ethereum observation."""
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import signal
import sys
import time

from acquire_history import PublicTape, Stop
from check_graph import History
from fetch import encode
from handoff import instant, read_input, sha
import ledger_review as ledger
from networks import hosts
import packet
from reconcile import LIMIT, load, parse, require
from reporting import WARNING, write
from resume_packet import Cursor, journal_pin, save, unpack
from snapshot import utc


def options(cli, mode, *, update=False):
    mode.add_argument("--supplement", type=Path, help="Rebuild a pinned capture, then collect only missing ledger reads")
    if not update:
        mode.add_argument("--packet", type=Path, help="Rebuild a frozen Ethereum v1 packet for ledger checks")
    else:
        cli.add_argument("--prior-ledger-pin", help="Trust the original preparation's ledger journal")
    cli.add_argument("--collect-ledger", type=int, metavar="BUDGET", help="Allow bounded public Ethereum reads")
    cli.add_argument("--compare-indexes", action="store_true",
                     help="Compare captured Ethereum token and internal history in both directions")
    cli.add_argument("--ledger-calls", type=int, help="Pause after this many additional HTTP attempts")
    cli.add_argument("--ledger-from", type=Path, help="Existing sealed ledger directory to resume or replay")
    cli.add_argument("--ledger-pin", help="Trusted ledger journal digest")


def enabled(a):
    live = a.collect_ledger is not None
    prior = getattr(a, "prior_ledger_pin", None)
    require(not live or (not a.replay and 1 <= a.collect_ledger <= 2000), "invalid online mode")
    require(not a.supplement or live, "explicit ledger budget required")
    require(not a.ledger_from or not a.acquire, "resume from pinned captures only")
    require(a.ledger_calls is None or (live and 1 <= a.ledger_calls <= a.collect_ledger), "slice")
    require(bool(a.ledger_from) == (a.ledger_pin is not None), "supply journal and pin")
    for pin in (a.ledger_pin, prior):
        require(pin is None or re.fullmatch("[0-9a-f]{64}", pin), "invalid journal pin")
    if a.ledger_from:
        packet.private(a.ledger_from.absolute())
        require(not a.out.absolute().is_relative_to(a.ledger_from.absolute()), "separate output")
    if getattr(a, "packet", None) and not live and not a.ledger_from:
        # Bare packet review is offline. Keep legacy collection and journal profiles unchanged.
        a.compare_indexes = True
    active = live or bool(a.ledger_from) or a.compare_indexes
    require(active or not (prior or getattr(a, "packet", None)), "ledger mode required")
    if active and hasattr(a, "prior"):
        require((a.prior.absolute().parent/"ledger").exists() == bool(prior), "prior ledger pin required")
    return active


def read(path):
    return parse(read_input(path, LIMIT))


def key(request):
    return request["method"], tuple(request["params"])


def schedule(history, starts, report):
    """Return exact missing method groups, cached event IDs and number of reused operations."""
    facts = ledger.candidates(history, set(starts))
    traced = {c["credit"]["tx"] for c in report["credits"]} | {p["tx"] for p in report["movements"]}
    calls = {f[0] for f in facts if f[4] == "ETH"}
    txs = list(dict.fromkeys(f[0] for f in facts))
    tasks, checked, cached = [], set(), 0

    def add(keys, tx=None):
        nonlocal cached
        absent = [k for k in keys if not history.answers.get(k)]
        cached += len(keys)-len(absent)
        if absent:
            tasks.append([dict(method=m, params=list(params), id=i, jsonrpc="2.0")
                          for i, (m, params) in enumerate(absent, 1)])
        elif tx:
            checked.add(tx)

    def event(h):
        methods = ["eth_getTransactionByHash", "eth_getTransactionReceipt"]
        if h in calls:
            methods.append("trace_transaction")
        add([(m, (h,)) for m in methods], h)

    high = calls | traced
    for h in sorted((h for h in txs if h in high), key=lambda h: h not in traced):
        event(h)
    for addr, n in sorted(starts.items(), key=lambda x: (x[1], x[0])):
        require(re.fullmatch(r"0x[a-f0-9]{40}", addr) and history.start <= n <= history.end,
                "wallet out of scope")
        add([("eth_getBalance", (addr, hex(b))) for b in (n-1, history.end)])
    for h in txs:
        if h not in high:
            event(h)
    return tasks, checked, cached


def outcome(row):
    if row["status"] in (401, 403):
        return "provider-refusal"
    if row.get("error") and row["error"] != "transport":
        return row["error"]
    if row["status"] == 200 and "value" in row:
        return None
    return "retry" if row["status"] in (0, 429) or row["status"] >= 500 or row.get("error") else "http-unavailable"


def restore(folder, pin, plan, tasks):
    """Validate a sealed chronological prefix before permitting any new reservation."""
    packet.private(folder)
    require(read_input(folder/"plan.json") == encode(plan), "ledger scope or budget changed")
    require(journal_pin(folder, sha(encode(plan))) == pin, "ledger journal mismatch")
    raw, rows = [], []
    done = retries = size = 0
    reason = None
    for p in sorted((folder/"evidence/history").iterdir()):
        data = read_input(p, LIMIT)
        row = unpack(data)
        size += len(encode(row))
        require(size <= 115_000_000 and len(rows) < plan["budget"] and done < len(tasks)
                and reason in (None, "retry"), "invalid checkpoint boundary")
        batch = tasks[done]
        url = hosts(1)["dRPC"]
        require(row["provider"] == "dRPC" and row["url"] == url and encode(row["payload"]) == encode(batch)
                and row["key"] == sha(encode([url, batch])), "ledger request mismatch")
        require(type(row["status"]) is int and (not row.get("error") or "value" not in row)
                and (row["status"] == 200 or "value" not in row), "invalid response")
        reason = outcome(row)
        if reason is None:
            require(type(row["value"]) is list and len(row["value"]) == len(batch) and re.fullmatch("[a-f0-9]{64}", row["sha256"]),
                    "incomplete response")
            done += 1
            retries = 0
        elif reason == "retry":
            retries += 1
            if retries >= 6 or row.get("retrySeconds", 0) > 120:
                reason = "retry-limit"
        raw.append(data)
        rows.append(row)
    if reason == "retry":
        reason = "attempt-budget" if len(rows) == plan["budget"] else "retry-interrupted"
    return raw, rows, done, reason


class Journal(Cursor):
    """Use the graph collector's transport, synced intents and content seals for exact RPC batches."""
    def __init__(self, folder, doc, plan, raw, rows, calls):
        super().__init__(folder, doc, plan["budget"], None, [], calls+len(rows), sha(encode(plan)))
        self.rows = []
        self.last["dRPC"] = time.monotonic()
        for data, row in zip(raw, rows, strict=True):
            self.reserved += 1
            self.size += len(encode(row))
            self.intent(self.reserved, row["key"])
            save(self.path/f"{self.reserved:05d}.gz", data)
            self.index(row)
        if rows:
            pause = max((instant(r["at"]).timestamp()+r.get("retrySeconds", 0) for r in rows))-time.time()
            self.defer["dRPC"] = time.monotonic()+max(0, pause)

    def read(self, host, url, payload, key):
        self.key = key
        return PublicTape.read(self, host, url, payload, key)

    def index(self, row):
        super().index(row)
        self.rows.append(row)
        print("ledger checkpoint", self.calls, self.last_pin, file=sys.stderr, flush=True)


def advance(folder, doc, plan, tasks, prefix, calls):
    raw, rows, done, reason = prefix
    if not calls:
        # No provider adapter is constructed during offline replay.
        history, journal = folder/"evidence/history", folder/"journal"
        history.mkdir(parents=True)
        journal.mkdir()
        last = sha(encode(plan))
        for i, (data, row) in enumerate(zip(raw, rows, strict=True), 1):
            intent = encode([last, i, row["key"]])
            save(journal/f"{i:05d}.intent", intent)
            save(history/f"{i:05d}.gz", data)
            last = sha(intent+sha(data).encode())
            save(journal/f"{i:05d}.seal", last.encode())
        return last
    session = Journal(folder, doc, plan, raw, rows, calls)
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    old = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            old[sig] = signal.signal(sig, stop)
        for batch in tasks[done:]:
            if reason:
                break
            if session.calls >= session.budget:
                reason = "attempt-budget"
                break
            if stopping or session.calls >= session.ceiling:
                break
            try:
                session.ask("dRPC", payload=batch)
            except Stop as exc:
                reason = str(exc)
                break
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)
    return session.last_pin


def checked_inputs(observation, scope, history):
    pin, data = load(argparse.Namespace(manifest=scope, tape=history, registry=None, events=None, labels=None))
    doc, rows = data["manifest"], data["history"]
    decision = read(observation/"decision.json")
    report = read(observation/"trace/incident.json")
    start = min(c["block"] for c in doc["credits"])
    end = doc["cutoff"]
    require(pin == decision["evidencePin"] and doc["chainId"] == report["chainId"] == 1
            and doc["version"] == "graph-scope/1" and end == report["cutoff"] and 0 < start <= end
            and end-start <= 1_000_000 and utc(decision["ledgerCutoff"]) <= datetime.now(timezone.utc)-timedelta(days=7),
            "unapproved ledger history")
    h = History(rows, start, end)
    require(h.chain_probe and not any(r["provider"] == "dRPC" and r["status"] in (401, 403) for r in rows),
            "missing chain or refused RPC")
    return doc, rows, h, report


def assessment(h, rows, report, checked):
    covered = ledger.coverage(rows, h.start, h.end)
    return ledger.evaluate(h, ledger.wallet_starts(report), covered, checked, len(report["issues"]))


def extend_check(h, attempts, selected):
    """Keep unsupported and failed reads out of history. Their targets still count as attempted."""
    for row in attempts:
        if row["status"] == 200 and "value" in row:
            for q, v in zip(row["payload"], row["value"], strict=True):
                h.answers[key(q)].append(v)
        for q in row["payload"]:
            if q["method"] != "eth_getBalance":
                selected.add(q["params"][0])


def scope(h, result_pin, budget, previous=None):
    return dict(version="ledger-collection/1", provider=hosts(1)["dRPC"], chainId=1,
                start=h.start, cutoff=h.end, resultPin=result_pin, budget=budget, previousLedger=previous)


def prior_records(args, prior_history):
    previous = getattr(args, "prior_ledger_pin", None)
    if not previous:
        return []
    earlier = args.prior/"packet/early"
    _, old_rows, old, traced = checked_inputs(earlier, earlier/"scope.json", prior_history)
    folder = args.prior.absolute().parent/"ledger"
    budget = read(folder/"plan.json")["budget"]
    require(type(budget) is int and 0 <= budget <= min(2000, 5000-len(old_rows)), "prior budget")
    original = scope(old, sha(read_input(args.prior/"result.json")), budget)
    prior_tasks, requested, _ = schedule(old, ledger.wallet_starts(traced), traced)
    _, prior_rows, _, reason = restore(folder, previous, original, prior_tasks)
    require(reason in (None, "attempt-budget"), "prior provider hold")
    extend_check(old, prior_rows, requested)
    require(assessment(old, old_rows, traced, requested)["status"] != "held", "prior conflict")
    return prior_rows


def collect(args, observation, manifest, history, result_pin, prior_rows, allowance):
    doc, rows, h, report = checked_inputs(observation, manifest, history)
    previous = getattr(args, "prior_ledger_pin", None)
    extend_check(h, prior_rows, set())
    starts = ledger.wallet_starts(report)
    tasks, checked, reused = schedule(h, starts, report)
    previous_status = assessment(h, rows, report, checked)
    budget = args.collect_ledger
    if budget is None:
        budget = read(args.ledger_from/"plan.json")["budget"] if args.ledger_from else 0
    remaining = min(2000, 5000-len(rows)-len(prior_rows), allowance)
    if args.collect_ledger is not None:
        budget = min(remaining, budget)
    require(type(budget) is int and 0 <= budget <= remaining, "aggregate ledger budget")
    plan = scope(h, result_pin, budget, previous)
    prefix = ([], [], 0, None)
    if args.ledger_from:
        prefix = restore(args.ledger_from.absolute(), args.ledger_pin, plan, tasks)
    root = args.out.absolute()/"ledger"
    root.mkdir(mode=0o700)
    save(root/"plan.json", encode(plan))
    before = len(prefix[1])
    live = args.collect_ledger is not None
    conflict = previous_status["status"] == "held"
    if before:
        # Never continue past previously observed conflict, even after a crash.
        cached = History(rows, h.start, h.end)
        selected = checked.copy()
        extend_check(cached, [*prior_rows, *prefix[1]], selected)
        conflict |= assessment(cached, rows, report, selected)["status"] == "held"
    calls = (args.ledger_calls or budget) if live and not conflict else 0
    started = time.monotonic()
    pin = advance(root, doc, plan, tasks, prefix, calls)
    elapsed = int(1000*(time.monotonic()-started))
    _, attempts, done, reason = restore(root, pin, plan, tasks)
    extend_check(h, attempts, checked)
    result = assessment(h, rows, report, checked)
    if not reason and result["status"] != "held" and done < len(tasks):
        reason = "attempt-budget" if len(attempts) >= budget else "paused"
    if result["status"] == "held":
        reason = reason or "evidence-conflict"
    status = ("held" if result["status"] == "held" or reason in ("provider-refusal", "invalid-provider-record")
              else "partial" if reason else result["status"])
    detail = dict(plan, notice=WARNING, status=status, stop=reason, ledgerPin=pin, reusedMethods=reused,
                  priorLedgerAttempts=len(prior_rows), baseAttempts=len(rows), ledgerAttempts=len(attempts),
                  completedBatches=done, plannedBatches=len(tasks), pendingBatches=len(tasks)-done,
                  methods=sum(len(r["payload"]) for r in attempts), before=previous_status["counts"],
                  after=result["counts"])
    write(root/"ledger.json", result)
    detail["ledgerSHA256"] = sha(read_input(root/"ledger.json", LIMIT))
    comparison = ""
    if args.compare_indexes:
        from index_compare import attach
        comparison = attach(root, rows, h, starts, detail)
        status, reason = detail["status"], detail["stop"]
    write(root/"result.json", detail)
    (root/"REVIEW.md").write_text("# Supplemental historical ledger review\n\n"+WARNING+
        "\n\nStatus **"+status+"**. Stop reason "+(reason or "none")+".\n\n"+
        ledger.summary(result).replace("check/ledger.json", "ledger.json")+comparison)
    return dict(status=status, ledgerPin=pin, ledgerReason=reason, ledgerAttempts=len(attempts),
                reusedMethods=reused, priorLedgerAttempts=len(prior_rows), resumedAttempts=before,
                pendingBatches=detail["pendingBatches"], newLedgerAttempts=len(attempts)-before,
                ledgerWallMs=elapsed, counts=result["counts"],
                **({"indexes": detail["indexes"]} if comparison else {}))


def integrate(args, output, history, *, update=False, prior_rows=(), allowance=5000, packet_source=None):
    if output["status"] != "reconciled":
        return dict(output, ledgerReason="base-review-held", newLedgerAttempts=0)
    folder = args.out.absolute()/"review"
    if packet_source:
        spec = read(packet_source/"packet.json")
        name = "update" if len(spec["observations"]) == 2 else "early"
        history = packet_source/name/"history"
        manifest = packet_source/name/"scope.json"
        binding = args.pin
    else:
        name = "update" if update else "early"
        manifest = folder/"packet"/name/"scope.json"
        binding = sha(read_input(folder/"result.json"))
    review = collect(args, folder/"packet"/name, manifest, history, binding, prior_rows, allowance)
    if args.compare_indexes:
        from service_summary import export
        review.update(export(args.out.absolute(), name, packet_source, review))
    base = output["newAttempts"]
    return dict(output, accountingStatus=output["status"], newBaseAttempts=base,
                newAttempts=base+review["newLedgerAttempts"], **review)


def from_packet(a):
    source, out = a.packet.absolute(), a.out.absolute()
    packet.private(source)
    packet.private(out.parent)
    spec = read(source/"packet.json")
    require(spec["version"] == "historical-packet/1" and spec["chainId"] == 1
            and not out.is_relative_to(source) and out.name != ".git", "Ethereum v1 packet required")
    out.mkdir(mode=0o700)
    (out/"review").mkdir()
    status = packet.run(source, a.pin, out/"review/packet")
    return integrate(a, dict(status=status, packetPin=a.pin, newAttempts=0), None, packet_source=source)
