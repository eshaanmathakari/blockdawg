"""One historical extension of a pinned private prepared review. See UPDATE.md."""
import argparse
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from functools import partial
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import time

from acquire_history import Stop, now, pages
from extend_history import Extension, extend, headers, observations, permitted, validate
from fetch import Tape, encode
from handoff import capture, exact, read_input, sha
from intake_packet import build, fingerprint, scoped
import packet
from prepare_packet import INVALID, authorize, index, process
from reconcile import LIMIT, parse, require
from reporting import WARNING, write
from snapshot import compare, utc


def load(path):
    return parse(read_input(path, LIMIT))


def check_plan(plan, old, doc, attempts):
    exact(plan, "version capturePin resultPin chainId cutoff endBy sourcesBy maxAttempts", "extension plan")
    require(plan["version"] == "historical-extension/1" and type(plan["chainId"]) is int
            and plan["chainId"] == doc["chainId"] in (1, 137)
            and type(plan["maxAttempts"]) is int and 1 <= plan["maxAttempts"] <= 5000-attempts
            and type(plan["cutoff"]) is int and doc["cutoff"] < plan["cutoff"] < 2**63
            and plan["cutoff"]-old["startBlock"] <= 1_000_000
            and utc(old["sourcesBy"]) < utc(plan["sourcesBy"])
            and utc(old["endTime"]) < utc(plan["endBy"]) <= min(
                utc(plan["sourcesBy"]), utc(old["startTime"])+timedelta(days=365),
                datetime.now(timezone.utc)-timedelta(days=7)), "extension scope")


def rebuild(prior, plan, work):
    packet.children(prior, {"packet", "result.json", "evidence"})
    raw = read_input(prior/"result.json")
    require(sha(raw) == plan["resultPin"], "original result changed")
    previous = parse(raw)
    require(previous["capturePin"] == plan["capturePin"] and previous["status"] == "reconciled"
            and packet.inventory(prior/"packet") == previous["packetFiles"], "original packet changed")
    base = work/"original"
    base.mkdir()
    process(prior/"evidence", plan["capturePin"], work, base)
    require((base/"result.json").read_bytes() == raw
            and packet.inventory(base/"packet") == previous["packetFiles"], "prior replay differs")
    old, doc, _, available = authorize(work/"approved", previous["planPin"])
    require(available, "missing sources")
    check_plan(plan, old, doc, previous["attempts"])
    prefix = Tape(work/"intake"/"history", chain=doc["chainId"])
    require(not prefix.down and all(r["status"] == 200 and "value" in r for r in prefix.cache.values()),
            "incomplete prior requests")
    return old, doc, prefix


def acquire(delta, raw, plan, old, doc, prefix):
    delta.mkdir()
    (delta/"plan.json").write_bytes(raw)
    directory = delta/"history"
    budget, split = plan["maxAttempts"], doc["cutoff"]
    t = Extension(directory, dict(doc, cutoff=plan["cutoff"]), budget, prefix, split)
    meta = dict(version="extension-capture/1", planPin=sha(raw), started=now(), hold=None)
    start = time.monotonic()
    try:
        if (plan["cutoff"]-split+2)//3+1 > budget:
            raise Stop("attempt-budget")
        with redirect_stdout(io.StringIO()):
            extend(t, old, plan, doc)
    except Stop as exc:
        meta["hold"] = str(exc)
    except INVALID:
        meta["hold"] = "incomplete-or-conflicting-"+t.stage
    meta.update(stage=t.stage, finished=now(), elapsedMs=int(1000*(time.monotonic()-start)),
                byProvider=t.counts, rpcMethods=t.rpc_units, records=index(directory, budget))
    write(delta/"capture.json", meta)
    return sha((delta/"capture.json").read_bytes())


def join(history, suffix, prefix, old, doc, plan):
    split, end = doc["cutoff"], plan["cutoff"]
    # No successful observation can replace another, including an exact duplicate.
    seen = set(prefix.cache)
    observed = set()
    scope = Tape(suffix, chain=doc["chainId"])
    scope.start, scope.end = split+1, end
    scope.log_pages = ({encode(b) for b in pages(doc["credits"][0], split+1, end)}
                       if scope.chain == 137 else set())
    for i, path in enumerate(sorted(suffix.iterdir()), prefix.calls+1):
        data = read_input(path, LIMIT)
        row = capture(data)
        host = row["provider"]
        require(row["url"].startswith(scope.hosts[host]) and
                permitted(scope, host, row["url"].removeprefix(scope.hosts[host]), row["payload"], observed),
                "unapproved suffix request")
        require(row["key"] not in seen and row["status"] not in (401, 403), "overlap or refusal")
        if row["status"] == 200 and "value" in row:
            seen.add(row["key"])
            observed.update(observations(row))
        (history/f"{i:05d}.gz").write_bytes(data)
    t = Tape(history, chain=doc["chainId"])
    require(set(t.cache) == seen, "unfinished request")
    t.start, t.end = split+1, end
    blocks = headers(t, old, plan)
    for key, row in t.cache.items():
        if key not in prefix.cache:
            validate(row, blocks, end)
            if key in scope.cache and isinstance(row["payload"], list):
                for q, r in zip(row["payload"], row["value"], strict=True):
                    if q["method"] == "eth_getBlockByNumber":
                        require(r == blocks[int(q["params"][0], 0)], "conflicting boundary observation")
    return blocks


def paired(work, stage, old, doc, plan, prefix):
    root = work/"intake"
    extra = root/"extension"
    extra.mkdir()
    history = extra/"history"
    index(root/"history", prefix.calls, history)
    join(history, work/"suffix", prefix, old, doc, plan)
    write(extra/"scope.json", scoped(dict(doc, cutoff=plan["cutoff"])))
    key = fingerprint(extra)
    (extra/"scope.json").rename(work/"extended-scope.json")
    write(extra/"review.json", dict(old["review"], cutoff=plan["cutoff"], checkerPin=key))
    spec = load(root/"intake.json")
    spec.update(asOf=[old["sourcesBy"], plan["sourcesBy"]], exchange=[None, None],
                extensionPin=sha(read_input(extra/"review.json")))
    write(root/"intake.json", spec)
    pin = sha(read_input(root/"intake.json"))
    status = packet.run(root, pin, stage, builder=partial(build, history_split=doc["cutoff"]))
    return status, pin


def changes(original, stage):
    def snapshot(path):
        return load(path/"check"/"snapshot.json")
    early, later = stage/"early", stage/"update"
    first, last = snapshot(early), snapshot(later)
    require(snapshot(original)["accounting"] == first["accounting"] and
            read_input(original/"trace"/"incident.json", LIMIT) ==
            read_input(early/"trace"/"incident.json", LIMIT), "original observation differs")
    change = compare(first, last)
    prior = load(early/"trace"/"incident.json")["movements"]
    updated = load(later/"trace"/"incident.json")["movements"]
    require(updated[:len(prior)] == prior, "earlier fee or movement changed")
    before, after = first["accounting"], last["accounting"]
    require(after["lastBlock"] > before["lastBlock"] and before["totals"].keys() == after["totals"].keys(),
            "incomparable observation")
    return dict(change=change, asset=before["asset"], fromTime=before["lastBlockTime"],
                throughTime=after["lastBlockTime"], before=before["totals"], after=after["totals"],
                delta={k: str(int(v)-int(before["totals"][k])) for k, v in after["totals"].items()},
                payments=[before["payments"], after["payments"]],
                allocations=[before["allocations"], after["allocations"]],
                endingsChanged=before["endings"] != after["endings"])


def process_delta(delta, pin, plan, old, doc, prefix, work, dest):
    data = read_input(delta/"capture.json")
    require(sha(data) == pin, "delta changed")
    meta = parse(data)
    exact(meta, "version planPin started hold stage finished elapsedMs byProvider rpcMethods records",
          "capture fields")
    records = index(delta/"history", plan["maxAttempts"], work/"suffix")
    require(records == meta["records"], "changed suffix")
    counts, units = {}, 0
    for path in (work/"suffix").iterdir():
        row = capture(read_input(path, LIMIT))
        host = row["provider"]
        counts[host] = counts.get(host, 0)+1
        if host == "dRPC":
            units += len(row["payload"]) if isinstance(row["payload"], list) else 1
    require(counts == meta["byProvider"] and units == meta["rpcMethods"], "counter conflict")
    require(meta["version"] == "extension-capture/1" and meta["records"] == records
            and sum(meta["byProvider"].values()) == len(records)
            and (meta["hold"] is None or re.fullmatch("[a-z-]{1,70}", meta["hold"])), "changed suffix")
    summary = dict(version="extended-review/1", notice=WARNING, status="held", reason=meta["hold"],
                   priorCapturePin=plan["capturePin"], priorResultPin=plan["resultPin"],
                   planPin=meta["planPin"], capturePin=pin, chainId=prefix.chain,
                   start=doc["cutoff"]+1, end=plan["cutoff"], anchor=doc["cutoff"]+1,
                   priorAttempts=prefix.counts, priorUnique=len(prefix.cache), suffixAttempts=meta["byProvider"],
                   packetFiles=None, comparison=None)
    if meta["hold"] is None:
        step = "suffix-or-packet"
        try:
            status, intake = paired(work, work/"candidate", old, doc, plan, prefix)
            summary.update(status=status, intakePin=intake, reason=None if status == "reconciled" else "packet-hold")
            if status == "reconciled":
                step = "original-observation"
                summary["comparison"] = changes(work/"original"/"packet"/"early", work/"candidate")
            summary["packetFiles"] = packet.inventory(work/"candidate")
            (work/"candidate").rename(dest/"packet")
        except INVALID:
            summary.update(status="held", reason="inconsistent-"+step, comparison=None)
    write(dest/"result.json", summary)
    return summary


def run(prior, source, pin, out, online, *, ledger_args=None):
    prior, source, out = [p.absolute() for p in (prior, source, out)]
    packet.private(prior)
    packet.private(source.parent if online else source)
    packet.private(out.parent)
    require(not out.exists() and not out.is_symlink() and out.name != ".git"
            and not out.is_relative_to(prior) and not out.is_relative_to(source)
            and re.fullmatch("[a-f0-9]{64}", pin), "fresh private output required")
    if online:
        raw = read_input(source)
        require(sha(raw) == pin, "plan digest")
    else:
        packet.children(source, {"plan.json", "history", "capture.json"})
        data = read_input(source/"capture.json")
        require(sha(data) == pin, "delta digest")
        raw = read_input(source/"plan.json")
        require(sha(raw) == parse(data)["planPin"], "plan changed")
    plan = parse(raw)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work = Path(tmp)
        dest = work/"review"
        dest.mkdir(mode=0o700)
        start = time.monotonic()
        old, doc, prefix = rebuild(prior, plan, work)
        if ledger_args:
            from ledger_collection import integrate, prior_records
            require(doc["chainId"] == 1, "Ethereum ledger required")
            prior_rows = prior_records(ledger_args, work/"intake/history")
            require(plan["maxAttempts"] <= 5000-prefix.calls-len(prior_rows), "aggregate update limit")
        verified = time.monotonic()
        delta = dest/"delta" if online else source
        if online:
            pin = acquire(delta, raw, plan, old, doc, prefix)
        ready = time.monotonic()
        require(sha(read_input(delta/"capture.json")) == pin, "delta changed")
        result = process_delta(delta, pin, plan, old, doc, prefix, work, dest)
        end = time.monotonic()
        if ledger_args and not online and result["status"] == "reconciled":
            retained = dest/"delta"
            retained.mkdir()
            (retained/"plan.json").write_bytes(raw)
            (retained/"capture.json").write_bytes(data)
            (work/"suffix").rename(retained/"history")
        out.mkdir(mode=0o700)
        dest.rename(out/"review")
        outcome = dict(status=result["status"], reason=result["reason"], capturePin=pin,
                       priorMs=int(1000*(verified-start)), acquisitionWallMs=int(1000*(ready-verified)) if online else 0,
                       revisionMs=int(1000*(end-ready)), newAttempts=sum(result["suffixAttempts"].values()) if online else 0)
        if ledger_args:
            allowance = plan["maxAttempts"]-sum(result["suffixAttempts"].values())
            outcome = integrate(ledger_args, outcome, work/"intake/extension/history", update=True,
                                prior_rows=prior_rows, allowance=allowance)
        return outcome


def main():
    import ledger_collection as lc
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--prior", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--acquire", type=Path)
    mode.add_argument("--replay", type=Path)
    lc.options(parser, mode, update=True)
    parser.add_argument("--pin", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        active = lc.enabled(args)
        outcome = run(args.prior, args.acquire or args.replay or args.supplement, args.pin, args.out,
                      args.acquire is not None, ledger_args=args if active else None)
    except INVALID + (OSError,):
        print("Rejected plan, prior evidence, capture or output path.", file=sys.stderr)
        return 1
    print(json.dumps(outcome))
    return 0 if outcome["status"] == "reconciled" else 2


if __name__ == "__main__":
    sys.exit(main())
