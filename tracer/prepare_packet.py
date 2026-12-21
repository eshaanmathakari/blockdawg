"""One bounded historical acquisition or a strictly offline replay. See PREPARE.md."""
import argparse
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import time
import zlib

from acquire_history import PublicTape, Stop, boundaries, collect, now
from fetch import Missing, Tape
from handoff import exact, read_input, sha
from intake_packet import build, fingerprint, observed, projection, scoped
from multi_handoff import select
import packet
from reconcile import LIMIT, parse, require
from reporting import WARNING, write
from snapshot import utc

FILES = {"plan.json", "feed.gz", "links.json"}
INVALID = (ValueError, LookupError, ArithmeticError, EOFError, AttributeError, TypeError,
           RecursionError, AssertionError, Missing, zlib.error)


def authorize(root, pin):
    packet.children(root, FILES)
    raw = read_input(root/"plan.json")
    require(sha(raw) == pin, "approval digest mismatch")
    plan = parse(raw)
    exact(plan, "version review startBlock startTime endTime sourcesBy maxAttempts", "plan fields")
    require(plan["version"] == "historical-acquisition/1" and type(plan["maxAttempts"]) is int
            and 1 <= plan["maxAttempts"] <= 5000, "invalid acquisition plan")
    review = plan["review"]
    require("checkerPin" not in review, "use a fresh evidence directory")
    feed, corpus = read_input(root/"feed.gz", 8_000_000), read_input(root/"links.json")
    projection(corpus)
    # The source selection precedes capture. Only the resulting frozen tape supplies a checker pin.
    doc, audit = select(feed, corpus, dict(review, checkerPin=None))
    start, end, asof = (utc(plan[k]) for k in ("startTime", "endTime", "sourcesBy"))
    lo, hi = plan["startBlock"], doc["cutoff"]
    require(type(lo) is int and 0 < lo == doc["credits"][0]["block"] <= hi < 2**63
            and hi-lo <= 1_000_000 and start.date().isoformat() == review["day"]
            and start <= end <= min(asof, datetime.now(timezone.utc)-timedelta(days=7))
            and end-start <= timedelta(days=365), "invalid historical bounds")
    for c in doc["credits"]:
        require(int(c["tx"], 16) and int(c["raw"]) < 2**256 and c["index"] < 2**32
                and (doc["chainId"] == 137 or (c["kind"] == "trace" and
                     re.fullmatch(r"trace:(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*", c["location"]))),
                "unsupported credit")
    available = max(observed(audit["feedAsOf"]), observed(audit["projectDisclosure"]["retrieved"]),
                    *(observed(x["retrieved"]) for x in audit["transactionReferences"].values()))
    return plan, doc, audit, available <= plan["sourcesBy"]


def copy_inputs(source, dest, pin):
    packet.private(source)
    packet.children(source, FILES)
    dest.mkdir()
    for name in sorted(FILES):
        (dest/name).write_bytes(read_input(source/name, 8_000_000 if name == "feed.gz" else 1_000_000))
    return authorize(dest, pin)


def index(folder, budget, target=None):
    packet.private(folder)
    paths = sorted(folder.iterdir())
    require(len(paths) <= budget, "attempt count")
    result, total = [], 0
    if target:
        target.mkdir()
    for i, path in enumerate(paths, 1):
        require(path.name == f"{i:05d}.gz", "capture sequence")
        raw = read_input(path, LIMIT)
        total += len(raw)
        require(total <= 128_000_000, "capture size")
        result.append(sha(raw))
        if target:
            (target/path.name).write_bytes(raw)
    return result


def acquire(source, dest, pin):
    plan, doc, audit, available = copy_inputs(source, dest/"source", pin)
    history = dest/"history"
    meta = dict(version="historical-capture/1", notice=WARNING, planPin=pin,
                chainId=doc["chainId"], stage="sources", hold="sources-after-cutoff",
                byProvider={}, rpcMethods=0, started=None, finished=None, elapsedMs=0)
    if available:
        tape = PublicTape(history, doc, plan["maxAttempts"])
        started = time.monotonic()
        meta.update(started=now(), hold=None)
        try:
            with redirect_stdout(io.StringIO()):
                collect(tape, plan, doc, audit)
        except Stop as exc:
            meta["hold"] = str(exc)
        except INVALID:
            meta["hold"] = "missing-or-conflicting-"+tape.stage
        meta.update(finished=now(), stage=tape.stage, elapsedMs=int(1000*(time.monotonic()-started)),
                    byProvider=tape.counts, rpcMethods=tape.rpc_units)
    else:
        history.mkdir()
    meta["records"] = index(history, plan["maxAttempts"])
    write(dest/"capture.json", meta)
    return sha((dest/"capture.json").read_bytes())


def process(bundle, pin, work, dest):
    """No public adapter is opened here. Rebuild packet only from approved immutable bytes."""
    packet.children(bundle, {"source", "history", "capture.json"})
    raw = read_input(bundle/"capture.json")
    require(sha(raw) == pin, "capture pin mismatch")
    meta = parse(raw)
    exact(meta, "version notice planPin chainId stage hold byProvider rpcMethods started finished "
          "elapsedMs records", "capture fields")
    plan, doc, _, available = copy_inputs(bundle/"source", work/"approved", meta["planPin"])
    require(meta["version"] == "historical-capture/1" and meta["chainId"] == doc["chainId"]
            and (available or meta["hold"] == "sources-after-cutoff"), "invalid capture")
    case = work/"intake"
    case.mkdir()
    pins = index(bundle/"history", plan["maxAttempts"], case/"history")
    require(pins == meta["records"] and len(pins) == sum(meta["byProvider"].values()), "capture changed")
    summary = dict(version="prepared-review/1", notice=WARNING, capturePin=pin, status="held",
                   chainId=doc["chainId"], attempts=len(pins), planPin=meta["planPin"],
                   reason=meta["hold"], intakePin=None, checkerPin=None, packetFiles=None)
    if meta["hold"] is not None:
        require(type(meta["hold"]) is str and re.fullmatch("[a-z-]{1,60}", meta["hold"]), "hold code")
    else:
        require(available and pins, "no evidence")
        for name in ("feed.gz", "links.json"):
            (case/name).write_bytes((work/"approved"/name).read_bytes())
        write(case/"scope.json", scoped(doc))
        try:
            key = fingerprint(case)
            # A capture pin authenticates bytes. Independently bind those bytes to the plan again.
            tape = Tape(case/"history", chain=doc["chainId"])
            require(not tape.down and tape.counts == meta["byProvider"], "provider or counter conflict")
            boundaries(tape, plan, doc)
            (case/"scope.json").rename(work/"reviewed-scope.json")
            write(case/"review.json", dict(plan["review"], checkerPin=key))
            spec = dict(version="intake-packet/4", reviewPin=sha((case/"review.json").read_bytes()),
                        asOf=[plan["sourcesBy"]], extensionPin=None, exchange=[None])
            write(case/"intake.json", spec)
            intake_pin = sha((case/"intake.json").read_bytes())
            summary.update(intakePin=intake_pin, checkerPin=key)
            status = packet.run(case, intake_pin, dest/"packet", builder=build)
            summary.update(status=status, reason=None if status == "reconciled" else "packet-hold",
                           packetFiles=packet.inventory(dest/"packet"))
        except INVALID:
            summary["reason"] = "incomplete-or-inconsistent-packet"
    write(dest/"result.json", summary)
    return summary


def run(source, out, pin, online, *, ledger_args=None):
    source, out = source.absolute(), out.absolute()
    packet.private(source)
    packet.private(out.parent)
    require(not out.exists() and not out.is_symlink() and out.name != ".git"
            and not out.is_relative_to(source) and re.fullmatch("[a-f0-9]{64}", pin), "fresh output required")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work = Path(tmp)
        result = work/"result"
        result.mkdir(mode=0o700)
        if online and ledger_args:
            require(authorize(source, pin)[1]["chainId"] == 1, "Ethereum ledger required")
        if online:
            bundle = result/"evidence"
            bundle.mkdir()
            pin = acquire(source, bundle, pin)
        else:
            bundle = source
        start = time.monotonic()
        summary = process(bundle, pin, work, result)
        ms = int(1000*(time.monotonic()-start))
        if ledger_args and summary["status"] == "reconciled":
            require(summary["chainId"] == 1, "Ethereum ledger required")
            allowance = parse(read_input(work/"approved/plan.json"))["maxAttempts"]-summary["attempts"]
            if not online:
                # Retain the validated private inputs so the update command can use this review.
                bundle_copy = result/"evidence"
                bundle_copy.mkdir()
                raw = read_input(bundle/"capture.json")
                require(sha(raw) == pin, "changed capture")
                (bundle_copy/"capture.json").write_bytes(raw)
                (work/"approved").rename(bundle_copy/"source")
                (work/"intake/history").rename(bundle_copy/"history")
        else:
            allowance = 0
        # Reserve a fresh parent. Even an empty directory created concurrently must survive.
        out.mkdir(mode=0o700)
        result.rename(out/"review")
        if ledger_args:
            from ledger_collection import integrate
            base = dict(status=summary["status"], reason=summary["reason"], capturePin=pin,
                        newAttempts=summary["attempts"] if online else 0, offlineMs=ms)
            summary = integrate(ledger_args, base, out/"review/evidence/history", allowance=allowance)
    return summary, ms


def main():
    import ledger_collection as lc
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--acquire", type=Path)
    mode.add_argument("--replay", type=Path)
    mode.add_argument("--resume-history", type=Path, help="Resume a pinned Ethereum token history checkpoint")
    cli.add_argument("--history-requests", type=int, help="Pause before the next uncached history request")
    cli.add_argument("--token-seed", action="store_true", help="Reviewed Ethereum or BNB token seed to checked packet")
    cli.add_argument("--token-continuation", action="store_true", help="Prepare a pinned second-wallet review")
    cli.add_argument("--bnb-token", action="store_true", help="pinned reviewed BNB token credit")
    cli.add_argument("--bnb", action="store_true", help="approved BNB native seed and historical cutoff")
    cli.add_argument("--bnb-cache", type=Path, help="prior pinned BNB packet for offline recovery")
    cli.add_argument("--bnb-cache-pin")
    lc.options(cli, mode)
    cli.add_argument("--pin", required=True)
    cli.add_argument("--out", required=True, type=Path)
    a = cli.parse_args()
    try:
        if a.token_seed:
            import reviewed_token
            outcome = reviewed_token.run(a)
            print(json.dumps(outcome))
            return 2 if outcome["status"] == "partial" else 3
        require(not a.resume_history and a.history_requests is None, "token seed option required")
        active = lc.enabled(a)
        require(a.bnb or not (a.bnb_cache or a.bnb_cache_pin), "BNB option required")
        if a.token_continuation:
            import prepare_continuation
            outcome = prepare_continuation.run(a)
        elif a.bnb_token:
            import prepare_token
            require(not (a.bnb or active) and (a.acquire or a.replay), "standalone BNB token review")
            outcome = prepare_token.run(a.acquire or a.replay, a.out, a.pin, a.acquire is not None)
        elif a.bnb:
            import prepare_bnb
            require(not active and (a.acquire or a.replay), "standalone BNB preparation required")
            outcome = prepare_bnb.run(a.acquire or a.replay, a.out, a.pin, a.acquire is not None,
                                      cache=a.bnb_cache, cache_pin=a.bnb_cache_pin)
        elif a.packet:
            outcome = lc.from_packet(a)
        else:
            result, ms = run(a.acquire or a.replay or a.supplement, a.out, a.pin, a.acquire is not None,
                             ledger_args=a if active else None)
            outcome = result if active else dict(status=result["status"], reason=result["reason"], offlineMs=ms,
                                                  capturePin=result["capturePin"],
                                                  newAttempts=result["attempts"] if a.acquire else 0)
    except INVALID + (OSError,):
        print("Rejected plan, paths, packet or ledger checkpoint. Disregard incomplete outputs.", file=sys.stderr)
        return 1
    print(json.dumps(outcome))
    return 0 if outcome["status"] == "reconciled" else 2


if __name__ == "__main__":
    sys.exit(main())
