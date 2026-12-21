"""One approved historical token seed, bounded trace and direct continuation review."""
from argparse import Namespace
from contextlib import redirect_stdout
from fractions import Fraction
import io
from pathlib import Path
import re
import tempfile
import time

import token_history
import cli
from fetch import Tape, encode
from handoff import exact, instant, read_input, sha
import packet
import prepare_continuation
import prepare_packet as pp
import prepare_token
from reconcile import LIMIT, parse, require, number
from reporting import WARNING, markdown, write
import token_review


def trace(tape, p):
    """Fail before address discovery on a different network, window or seed position."""
    n, end = p["block"], p["through"]
    require(number(tape.rpc("eth_chainId")) == 1 and number(tape.rpc("eth_blockNumber")) > end+64,
            "network or depth")
    for height, expected in ((n, p["blockHash"]), (end, p["throughHash"])):
        header = tape.rpc("eth_getBlockByNumber", hex(height), False)
        require(number(header["number"]) == height and header["hash"] == expected and
                0 < number(header["timestamp"]) <= instant(p["reviewedAt"]).timestamp()-7*86400,
                "historical boundary")
    seed, rows = cli.trace_seed(tape, p["tx"], p["asset"], p["recipient"])
    require(seed["kind"] == "log" and seed["location"] == f"log:{p['logIndex']}" and
            seed["block"] == n and seed["index"] == p["index"] and seed["from"] == p["sender"] and
            seed["to"] == p["recipient"] and seed["asset"] == p["asset"] and
            seed["raw"] == int(p["raw"]) and seed["ok"], "seed mismatch")
    h = p["tx"]
    rec = tape.rpc("eth_getTransactionReceipt", h)
    tx = tape.rpc("eth_getTransactionByHash", h)
    require(all(r["blockHash"] == p["blockHash"] and number(r["blockNumber"]) == n and
                number(r["transactionIndex"]) == p["index"] for r in (tx, rec))
            and rec["transactionHash"] == h, "receipt position")
    opts = Namespace(hops=2, floor=Fraction(1, 1000), index_fallback=False, reason=None,
                     budget=p["traceBudget"], chain=1)
    with redirect_stdout(io.StringIO()):
        return cli.single_report(tape, seed, rows, end, opts, use_labels=False)


def base(source, pin, online, bundle):
    """Copy only immutable inputs. Replay needs no precomputed report or labels file."""
    prior = failed = None
    if online:
        packet.children(source, {"plan.json"})
        plan_pin = pin
    else:
        raw = read_input(source/"capture.json")
        require(sha(raw) == pin, "capture pin")
        meta = parse(raw)
        failed = meta.get("traceHold")
        require(failed is None or failed in ("provider-refusal", "attempt-budget", "trace-unavailable",
                                             "seed-or-history-unverified", "history-conflict"), "invalid failure")
        exact(meta, "version planPin history ledgerPin"+(" traceHold" if failed else ""), "capture fields")
        require(meta["version"] == "token-seed-capture/1", "version")
        plan_pin, prior = meta["planPin"], meta["ledgerPin"]
        require(prior is None or re.fullmatch("[a-f0-9]{64}", prior), "ledger pin")
        packet.children(source, {"plan.json", "history", "capture.json"} | ({"ledger"} if prior else set()))
    raw = read_input(source/"plan.json", 16384)
    require(sha(raw) == plan_pin, "plan pin")
    p = prepare_token.validate_plan(parse(raw), ethereum=True)
    require(instant(p["reviewedAt"]).timestamp() <= time.time(), "future review")
    if not online:
        require(pp.index(source/"history", p["traceBudget"], bundle/"history") == meta["history"],
                "history mismatch")
    (bundle/"plan.json").write_bytes(raw)
    return p, plan_pin, prior, failed


def offline_tape(bundle, budget):
    history = bundle/"history"
    files = ["history/"+path.name for path in sorted(history.iterdir())]
    rows, _, _ = token_review.records(bundle, files)
    tape = Tape(bundle/"unused", False, budget, 1)
    for row in rows:
        old = tape.cache.get(row["key"])
        require(not old or old["status"] != 200 or (row["status"] == 200 and
                encode(old["value"]) == encode(row.get("value"))),
                "inconsistent retry")
        require(row["provider"] not in tape.down, "read after refusal")
        tape.index(row)
    return tape


def continue_trace(a, work, source, bundle, plan, prior, online):
    """The continuation command owns planning, request seals and all allocation checks."""
    check = work/"check"
    pin = token_review.inputs(work/"base")[0]
    budget = plan["maxAttempts"]-plan["traceBudget"]
    request = Namespace(acquire=None, packet=None, bnb=False, compare_indexes=False, bnb_token=False,
                        out=check, pin=pin, ledger_from=source/"ledger" if prior else None, ledger_pin=prior,
                        collect_ledger=budget if online else None, ledger_calls=a.ledger_calls,
                        supplement=work/"base" if online else None, replay=None if online else work/"base")
    if prior:
        packet.private(source/"ledger")
        require(parse(read_input(source/"ledger/plan.json"))["budget"] == budget, "changed budget")
    result = prepare_continuation.run(request)
    if (check/"ledger").exists():
        (check/"ledger").rename(bundle/"ledger")
    return result

def report_files(result, rendered, review, summary_pin):
    # Do not suggest a measured closing balance or service coverage from activity alone.
    for row in rendered["endpoints"]:
        if row["ending"] in ("holding", "residual balance"):
            row["ending"] = "history incomplete"
    counts = rendered["summary"]["endings"]
    for key in ("holding", "residual balance"):
        if key in counts:
            counts["history incomplete"] = counts.get("history incomplete", 0)+counts.pop(key)
    rendered["summary"]["labelledShare"] = "Unassessed"
    rendered["issues"].append("Screening trace only. No service registry or closing token balances. "
                              "See review/summary.json for independently checked onward allocation.")
    raw = read_input(review/"summary.json", LIMIT)
    require(sha(raw) == summary_pin, "changed review")
    summary = parse(raw)
    rendered["continuationReview"] = {k: summary[k] for k in
        ("status", "asset", "observed", "allocated", "unextended", "feesWei", "terminalRaw")}
    rendered["continuationReview"]["summaryPin"] = summary_pin
    result.mkdir()
    write(result/"report.json", rendered)
    text = markdown(rendered).replace("**Unassessed** credited to source-labelled terminals.",
                                      "Service coverage unassessed.")
    title, rest = text.split("\n", 1)
    lines = [title, "", "## Independent continuation review · partial", "",
             f"Selected direct sends {summary['observed']} raw token units. "
             f"Allocated through the second hop {summary['allocated']}. "
             f"Without a checked continuation {summary['unextended']}.",
             f"Direct second-hop network fees {summary['feesWei']} ETH wei.",
             "Opening token balances and terminal share unknown. The wider graph below is provisional.",
             "Open review/summary.json with this SHA-256 to inspect per-payment evidence.", "",
             f"`{summary_pin}`", "", "## Screening trace", rest]
    (result/"report.md").write_text("\n".join(lines))


def bnb_review(a, source, out):
    """Retain the original BNB observation, keeping second-hop allocation withheld."""
    require(not a.supplement and a.ledger_calls is None, "BNB has no second index")
    raw = read_input(source/"plan.json", 16384)
    p = prepare_token.approve(raw, a.pin if a.acquire else sha(raw))
    require(p["version"] == "bnb-token-review/2", "explicit stop list required")
    out.mkdir(mode=0o700)
    observed = prepare_token.run(source, out/"observation", a.pin, bool(a.acquire))
    capture = source
    if a.acquire:
        capture = (out/"observation/evidence").rename(out/"capture")
    check = Namespace(acquire=None, replay=capture, supplement=None, packet=None, bnb=False,
                      bnb_token=True, compare_indexes=False, ledger_from=None,
                      pin=observed["capturePin"], out=out/"checked")
    result = prepare_continuation.run(check)
    require(result["status"] == "held", "unexpected single-index allocation")
    if (out/"checked/review").exists():
        (out/"checked/review").rename(out/"review")
    info = dict(version="token-seed-result/1", notice=WARNING, status="held",
                reason=result["reason"] or "single-index", traceAttempts=observed["attempts"],
                supportAttempts=0, terminalShare=None, capturePin=observed["capturePin"],
                summaryPin=result.get("summaryPin"))
    write(out/"status.json", info)
    return dict(info, newAttempts=observed["newAttempts"],
                acquisitionMs=observed["acquisitionMs"] if a.acquire else 0,
                offlineMs=observed["offlineMs"]+result["offlineMs"])


def run(a):
    require(not (a.bnb or a.bnb_cache or a.bnb_cache_pin or a.token_continuation or a.packet
                 or a.compare_indexes or a.collect_ledger is not None or a.ledger_from or a.ledger_pin)
            and re.fullmatch("[a-f0-9]{64}", a.pin), "standalone seed profile")
    source, out = (a.acquire or a.resume_history or a.supplement or a.replay).absolute(), a.out.absolute()
    require(a.history_requests is None or (not a.bnb_token and (a.acquire or a.resume_history)
            and 1 <= a.history_requests <= 500), "invalid history request limit")
    packet.private(source)
    packet.private(out.parent)
    require(not out.exists() and not out.is_symlink() and out.name != ".git" and
            not out.is_relative_to(source), "fresh private output")
    if a.bnb_token:
        require(not a.resume_history, "Ethereum only")
        return bnb_review(a, source, out)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work = Path(tmp)
        bundle = work/"capture"
        bundle.mkdir()
        resume = None
        if a.resume_history or (a.replay and (source/"checkpoint.json").is_file()):
            plan, raw, pins, state = token_history.load_checkpoint(source, a.pin)
            plan_pin, prior, failed = state["planPin"], None, None
            resume = raw, pins, state
        else:
            plan, plan_pin, prior, failed = base(source, a.pin, bool(a.acquire), bundle)
        limit = plan["traceBudget"]
        require(a.ledger_calls is None or (not a.replay and
                1 <= a.ledger_calls <= plan["maxAttempts"]-limit), "supplement slice")
        out.mkdir(mode=0o700)
        acquisition = fresh = 0
        review = {}
        if a.acquire or resume:
            bundle, failed, acquisition, fresh, paused = token_history.acquire(
                a, source, out, plan, plan_pin, trace, resume)
            if paused:
                return dict(paused, newAttempts=fresh, reusedAttempts=len(pins) if resume else 0,
                            acquisitionMs=acquisition, offlineMs=int(1000*(time.monotonic()-started))-acquisition)
        else:
            bundle = bundle.rename(out/"capture")
        hold = failed
        history = pp.index(bundle/"history", limit)
        try:
            # Live calls cannot contribute unless the recorded responses reproduce the trace.
            tape = offline_tape(bundle, limit)
            rendered = trace(tape, plan)
            if any(row["through"] != plan["through"] for row in rendered["coverage"]):
                hold = hold or "incomplete-index"
        except pp.INVALID:
            hold = hold or "seed-or-history-unverified"
        if not hold:
            folder = work/"base"
            folder.mkdir()
            pp.index(bundle/"history", limit, folder/"history")
            write(folder/"report.json", rendered)
            review = continue_trace(a, work, source, bundle, plan, prior, not a.replay)
            acquisition += review["acquisitionMs"]
            hold = review["stop"] or review["reason"]
            # Missing base history has no supplemental journal. Use the same
            # evidence-level hold on first preparation and offline replay.
            if not review.get("ledgerPin") and review["reason"]:
                hold = review["reason"]
            if (work/"check/review").exists():
                (work/"check/review").rename(out/"review")
            if not hold and review["status"] == "partial":
                report_files(out/"result", rendered, out/"review", review["summaryPin"])
            else:
                hold = hold or "no-supported-continuation"
        require(not prior or review.get("ledgerPin"), "unreplayed supplement")
        meta = dict(version="token-seed-capture/1", planPin=plan_pin, history=history,
                    ledgerPin=review.get("ledgerPin"))
        if failed:
            meta["traceHold"] = failed
        write(bundle/"capture.json", meta)
        capture_pin = sha(read_input(bundle/"capture.json"))
        info = dict(version="token-seed-result/1", notice=WARNING, status="held" if hold else "partial",
                    reason=hold, capturePin=capture_pin, summaryPin=review.get("summaryPin"),
                    traceAttempts=len(history), supportAttempts=review.get("resumedAttempts", 0)+review.get("newAttempts", 0),
                    pendingBatches=review.get("pendingBatches"), terminalShare=None)
        write(out/"status.json", info)
        elapsed = int(1000*(time.monotonic()-started))
        return dict(info, newAttempts=fresh+review.get("newAttempts", 0),
                    reusedAttempts=len(history)-fresh+review.get("resumedAttempts", 0),
                    acquisitionMs=acquisition, offlineMs=elapsed-acquisition)
