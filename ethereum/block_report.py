"""Offline report for a frozen Ethereum window. No RPC calls on replay."""
import argparse
import json
from pathlib import Path

from bounds import first_exit, ordered_eth
from evidence import require
from history import digest
from report import encode, markdown
from scan_blocks import BlockReader, Session, run, validate


def report(tape):
    require(tape["format"] == "canonical-1" and len(tape["reads"]) <= BlockReader.limit,
            "invalid capture or budget")
    q = tape["query"]
    seed = validate(tape["anchor"], q)
    focus = seed["scope"]["focus"]
    state = run(Session(tape))
    issues = state["issues"]
    complete = state["boundaryVerified"] and state["lastCompleteBlock"] == q["end"] and not issues
    flows = ordered_eth(state, focus)
    attribution = first_exit(seed["totals"]["seedWei"], state["opening"], state["closing"], flows,
                             complete=complete, closed_execution=False)
    attribution["seedContinuityVerified"] = False
    if not attribution["reconciled"]:
        issues.append("ETH balance reconciliation unavailable or inconsistent. No forced allocation.")
    if state["nonplain"]:
        issues.append("Nonplain native value excluded. No complete account balance history.")
    lower, upper = (attribution["verifiedSendBounds"][k] for k in ("lowerWei", "upperWei"))
    audit = dict(start=q["start"], end=q["end"], token=q["token"], blocks=state["blocks"],
                 lastEnumeratedBlock=state["lastEnumeratedBlock"], boundaryVerified=state["boundaryVerified"],
                 lastCompleteBlock=state["lastCompleteBlock"], firstUnverified=state["firstUnverified"],
                 calls=len(tape["reads"]), maxCalls=BlockReader.limit, internalEvidence=False,
                 anchorCaptureSha256=digest(tape["anchor"]), seedHeight=seed["cutoff"]["block"],
                 openingWei=str(state["opening"]) if state["opening"] is not None else None,
                 closingWei=str(state["closing"]) if state["closing"] is not None else None,
                 failed=state["failed"], excludedNative=state["nonplain"], attribution=attribution,
                 orderedETH=flows)
    boundaries = [
        "Only plain outer ETH and the selected contract's standard Transfer logs are covered.",
        "Internal ETH evidence unavailable. Missing intervening history and possible offsetting flows prevent attribution.",
        "The seed predates this window. Missing history prevents continuous tracing. Seed credits in the window are zero.",
        "Bounds cover first exits in verified sends only. Fees are separate. Tokens cannot replenish ETH.",
        "One gateway. Repeated header and balance observations are not independent state proofs.",
        "No allocation across pooled funds, swaps or recipients. Gross volume does not establish proceeds.",
        "A zero total means none verified in this subset. Unverified blocks remain unknown.",
        f"Token contract {q['token']}. Token units are raw and excluded from ETH accounting."]
    if state["firstUnverified"] is not None:
        boundaries.append("No whole-window estimate is available across the unverified suffix.")
    last = state["lastCompleteBlock"]
    boundary = "verified" if state["boundaryVerified"] else "unverified"
    estimate = (f"Seed contribution to checked ETH sends ranges from {lower} to {upper} wei."
                if last is not None else "No verified block prefix. Seed contribution unknown.")
    pagination = (f"Requested blocks {q['start']} through {q['end']} inclusive. "
                  f"Last enumerated block {state['lastEnumeratedBlock'] or 'none'}. "
                  f"Whole-window header boundary {boundary}. "
                  f"Last complete scoped block {last or 'unknown'}. "
                  f"First unverified block {state['firstUnverified'] or 'none within scope'}. "
                  f"{estimate}")
    sources = {k: {key: v for key, v in x.items() if key != "value"} for k, x in tape["reads"].items()}
    amounts = {k: str(sum(int(f["raw"]) for f in flows if f["kind"] == k))
               for k in ("send", "credit", "fee")}
    return dict(schema="blockdawg.ethereum.v1", revision=1, visibility="private", chain=1,
                case=seed["case"] + " · canonical blocks", mode="blocks",
                scope=dict(seed["scope"], tokens=[q["token"]]),
                cutoff=dict(block=q["end"], position=None), audit=audit,
                status="held" if issues else "corroborated subset", issues=issues, boundaries=boundaries,
                pagination=pagination, sources=sources, finalized=state["final"],
                ledger=state["ledger"], fees=state["fees"], excluded=[], rejected=[],
                totals=dict(seedWei="0", sendsWei=amounts["send"], otherCreditsWei=amounts["credit"],
                            feeWei=amounts["fee"]), balances={}, supersedes=None,
                corrections=[], captureSha256=digest(tape))


def text_report(r):
    audit = r["audit"]
    info = audit["attribution"]
    lines = ["## Canonical coverage", "",
             "| Block | Transactions | Receipts | Logs | Selected token logs | Focus candidates |",
             "|---|---:|---:|---:|---:|---:|"]
    for x in audit["blocks"]:
        fields = ("block", "transactions", "receipts", "logs", "tokenTransfers", "candidates")
        lines.append("| " + " | ".join(str(x[k]) for k in fields) + " |")
    lines += ["", "## Original ETH seed and first-exit bounds", "",
              f"- Earlier seed principal {info['seedWei']} wei at {audit['seedHeight']}.",
              f"- Opening {audit['openingWei'] or 'unknown'} wei. Closing {audit['closingWei'] or 'unknown'} wei.",
              f"- Arithmetic closing balance {info['arithmeticEndWei'] or 'unknown'} wei.",
              f"- Unexplained difference {info['unexplainedWei'] or 'unknown'} wei.",
              f"- Public reads {audit['calls']} of {audit['maxCalls']}.",
              "- Do not sum marginal upper bounds. The same principal cannot leave twice."]
    for m in info["transfers"]:
        lines.append(f"- {m['id']} · {m['lowerWei']} to {m['upperWei']} wei")
    return markdown(r).replace("## Observed account totals in wei",
                               "\n".join(lines) + "\n\n## Verified window totals in wei")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    tape = json.loads(args.replay.read_text())
    r = report(tape)
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, content in [("capture.json", encode(tape)), ("report.v1.json", encode(r)),
                          ("report.v1.md", text_report(r)),
                          ("ledger.jsonl", "".join(json.dumps(x, sort_keys=True) + "\n" for x in r["ledger"]))]:
        (args.out / name).write_text(content)
    print(encode({k: r[k] for k in ("status", "totals", "issues", "audit")}))
    return 2 if r["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
