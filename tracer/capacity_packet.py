"""Pinned, offline payment review for guarded intake and held archive diagnostics."""
import argparse

import capacity
from fetch import Tape
from handoff import exact, read_input, sha
import packet
from reconcile import LIMIT, load, parse, require
from reporting import WARNING, write
from snapshot import utc
from withdrawal_review import requested


def supplement(root, name, approved, at, chain):
    if approved is None:
        return None
    exact(approved, "sha256 observed", "supplement fields")
    require(chain == 1 and utc(approved["observed"]) <= utc(at), "late or unsupported evidence")
    raw = read_input(root/(name+"-exchange.json"), LIMIT)
    require(sha(raw) == approved["sha256"], "receipt supplement changed")
    return parse(raw)


def summarize(review):
    counts = dict(verified=0, partial=0, held=0)
    fees = {}
    for payment in review["payments"]:
        row = payment["conversion"]
        if not row:
            continue
        state = "verified" if row["verified"] else "held"
        if not row["verified"] and row.get("receiptMatched") and row.get("heldAt") == "execution":
            state = "partial"
        row["state"] = state
        counts[state] += 1
        if "networkFeeWei" in row:
            fee = row["networkFeeWei"]
            require(fees.setdefault(payment["tx"], fee) == fee, "fee conflict")
    return dict(status=review["status"], reasons=review["reasons"], conversions=counts,
                payments=len(review["payments"]), shared=sum(len(p["claims"]) > 1 for p in review["payments"]),
                excessPayments=sum(int(p["excess"]) > 0 for p in review["payments"]),
                unresolvedByAsset=review["unresolvedByAsset"], combinedAmount=None,
                # No fee is inferred for an unobserved receipt.
                observedReturnFeesWei=fees)


def section(name, summary):
    c = summary["conversions"]
    lines = [f'## {name.title()} payment capacity · {summary["status"]}', '',
             f'{summary["payments"]} payments, {summary["shared"]} shared, '
             f'{summary["excessPayments"]} over capacity.',
             f'Conversions · {c["verified"]} verified, {c["partial"]} partial, {c["held"]} held.',
             'See capacity.json for individual claims, original units and receipt fees.']
    lines.extend('- '+reason for reason in summary["reasons"])
    return lines + ['']


def compare(checks):
    """Do not add snapshots. Require stable payment identities for a cumulative window."""
    if not checks.get("early") or not checks.get("update"):
        return None
    def index(name):
        payments = checks[name][0]["payments"]
        table = {(p["tx"], p["location"]): p for p in payments}
        require(len(table) == len(payments), "duplicate capacity row")
        return table
    before, after = index("early"), index("update")
    require(before.keys() <= after.keys(), "missing earlier payment")
    revisions = []
    for key, prior in before.items():
        new = after[key]
        require(all(prior[k] == new[k] for k in ("asset", "capacity", "block", "index")),
                "changed payment in advancing window")
        old_state = (prior["conversion"] or {}).get("state")
        new_state = (new["conversion"] or {}).get("state")
        if old_state != new_state or prior["claims"] != new["claims"]:
            revisions.append(dict(tx=key[0], location=key[1], before=old_state, after=new_state,
                                  allocationChanged=prior["claims"] != new["claims"]))
    return dict(newPayments=len(after)-len(before), revisions=revisions)


def finish(stage, pin, checks, *, source, base=None, review_issues=False):
    """Capacity is a veto only. It cannot approve a missing source or accounting result."""
    manifest = base or dict(notice=WARNING, status="held", observations={k: "held" for k in checks})
    lines = ["", capacity.CAUTION, "Compare windows separately. Never sum revisions or assets.",
             "Conversion evidence does not prove credit provenance. Fees are separate.", ""]
    summaries = {}
    for name, item in checks.items():
        folder = stage/name
        folder.mkdir(exist_ok=True)
        if item is None:
            summaries[name] = None
            lines.append(name.title()+" · no eligible observation. Capacity unknown.\n")
            continue
        review, binding = item
        summary = summaries[name] = summarize(review)
        if "withdrawals" in review:
            w = summary["withdrawals"] = review["withdrawals"]["summary"]
            lines += [f'{name.title()} · {w["matchedLegs"]} withdrawal credits in {w["ordered"]} '
                      f'ordered transactions, {w["held"]} held. {w["multipleEqualWithoutExtras"]} of '
                      f'{w["multiple"]} multiple-withdrawal subtotals equal the return without extra native calls.',
                      "See capacity.json for log and trace order. These observations grant no conversion capacity."]
        if "issueReview" in binding:
            summary["issueReview"] = binding["issueReview"]
            for issue in binding["issueReview"]:
                if issue["state"] == "creation-alias":
                    lines += ["The account index displayed the derived creation address as the outer "
                              "recipient. The outer value was zero. Only the internal credit is selected. "
                              "Outer gas is shown separately in capacity.json."]
                elif issue["state"] == "coverage-notice":
                    lines += ["The trace carries the standard coverage notice. Incident completeness remains unknown."]
                else:
                    lines += ["Unresolved provider issue. The payment review remains held."]
        write(folder/"capacity.json", dict(review, binding=binding, summary=summary))
        lines += section(name, summary)
        if base:
            require(review["status"] == "within-capacity", "failed preflight")
            require(sha(read_input(folder/"trace"/"incident.json", LIMIT)) == binding["reportSHA256"],
                    "different checked report")
            decision = parse(read_input(folder/"decision.json", LIMIT))
            decision["capacity"] = summary
            write(folder/"decision.json", decision)
        else:
            write(folder/"decision.json", dict(notice=WARNING, status="held", capacity=summary,
                                              accounting="not established", source=source))
    difference = compare(checks)
    if difference is not None:
        lines += [f'{difference["newPayments"]} new payments. '
                  f'{len(difference["revisions"])} earlier payment reviews changed.']
    if not base:
        lines = [WARNING, "Held. No combined amount or endpoint coverage is established.",
                 "Independent accounting is unavailable for this selection. "+source, ""] + lines
    with (stage/"REVIEW.md").open("a") as f:
        f.write("\n".join(lines)+"\n")
    outputs = packet.inventory(stage)
    outputs.pop("manifest.json", None)
    version = "review-manifest/4" if review_issues else "review-manifest/3"
    manifest.update(version=version, intakePin=pin, sourceReview=source,
                    capacity=summaries, capacityComparison=difference, combinedAmount=None, outputs=outputs)
    write(stage/"manifest.json", manifest)
    return manifest["status"]


def archive(root, pin, plan, stage):
    """Saved reports cannot enter a reviewed-source packet through this diagnostic."""
    observe = requested(plan)
    exact(plan, "version capacityPin"+(" withdrawals" if observe else ""), "saved fields")
    packet.children(root, {"intake.json", "claims"})
    folder = root/"claims"
    packet.private(folder)
    data = read_input(folder/"review.json", LIMIT)
    require(sha(data) == plan["capacityPin"], "unapproved claims")
    doc = parse(data)
    require(1 <= len(doc["reports"]) <= 64 and 1 <= len(doc["history"]) <= 5000, "invalid count")
    expected = {"review.json", "history"} | {f"{i+1:03d}.json" for i in range(len(doc["reports"]))}
    if doc["exchange"] is not None:
        expected.add("exchange.json")
    packet.children(folder, expected)
    packet.children(folder/"history", {f"{i+1:05d}.gz" for i in range(len(doc["history"]))})
    result = capacity.batch(folder, plan["capacityPin"], packet=True, withdrawals=observe)
    return finish(stage, pin, {"saved": (result, dict(capacityPin=plan["capacityPin"]))},
                  source="Saved claims only. No source approval.")


def preflight(root, work, frozen, rows, plan, refs, chain, history_split=None):
    checks, unsupported = {}, False
    for name, row, approved in zip(("early", "update")[:len(rows)], rows, plan["exchange"], strict=True):
        if not row["selection"]:
            require(approved is None, "supplement without eligible selection")
            checks[name] = None
            continue
        proof = supplement(root, name, approved, row["asOf"], chain)
        folder = frozen/name
        key, data = load(argparse.Namespace(manifest=folder/"scope.json", tape=folder/"history",
                                            labels=None, events=None, registry=None))
        require(key == row["selection"]["evidencePin"], "selection changed")
        doc = data["manifest"]
        target = work/("capacity-"+name)
        target.mkdir()
        # Replay the exact same scope and tape as the strict checker, in separate scratch space.
        packet.frozen_inputs(folder, target, key)
        digest = packet.replay(target, target/"trace", chain, doc, list(refs.values()), refs, history_split=history_split)
        report = parse(read_input(target/"incident.json", LIMIT))
        require(report["cutoff"] == doc["cutoff"] and
                [x["credit"]["tx"] for x in report["credits"]] == list(refs), "report scope changed")
        if proof is not None:
            selected = {m["tx"] for m in report["movements"] if "swapOutput" in m}
            require(all(r["tx"] in selected for r in proof["records"]), "unrelated exchange")
        seed_tape = None
        if chain == 1 and any(c["kind"] == "trace" for c in doc["credits"]):
            seed_tape = Tape(target/"history", live=False, chain=1), doc["credits"]
        binding = dict(reportSHA256=digest, evidencePin=key, exchange=approved, cutoff=doc["cutoff"])
        capacity_input = report
        if plan["version"] == "intake-packet/4" and chain == 1:
            from packet_issues import classify
            decisions = classify(report, data["history"])
            binding["issueReview"] = decisions
            unresolved = [issue for issue, check in zip(report["issues"], decisions, strict=True)
                          if check["state"] not in ("coverage-notice", "creation-alias")]
            capacity_input = dict(report, issues=unresolved)
        result = capacity.review([capacity_input], data["history"], proof, packet_chain=chain,
                                 seed_tape=seed_tape, withdrawals=requested(plan))
        checks[name] = result, binding
        if result["status"] == "held" or (chain == 1 and (
                any(c["asset"] != "ETH" for c in doc["credits"])
                or any(p["conversion"] for p in result["payments"]))):
            unsupported = True
    return checks, unsupported
