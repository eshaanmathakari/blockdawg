"""Offline historical intake from an approved projection and pinned ledger. See INTAKE_PACKET.md."""
import argparse
import math
from pathlib import Path
import re
import sys
import zlib

from fetch import Missing, Tape
from handoff import exact, instant, inventory, read_input, sha
from multi_handoff import directory, select, verify_seed
from networks import NETWORKS
import packet
from reconcile import LIMIT, load, number, parse, require
from reporting import WARNING, write
from snapshot import iso, utc


def observed(value):
    # Never round a fractional receipt time down into the previous second.
    return iso(math.ceil(instant(value).timestamp()))


def projection(raw):
    """Only data fields are permitted. No instructions, arbitrary prose links or paths."""
    doc = parse(raw)
    prose = [doc["disclosure"]["excerpt"]]
    for row in doc["losses"]:
        if row["format"] == "explorer-link":
            prose.append(row["evidence"].partition(":")[0])
    for text in prose:
        require(re.fullmatch(r"[A-Za-z0-9 .,()~$%&'+-]{1,512}", text) and not re.search(
            r"\b(?:ignore|instructions?|prompt|override|download|upload|fetch|send|run|"
            r"publish|open|shell|command|script|system|delete|install|contact|forward|"
            r"browse|click|password|secret|credentials?|private|sign|transfer to)\b", text, re.I),
            "unsupported source text")


def scoped(manifest):
    if manifest["chainId"] == 1:
        return dict(manifest, version="graph-scope/1", maxHops=8, aggregateFloor="1/1000")
    return manifest


def fingerprint(folder):
    return load(argparse.Namespace(manifest=folder/"scope.json", tape=folder/"history",
                                   events=None, registry=None, labels=None))[0]


def prepare(source, review_pin, feed, corpus, folder, *, guarded=False):
    raw = read_input(source/"review.json")
    require(sha(raw) == review_pin, "approval pin mismatch")
    review = parse(raw)
    manifest, audit = select(feed, corpus, review, capacity_only=guarded)
    projection(corpus)
    chain, end = manifest["chainId"], manifest["cutoff"]
    folder.mkdir()
    scope = folder/"scope.json"
    write(scope, scoped(manifest))
    history = folder/"history"
    history.mkdir()
    directory(source/"history")
    rows = sorted((source/"history").iterdir())
    require(1 <= len(rows) <= 5000, "invalid capture count")
    size = 0
    for i, path in enumerate(rows, 1):
        require(path.name == f"{i:05d}.gz", "unexpected capture or gap")
        data = read_input(path, LIMIT)
        size += len(data)
        require(size <= 128_000_000, "capture input limit")
        (history/path.name).write_bytes(data)
    require(fingerprint(folder) == review["checkerPin"], "unapproved manifest or capture")
    records = inventory(history, chain)
    tape = Tape(history, live=False, chain=chain)
    require(number(tape.rpc("eth_chainId")) == chain and number(tape.rpc("eth_blockNumber")) > end+64,
            "historical chain or depth missing")
    references = {}
    links = audit["transactionReferences"]
    for credit in manifest["credits"]:
        tx = credit["tx"]
        verify_seed(tape, credit, review["day"], links[tx])
        url = f'https://{NETWORKS[chain].explorer}/tx/{tx}'
        references[tx] = dict(tx=tx, source=url, retrieved=observed(links[tx]["retrieved"]),
                              corpusSHA256=review["corpusSHA256"])
    require(fingerprint(folder) == review["checkerPin"], "evidence changed")
    selected = folder.parent/(folder.name+"-selected.json")
    write(selected, manifest)
    # Use only navigation links in the report. Source locations, excerpts and
    # publisher identities remain in the original pinned operator directory.
    public_rows = [dict(c, source=references[c["tx"]]["source"]) for c in manifest["credits"]]
    write(scope, scoped(dict(manifest, credits=public_rows)))
    decision = dict(notice=WARNING, reviewPin=review_pin, checkerPin=review["checkerPin"],
                    selectedManifestSHA256=sha(selected.read_bytes()),
                    projectedPin=fingerprint(folder), sourceIndex=review["sourceIndex"],
                    listedUsd=audit["listedUsd"], feedSHA256=review["feedSHA256"],
                    corpusSHA256=review["corpusSHA256"], feedObserved=observed(audit["feedAsOf"]),
                    disclosureObserved=observed(audit["projectDisclosure"]["retrieved"]),
                    storedRecords=records["attempts"], captureDigest=records["sha256"],
                    creditEvidence=[dict(tx=tx, movementId=links[tx]["movementId"],
                                         blockHash=links[tx]["blockHash"], format=links[tx]["format"],
                                         retrieved=ref["retrieved"]) for tx, ref in references.items()])
    available = max(decision["feedObserved"], decision["disclosureObserved"],
                    *(x["retrieved"] for x in references.values()))
    # The exact historical cutoff block is operator approved. A next header
    # must still bracket the block time under the snapshot checker.
    boundary = tape.rpc("eth_getBlockByNumber", hex(end), False)
    require(number(boundary["number"]) == end, "cutoff mismatch")
    decision.update(sourcesBy=available, ledgerBlock=end,
                    ledgerTime=iso(number(boundary["timestamp"])))
    return review, references, decision


def build(root, pin, work, stage, history_split=None):
    raw = read_input(root/"intake.json")
    require(sha(raw) == pin, "intake pin mismatch")
    plan = parse(raw)
    import capacity_packet
    if plan["version"] == "saved-capacity/1":
        return capacity_packet.archive(root, pin, plan, stage)
    review_issues = plan["version"] == "intake-packet/4"
    guarded = review_issues or plan["version"] == "intake-packet/3"
    from withdrawal_review import requested
    observe = requested(plan)
    exact(plan, "version reviewPin asOf extensionPin"+(" exchange" if guarded else "")
          +(" withdrawals" if observe else ""), "intake fields")
    times = plan["asOf"]
    extension = plan["extensionPin"]
    paired = plan["version"] == "intake-packet/2"
    require((guarded or paired or plan["version"] == "intake-packet/1") and type(times) is list and 1 <= len(times) <= 2
            and all(utc(t) for t in times) and (len(times) == 1 or times[0] < times[1])
            and (extension is None or len(times) == 2), "ordered review times required")
    fields = {"feed.gz", "links.json", "review.json", "intake.json", "history"}
    if guarded:
        require(type(plan["exchange"]) is list and len(plan["exchange"]) == len(times),
                "one exchange choice per observation")
        fields.update(n+"-exchange.json" for n, v in zip(("early", "update"), plan["exchange"]) if v is not None)
    packet.children(root, fields | ({"extension"} if extension is not None else set()))
    feed, corpus = read_input(root/"feed.gz", 8_000_000), read_input(root/"links.json")
    review, refs, info = prepare(root, plan["reviewPin"], feed, corpus, work/"selected", guarded=guarded)
    evidence = [(work/"selected", info)]
    if extension is not None:
        packet.children(root/"extension", {"review.json", "history"})
        newer, more, update = prepare(root/"extension", extension, feed, corpus, work/"later", guarded=guarded)
        require(dict(newer, cutoff=review["cutoff"], checkerPin=review["checkerPin"]) == review
                and refs == more and newer["cutoff"] > review["cutoff"]
                and update["ledgerTime"] > info["ledgerTime"], "scope changed or window did not advance")
        evidence.append((work/"later", update))
    elif len(times) == 2:
        require(times[0] < info["sourcesBy"], "a checked update needs extended ledger evidence")
        evidence.append(evidence[0])

    frozen, checks = work/"frozen", work/"checks"
    frozen.mkdir()
    checks.mkdir()
    rows, decisions = [], []
    for name, at, (folder, audit) in zip(("early", "update")[:len(times)], times, evidence, strict=True):
        row = dict(asOf=at, selection=None)
        if audit["sourcesBy"] <= at:
            require(audit["ledgerTime"] <= at, "ledger exceeds information cutoff")
            folder.rename(frozen/name)
            row.update(selection=dict(evidencePin=audit["projectedPin"], references=list(refs.values())))
            decisions.append((name, audit))
        # Use the ordinary bounded window for a hold followed by a release.
        # No later ledger timestamp or transaction data appears in a hold.
        rows.append(row)
    if len(decisions) == len(rows):
        for row, (_, audit) in zip(rows, decisions, strict=True):
            row["observeUntil"] = audit["ledgerTime"]
    chain = review["chainId"]
    require(not observe or chain == 1, "Ethereum withdrawal observation required")
    if guarded:
        paired = chain == 137
        capacity_checks, unsupported = capacity_packet.preflight(root, work, frozen, rows, plan, refs, chain, history_split=history_split)
        if unsupported:
            return capacity_packet.finish(stage, pin, capacity_checks,
                source="Reviewed intake. Capacity or asset scope prevents full reconciliation.",
                review_issues=review_issues)
    seconds = 365*86400
    # After a hold, derive the shared cap using the checked ledger alone.
    if decisions and len(decisions) != len(rows):
        folder = frozen/decisions[0][0]
        tape = Tape(folder/"history", live=False, chain=chain)
        start = min(number(tape.rpc("eth_getBlockByNumber", hex(c["block"]), False)["timestamp"])
                    for c in parse((folder/"scope.json").read_bytes())["credits"])
        seconds = int(utc(decisions[0][1]["ledgerTime"]).timestamp())-start
        require(1 <= seconds <= 365*86400, "unsupported observation window")
    spec = dict(version="historical-packet/2" if paired else "historical-packet/1", caseId="review-"+pin[:12], chainId=chain,
                marker=times[0], windowSeconds=seconds, registryPin=None, materialBps=10,
                observations=rows)
    write(frozen/"packet.json", spec)
    packet_pin = sha((frozen/"packet.json").read_bytes())
    status = packet.build(frozen, packet_pin, checks, stage, observations=refs, history_split=history_split)
    # Projection files contain transaction navigation links only. Replay
    # still requires the separately pinned source records, never this output.
    (stage/"frozen.json").write_bytes((frozen/"packet.json").read_bytes())
    for name, audit in decisions:
        scope = frozen/name/"scope.json"
        (stage/name/"scope.json").write_bytes(scope.read_bytes())
        report = parse(read_input(stage/name/"trace"/"incident.json", LIMIT))
        require(chain == 137 or (report["coverage"] and
                all(x["through"] == audit["ledgerBlock"] for x in report["coverage"])),
                "incomplete native frontier")
        require(report["cutoff"] == audit["ledgerBlock"] and
                [x["credit"]["tx"] for x in report["credits"]] == list(refs), "credit set changed")
        write(stage/name/"intake-audit.json", audit)
        with (stage/name/"trace"/"incident.md").open("a") as f:
            f.write("\nCredit links navigate to ledger records. The original source type and "
                    "receipt times are recorded in the intake audit. No service labels were assessed.\n")
    summary = stage/"REVIEW.md"
    with summary.open("a") as f:
        f.write("\nNo live collection or first-publication timing. Availability uses the latest required "
                "retrieval. The ledger is reconstructed retrospectively. Feed estimates cover the "
                "incident and cannot establish coverage for selected raw credits.\n")
    manifest = parse((stage/"manifest.json").read_bytes())
    outputs = packet.inventory(stage)
    outputs.pop("manifest.json")
    manifest.update(intakePin=pin, outputs=outputs, basis="Reviewed retrieval")
    if guarded:
        return capacity_packet.finish(stage, pin, capacity_checks, source="Reviewed intake", base=manifest,
                                      review_issues=review_issues)
    write(stage/"manifest.json", manifest)
    return status


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--root", type=Path, required=True)
    cli.add_argument("--pin", required=True)
    cli.add_argument("--out", type=Path, required=True)
    import return_summary
    return_summary.arguments(cli)
    args = cli.parse_args()
    try:
        status = packet.run(args.root, args.pin, args.out, builder=return_summary.wrap(build, args))
    except (ValueError, TypeError, LookupError, OSError, EOFError, ArithmeticError, Missing,
            AttributeError, RecursionError, zlib.error, AssertionError) as exc:
        # Do not echo untrusted corpus data, identifiers or paths on failure.
        print("No intake packet committed.", type(exc).__name__,
              "Check input pins, roles, source times, ledger coverage and output path.", file=sys.stderr)
        return 1
    return_summary.show(args)
    print("Private historical intake:", status)
    return 0 if status == "reconciled" else 2


if __name__ == "__main__":
    sys.exit(main())
