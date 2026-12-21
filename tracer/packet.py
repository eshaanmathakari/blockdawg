"""Build a private review from frozen local evidence. See PACKET.md."""
import argparse
from contextlib import redirect_stdout
from fractions import Fraction
import io
from pathlib import Path
import re
import sys
import tempfile
import zlib

import dated
import packet_tokens
from fetch import Missing
from handoff import exact, read_input, sha
from incident_run import execute
from multi_handoff import directory
from reconcile import load, parse, require, LIMIT
from reporting import WARNING, write
import snapshot


def private(path):
    directory(path)
    code = Path(__file__).resolve().parents[1]
    require(not path.is_relative_to(code), "use a private directory outside the code")
    # Match ordinary Git repository discovery at a filesystem boundary.
    for parent in (path, *path.parents):
        require(not (parent/".git").exists() and not (parent/".git").is_symlink(),
                "use a private directory outside any checkout")
        if parent.stat().st_dev != parent.parent.stat().st_dev:
            break


def children(folder, names):
    directory(folder)
    require({p.name for p in folder.iterdir()} == names, "unexpected or missing files in "+folder.name)


def inventory(folder):
    directory(folder)
    files = {}
    for p in sorted(folder.rglob("*")):
        require(len(files) < 64 and not p.is_symlink(), "oversized or linked output")
        rel = p.relative_to(folder).as_posix()
        files[rel] = None if p.is_dir() else sha(read_input(p, LIMIT))
    return files


def frozen_inputs(source, work, pin):
    """Copy only approved regular files. Fingerprint the copy before tracing."""
    children(source, {"scope.json", "history"})
    history = source/"history"
    directory(history)
    files = sorted(history.iterdir())
    require(1 <= len(files) <= 5000, "missing or excessive history")
    (work/"history").mkdir()
    scope = work/"scope.json"
    scope.write_bytes(read_input(source/"scope.json"))
    size = 0
    for i, p in enumerate(files, 1):
        require(p.name == f"{i:05d}.gz", "unexpected history entry or gap")
        raw = read_input(p, LIMIT)
        size += len(raw)
        require(size <= 128_000_000, "compressed capture set too large")
        (work/"history"/p.name).write_bytes(raw)
    digest, data = load(argparse.Namespace(manifest=scope, tape=work/"history",
                                           registry=None, events=None, labels=None))
    require(digest == pin, "scope or history pin mismatch")
    return data["manifest"]


def replay(work, out, chain, doc, refs, observations=None, history_split=None):
    require(doc["chainId"] == chain and len(doc["credits"]) == len(refs), "reviewed scope required")
    for c, ref in zip(doc["credits"], refs, strict=True):
        tx, _ = snapshot.reviewed(ref, chain, observations)
        require(c["tx"] == tx and c["source"] == ref["source"]
                and c["support"] == "published transaction", "source and credit disagree")
    manifest = work/"selection.json"
    write(manifest, dict(version="incident-credits/1", chainId=chain,
                         credits=doc["credits"], cutoff=doc["cutoff"]))
    args = argparse.Namespace(chain=chain, replay=work/"history", live=None, budget=5000,
                              incident=manifest, out=out, token_debits=chain == 137,
                              hops=8, floor=Fraction(1, 1000), pools=None, through=None,
                              address=None, tx=None, block=None, recipient=None, asset=None,
                              history_only=False, bridge=None, native_bridge=None, index_fallback=False)
    with redirect_stdout(io.StringIO()):
        execute(args, use_labels=False, history_split=history_split)
    raw = read_input(out/"incident.json", LIMIT)
    (work/"incident.json").write_bytes(raw)
    return sha(raw)


def observation(spec, row, source, work, out, previous, observations=None, history_split=None):
    separate = "observeUntil" in row
    exact(row, "asOf selection"+(" observeUntil" if separate else ""), "observation fields")
    work.mkdir()
    out.mkdir()
    review = {k: spec[k] for k in ("caseId", "chainId", "marker", "windowSeconds")}
    review.update(version="snapshot-review/2" if separate else "snapshot-review/1",
                  previous=sha(read_input(previous, LIMIT)) if previous else None,
                  asOf=row["asOf"], selection=None)
    if separate:
        review["observeUntil"] = row["observeUntil"]
    selected = row["selection"]
    cause = "no reviewed credit" if spec["marker"] else "marker unknown"
    if observations is not None:
        cause = "reviewed intake incomplete by cutoff"
    if selected is not None:
        directory(source)
        exact(selected, "references evidencePin", "selection fields")
        refs = selected["references"]
        require(type(refs) is list and 1 <= len(refs) <= 64 and
                re.fullmatch("[0-9a-f]{64}", selected["evidencePin"]), "invalid selection")
        dates = [snapshot.reviewed(ref, spec["chainId"], observations)[1] for ref in refs]
        if spec["marker"] and max(dates) <= snapshot.utc(row["asOf"]):
            doc = frozen_inputs(source, work, selected["evidencePin"])
            report = replay(work, out/"trace", spec["chainId"], doc, refs, observations, history_split=history_split)
            review["selection"] = dict(selected, reportSHA256=report)
            cause = ("reviewed transaction evidence available" if observations is not None else
                     "reviewed transaction links available")
        elif spec["marker"]:
            cause = "archived credit unavailable by cutoff"
    write(work/"review.json", review)
    pin = sha(read_input(work/"review.json"))
    paired = spec["version"] == "historical-packet/2"
    snapshot.run(work, pin, out/"check", previous, observations=observations, paired=paired)
    obj = parse(read_input(out/"check"/"snapshot.json", LIMIT))
    a = obj["accounting"]
    decision = dict(notice=WARNING, decision=cause, status=obj["status"], marker=obj["marker"],
                    asOf=obj["asOf"], observeUntil=row.get("observeUntil"), reviewPin=pin,
                    accountingScope=None, sourceEvidence=[], providerIssues=[], evidencePin=None)
    if a:
        decision.update(sourceEvidence=a["credits"], evidencePin=a["evidencePin"],
                        accountingScope=a["coverage"], ledgerCutoff=a["cutoff"],
                        providerIssues=parse(read_input(work/"incident.json", LIMIT))["issues"])
    if paired:
        decision.update(accountingStatus=obj["status"], status=obj["reviewStatus"], tokenReview=None)
        if a:
            evidence = a["tokenEvidence"]
            decision["tokenReview"] = dict(status=evidence["status"], counts=evidence["counts"])
            section = packet_tokens.details(evidence, obj["reviewStatus"])
            for path in (out/"check"/"snapshot.md", out/"trace"/"incident.md"):
                with path.open("a") as f:
                    f.write(section)
    write(out/"decision.json", decision)
    return obj, decision


def build(root, pin, work, stage, *, observations=None, history_split=None, base_pair=False):
    raw = read_input(root/"packet.json")
    require(sha(raw) == pin, "packet pin mismatch")
    spec = parse(raw)
    if base_pair:
        from base_pair import review
        require(observations is None and history_split is None, "only pinned Base captures supported")
        if isinstance(spec, dict) and spec.get("version") == "base-settlement/1":
            import base_settlement
            return base_settlement.review(root, work, stage, spec, pin, children, inventory)
        return review(root, stage, spec, pin, children, inventory)
    if isinstance(spec, dict) and spec.get("version") == "bnb-direct/1":
        require(observations is None and history_split is None, "only pinned BNB captures supported")
        import bnb_direct
        return bnb_direct.build(root, stage, spec, pin, children, inventory)
    if isinstance(spec, dict) and spec.get("version") == "arb-source-pair/1":
        require(observations is None and history_split is None, "only pinned Arbitrum captures supported")
        import arb_pair
        return arb_pair.build(root, stage, spec, pin, children, inventory)
    if isinstance(spec, dict) and spec.get("version") == "base-native/1":
        require(observations is None, "Base native review requires a standalone packet")
        import base_native
        return base_native.build(root, stage, spec, pin, children, inventory)
    if isinstance(spec, dict) and spec.get("version") == "base-weth/1":
        require(observations is None, "Base review only supports standalone frozen credits")
        import base_packet
        return base_packet.build(root, stage, spec, pin, children, inventory)
    ledger = spec.get("version") == "historical-packet/3"
    exact(spec, "version caseId chainId marker windowSeconds observations registryPin materialBps"
          + (" ledger" if ledger else ""),
          "packet fields")
    rows = spec["observations"]
    chain = spec["chainId"]
    paired = spec["version"] == "historical-packet/2"
    require(not paired or chain == 137, "version 2 requires Polygon")
    require(not ledger or chain == 1, "version 3 requires Ethereum")
    require((ledger or paired or spec["version"] == "historical-packet/1") and type(chain) is int and chain in (1, 137)
            and type(rows) is list and 1 <= len(rows) <= 2 and type(spec["materialBps"]) is int
            and 1 <= spec["materialBps"] <= 10000, "unsupported packet")
    if spec["marker"] is not None:
        marker = snapshot.utc(spec["marker"])
        require(all(snapshot.utc(r["asOf"]) >= marker for r in rows), "invalid observation time")
    names = ("early", "update")[:len(rows)]
    inputs = {"packet.json"} | {n for n, r in zip(names, rows) if r["selection"] is not None}
    if ledger:
        import ledger_review
        exact(spec["ledger"], " ".join(names), "ledger observations")
        inputs.update(n+"-rpc" for n in names if spec["ledger"][n]["pins"])
    reg = None
    if spec["registryPin"] is not None:
        inputs.add("registry.json")
        body = read_input(root/"registry.json", 6_000_000)
        require(sha(body) == spec["registryPin"], "registry pin mismatch")
        reg = parse(body)
        require(reg["version"] == "service-intervals/1", "expected time-limited registry")
    children(root, inputs)
    previous = None
    objects, states = [], []
    lines = ["# Private historical review", "", WARNING, "",
             f'Case {spec["caseId"]} · chain {chain}.',
             "Offline reconstruction of selected credits. No publication decision.",
             "Traced funds leave first. Coverage, precise provenance and earliest public alert remain uncertain.",
             "Trace tables exclude service labels. See endpoint evidence separately.", ""]
    if observations is not None:
        lines += ["Retrospective intake. Source and feed retrieval bound eligibility. "
                  "The marker is the review start. Explorer links are generated for navigation.", ""]
    for name, row in zip(names, rows, strict=True):
        obj, decision = observation(spec, row, root/name, work/name, stage/name, previous, observations, history_split=history_split)
        previous = stage/name/"check"/"snapshot.json"
        objects.append(obj)
        evidence = None
        if ledger:
            decision.update(accountingStatus=decision["status"], ledgerReview=None)
            if obj["accounting"]:
                evidence = ledger_review.review(root/(name+"-rpc"), work/name, spec["ledger"][name], children)
                decision.update(status=evidence["status"], ledgerReview=evidence["counts"])
                write(stage/name/"check"/"ledger.json", evidence)
            write(stage/name/"decision.json", decision)
        states.append(decision["status"])
        lines += [f'## {name.title()} · {decision["status"]}',
                  f'Information cutoff {obj["asOf"] or "unknown"} · {decision["decision"]}.']
        a = obj["accounting"]
        if not a:
            lines += [obj["reason"], "No trace or coverage estimate.", ""]
            continue
        if evidence:
            lines.append(ledger_review.summary(evidence))
        view = None
        if paired:
            lines += ["Accounting reconciled. " + packet_tokens.summary(a["tokenEvidence"]),
                      "See check/snapshot.json for event identities and pinned record numbers."]
        if reg is not None and decision["status"] == "reconciled":
            labels, exclusions = dated.resolve(reg, obj)
            view = dated.endpoint_view(obj, labels, dated.payments(a))
            view.update(notice=WARNING, exclusions=exclusions, registryPin=spec["registryPin"])
            write(stage/name/"services.json", view)
        count = a["counts"]
        share = (view or {}).get("supportedShare") or "unknown"
        credit_word = "credit" if len(a["credits"]) == 1 else "credits"
        payment_word = "payment" if a["payments"] == 1 else "payments"
        if "observeUntil" in row:
            lines.append("Retrospective ledger window. The information cutoff can include later disclosures.")
        if chain == 137:
            lines.append("Direct token payments only. Native fees and further hops are outside this view.")
        if any("absent from tape" in issue for issue in decision["providerIssues"]):
            lines.append("Provider records were missing from the capture. Review the alternate evidence.")
        lines += [f'Ledger through {a["cutoff"]} · {a["coverage"]}.',
                  f'{len(a["credits"])} {credit_word} · {a["payments"]} {payment_word} · '
                  f'{count.get("Confirmed", 0)} Confirmed · {count.get("Probable", 0)} Probable.',
                  f'Dated service share {share}. Service use is unverified.',
                  f'See {name}/decision.json for sources and provider limitations, '
                  f'{name}/check/snapshot.json for balances and {name}/trace/incident.json for the trace.', ""]
    status = "held" if all(x == "held" for x in states) else "partial" if "held" in states else "reconciled"
    if ledger:
        status = "held" if "held" in states else "partial" if "partial" in states else "reconciled"
        lines.append(f"Ledger review · {status}. Snapshot accounting is reported separately.")
    if paired:
        # A contradiction is never cleared by an unrelated successful revision.
        if any(o["accounting"] and o["accounting"]["tokenEvidence"]["status"] == "conflict"
               for o in objects):
            status = "held"
        lines += [f'Packet review · {status}. Only matched observations can contribute service evidence.']
    if len(objects) == 2 and all(o["accounting"] for o in objects):
        empty = dict(version="service-archives/1", chainId=chain, entries=[])
        registry = (reg or empty) if status == "reconciled" else empty
        diff = dated.compare(*objects, registry, spec["materialBps"])
        diff.update(packetPin=pin, registryPin=spec["registryPin"])
        extra = ""
        if paired:
            change = packet_tokens.revision(*(o["accounting"]["tokenEvidence"] for o in objects))
            change.update(status=status, observationStatus=dict(zip(names, states)))
            diff.update(version="token-comparison/1", tokenReview=change)
            extra = packet_tokens.comparison(change)
            lines.append(f'{change["changed"]} existing events changed evidence state.')
        write(stage/"comparison.json", diff)
        (stage/"comparison.md").write_text(dated.markdown(diff)+extra)
        lines.append(f'{diff["delta"]["newPayments"]} new payments. See comparison.md.')
    elif len(rows) == 2:
        lines.append("No comparable pair. A held observation cannot be a zero baseline.")
    (stage/"REVIEW.md").write_text("\n".join(lines)+"\n")
    manifest = dict(version="review-manifest/1", notice=WARNING, packetPin=pin,
                    status=status, observations=dict(zip(names, states)),
                    registryPin=spec["registryPin"], outputs=inventory(stage))
    if paired:
        manifest.update(version="review-manifest/2", accounting={n: o["status"] for n, o in zip(names, objects)})
    if ledger:
        manifest.update(version="review-manifest/3", accounting={n: o["status"] for n, o in zip(names, objects)})
    write(stage/"manifest.json", manifest)
    return status


def run(root, pin, out, *, builder=build):
    root, out = root.absolute(), out.absolute()
    private(root)
    private(out.parent)
    require(not out.is_relative_to(root) and not root.is_relative_to(out) and not out.is_symlink(),
            "separate private paths required")
    require(out.name != ".git", "reserved output")
    if out.exists():
        private(out)
        require((out/"manifest.json").is_file(), "occupied output")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp)/"result"
        stage.mkdir(mode=0o700)
        status = builder(root, pin, Path(tmp), stage)
        require(not out.is_symlink(), "unsafe output")
        if out.exists():
            require(inventory(stage) == inventory(out), "output differs, choose a fresh path")
        else:
            stage.rename(out)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--pin")
    parser.add_argument("--token-continuation", action="store_true", help="Inspect same-token second-wallet evidence")
    parser.add_argument("--digest", action="store_true", help="Print the token continuation input checkpoint")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--base-pair", action="store_true",
                        help="Compare pinned Base WETH9 cutoffs with optional ETH and token settlement evidence")
    import return_summary
    return_summary.arguments(parser)
    args = parser.parse_args()
    try:
        from functools import partial
        if args.token_continuation:
            import token_review
            require(not (args.base_pair or args.return_summary or args.return_source or args.return_pin),
                    "standalone token review")
            if args.digest:
                require(args.pin is args.out is None, "digest takes only root")
                print(token_review.inputs(args.root.absolute())[0])
                return 0
            builder = token_review.build
        else:
            require(not args.digest, "digest requires token continuation")
            builder = return_summary.wrap(partial(build, base_pair=args.base_pair), args)
        require(args.pin and args.out, "pin and out required")
        status = run(args.root, args.pin, args.out, builder=builder)
        if args.token_continuation:
            print("summaryPin", sha(read_input(args.out/"summary.json", LIMIT)))
    except (ValueError, TypeError, LookupError, OSError, EOFError, ArithmeticError, Missing,
            AttributeError, RecursionError, zlib.error, AssertionError) as exc:
        print("No packet committed.", type(exc).__name__, ascii(str(exc))[:200], file=sys.stderr)
        return 1
    return_summary.show(args)
    print("Private historical review:", status)
    return 0 if status == "reconciled" else 2


if __name__ == "__main__":
    sys.exit(main())
