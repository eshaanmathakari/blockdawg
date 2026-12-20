"""Write one private historical revision. No network. See SNAPSHOT.md."""
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import sys
import tempfile
import zlib

from check_graph import History, address, graph
from handoff import exact, instant, read_input, sha
from multi_handoff import directory
from networks import NETWORKS
from reconcile import Tape, load, number, parse, reconcile, require
from reporting import WARNING, write


def utc(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
            "UTC seconds required")
    return instant(value)


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def reviewed(ref, chain, observations=None):
    if observations is not None:
        # Only the offline intake path provides this independently verified map.
        # A packet file cannot opt into the retrieval-time profile.
        exact(ref, "tx source retrieved corpusSHA256", "observed reference")
        tx = ref["tx"]
        require(re.fullmatch("0x[a-f0-9]{64}", tx) and observations.get(tx) == ref
                and ref["source"] == "https://"+NETWORKS[chain].explorer+"/tx/"+tx,
                "unverified source projection")
        return tx, utc(ref["retrieved"])
    exact(ref, "source archive pageSHA256 link purpose", "reference fields")
    require(ref["purpose"] == "initial-loss" and re.fullmatch("[a-f0-9]{64}", ref["pageSHA256"]),
            "reviewed loss source required")
    require(len(ref["source"]) <= 512 and re.fullmatch(
        r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}/[A-Za-z0-9/@_-]+", ref["source"]),
        "unapproved source URL")
    base = "https://web.archive.org/web/"
    stamp = ref["archive"][len(base):len(base)+14]
    require(re.fullmatch("[0-9]{14}", stamp) and ref["archive"] == base+stamp+"/"+ref["source"],
            "unbound archive location")
    tx = ref["link"].split("/")[-1]
    require(re.fullmatch("0x[a-f0-9]{64}", tx) and int(tx, 16) and
            ref["link"] == "https://"+NETWORKS[chain].explorer+"/tx/"+tx, "wrong transaction link")
    return tx, datetime.strptime(stamp, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)


def header(tape, n):
    b = tape.rpc("eth_getBlockByNumber", hex(n), False)
    require(number(b["number"]) == n and re.fullmatch("0x[a-f0-9]{64}", b["hash"]), "invalid header")
    return number(b["timestamp"]), b["hash"]


def checked(root, selection, plan, until, marker, before, observations=None, *, paired=False):
    """Recompute amounts on the pinned scope. Only export a projection of checked fields."""
    chain = plan["chainId"]
    exact(selection, "evidencePin reportSHA256 references", "selection fields")
    refs = selection["references"]
    require(type(refs) is list and 1 <= len(refs) <= 64, "reference count")
    times = [reviewed(r, chain, observations) for r in refs]
    if any(stamp > until for tx, stamp in times):
        return None
    folder = root/"history"
    directory(folder)
    require(all(re.fullmatch("[0-9]{5}[.]gz", p.name) and p.is_file() and not p.is_symlink()
                for p in folder.iterdir()), "unexpected tape entry")
    scope = root/"scope.json"
    require(not scope.is_symlink(), "scope symlink")
    digest, data = load(argparse.Namespace(manifest=scope, tape=folder, registry=None, events=None, labels=None))
    require(digest == selection["evidencePin"], "scope or tape pin mismatch")
    raw = read_input(root/"incident.json", 40_000_000)
    require(sha(raw) == selection["reportSHA256"], "report pin mismatch")
    report = parse(raw)
    doc = data["manifest"]
    native = chain == 1
    exact(doc, "version chainId cutoff credits"+(" maxHops aggregateFloor" if native else ""), "scope fields")
    require(doc["chainId"] == chain and doc["version"] == ("graph-scope/1" if native else "incident-credits/1")
            and report["version"] == "incident-credits/1" and report["notice"] == WARNING,
            "wrong scope or report")
    if native:
        require(doc["maxHops"] == 8 and doc["aggregateFloor"] == "1/1000", "unexpected expansion policy")
        data["labels"] = {}  # No contemporary labels in historical snapshots.
    end = doc["cutoff"]
    require(type(end) is int and end > 0 and len(doc["credits"]) == len(refs), "credit count or cutoff")
    rows = data["history"]
    tape = Tape([r for r in rows if r["provider"] == "dRPC"], chain)
    require(not paired or chain == 137, "paired review needs direct Polygon history")
    credit_blocks = {c["block"] for c in doc["credits"]} if paired else None
    index = (History(rows, min(c["block"] for c in doc["credits"]), end) if native
             else Tape(rows, chain, credit_blocks=credit_blocks))
    require(number(tape.rpc("eth_blockNumber")) > end+64, "missing historical depth")
    if before:
        boundary = before["lastBlock"]
        require(boundary <= end and header(tape, boundary) ==
                (utc(before["lastBlockTime"]).timestamp(), before["lastBlockHash"]),
                "previous boundary missing or changed")
    credits = []
    for spec, ref, (tx, stamp) in zip(doc["credits"], refs, times, strict=True):
        exact(spec, "tx sender recipient block index kind location asset raw source support", "credit fields")
        require(spec["tx"] == tx and spec["source"] == ref["source"] and
                spec["support"] == "published transaction" and
                (spec["kind"] == "trace" if native else spec["kind"] == "log"),
                "source and credit disagree")
        address(spec["sender"])
        address(spec["recipient"])
        require(type(spec["block"]) is type(spec["index"]) is int and
                re.fullmatch("[1-9][0-9]{0,77}", spec["raw"]) and
                re.fullmatch(r"trace:[0-9]+(?:[.][0-9]+)*" if native else r"log:[0-9]+", spec["location"]),
                "invalid credit")
        n = spec["block"]
        ts, bh = header(tape, n)
        require(0 < n <= end and ts <= stamp.timestamp() and index.indexed(tx, n, spec["index"])[2] == bh,
                "seed timestamp or identity")
        facts = dict(spec, blockHash=bh, blockTime=iso(ts), documentedBy=iso(stamp.timestamp()))
        if observations is None:
            facts.update(archive=ref["archive"], pageSHA256=ref["pageSHA256"],
                         secondsFromMarker=int((stamp-marker).total_seconds()))
        else:
            facts.update(corpusSHA256=ref["corpusSHA256"], basis="Reviewed retrieval")
        credits.append(facts)
    start = min(utc(c["blockTime"]) for c in credits)
    target = min(until, start+timedelta(seconds=plan["windowSeconds"]))
    if "observeUntil" in plan:
        requested = utc(plan["observeUntil"])
        require(start <= requested <= target, "requested ledger boundary outside credit window")
        target = requested
    last, block_hash = header(tape, end)
    after, _ = header(tape, end+1)
    require(start.timestamp() <= last <= target.timestamp() < after and
            all(c["block"] <= end and utc(c["blockTime"]) <= target for c in credits),
            "history does not bracket observation cutoff")
    # The next header brackets the cutoff. No later movements are selected.
    result = graph(report, data) if native else reconcile(report, data, token_evidence=paired)
    require(result.get("accountingStatus", result["status"]) == "reconciled",
            "partial or unsupported accounting")
    payments = []
    if native:
        require(result["asset"] == "ETH", "asset mismatch")
    else:
        address(result["asset"])
    for m in report["movements"]:
        require(m["block"] <= end and m["confidence"] in ("Confirmed", "Probable"), "unsupported movement")
        address(m["from"])
        address(m["to"])
        require(re.fullmatch("0x[a-f0-9]{64}", m["tx"]) and
                re.fullmatch("outer" if native else "log:[0-9]+", m["location"]) and
                m["asset"] == result["asset"] and type(m["hop"]) is int and
                all(re.fullmatch("[1-9][0-9]{0,77}", str(m[k])) for k in ("amount", "raw")),
                "invalid payment")
        payments.append({k: m[k] for k in (
            "tx", "location", "block", "index", "from", "to", "asset",
            "raw", "amount", "origin", "hop", "confidence")})
    totals = result["totals"]
    endings = {}
    for e in report["endpoints"]:
        key = address(e["address"])
        endings[key] = str(int(endings.get(key, "0")) + number(e["raw"]))
    require(sum(map(int, endings.values())) + int(totals["fees"]) == int(totals["principal"]),
            "ending balances")
    require(int(totals["labelled"]) == 0, "historical labels unsupported")
    accounting = dict(
        evidencePin=digest, reportSHA256=sha(raw), credits=credits, movements=payments,
        cutoff=iso(target.timestamp()), lastBlock=end, lastBlockHash=block_hash, lastBlockTime=iso(last),
        asset=result["asset"], totals=totals, counts=result["confidence"],
        payments=result["payments"], allocations=result["allocations"],
        coverage="Native graph" if native else "Direct token debits",
        endings=endings, stops=result.get("endings"), labelledShare=None)
    if paired:
        accounting["tokenEvidence"] = result["tokenEvidence"]
    return accounting


def compare(old, new):
    if not old:
        return "Initial observation"
    before, after = old["accounting"], new["accounting"]
    if not before:
        return ("Newly reconciled" if after else
                "Hold unchanged" if old["reason"] == new["reason"] else "Hold reason changed")
    require(after and before["credits"] == after["credits"] and before["asset"] == after["asset"],
            "prior selection changed or no longer supported")
    n = len(before["movements"])
    require(after["lastBlock"] >= before["lastBlock"] and after["movements"][:n] == before["movements"]
            and all(m["block"] > before["lastBlock"] for m in after["movements"][n:]),
            "historical allocation changed")
    if after["lastBlock"] == before["lastBlock"]:
        require(before["lastBlockHash"] == after["lastBlockHash"] and before["totals"] == after["totals"],
                "boundary or totals changed")
    delta = after["payments"]-before["payments"]
    return "1 additional payment" if delta == 1 else f"{delta} additional payments"


def render(obj):
    intake = obj.get("basis") == "Reviewed retrieval"
    clock = "Review start" if intake else "Public marker"
    lines = ["# Historical observation", "", WARNING, "", "Private retrospective review.",
             f'Case {obj["caseId"]} · revision {obj["revision"]} · chain {obj["chainId"]}',
             f'{clock} {obj["marker"] or "unknown"} · as of {obj["asOf"] or "unknown"}',
             obj["change"], ""]
    if "observeUntil" in obj:
        lines.append("Retrospective ledger cutoff " + obj["observeUntil"] +
                     ". The information cutoff can include later disclosures.")
    a = obj["accounting"]
    if not a:
        return "\n".join(lines+["Held. "+obj["reason"], "No coverage estimate.", ""])
    lines += [f'{a["coverage"]} through block {a["lastBlock"]} at {a["lastBlockTime"]}.',
              f'Principal {a["totals"]["principal"]} raw {a["asset"]}. Fees {a["totals"]["fees"]} in that asset.',
              f'{a["payments"]} payments across {a["allocations"]} allocations. Service labels unevaluated.',
              "Traced funds leave first, FIFO. This does not establish coin provenance.",
              ("Retrieval time only. Explorer links are generated for navigation. First publication is unknown."
               if intake else "Archive time bounds documented availability. The first alert and actual publication time are unknown."),
              "", "## Reviewed credits", ""]
    host = NETWORKS[obj["chainId"]].explorer
    for c in a["credits"]:
        evidence = (f'reviewed source retrieved by {c["documentedBy"]}' if intake else
                    f'[documented by {c["documentedBy"]}]({c["archive"]})')
        lines.append(f'- [{c["tx"]}](https://{host}/tx/{c["tx"]}) {c["location"]} · {c["raw"]} raw · '
                     + evidence)
    lines += ["", "## Allocations", ""]
    for m in a["movements"]:
        lines.append(f'- [{m["tx"]}](https://{host}/tx/{m["tx"]}) {m["location"]} · hop {m["hop"]} · '
                     f'{m["amount"]} raw to {m["to"]} · {m["confidence"]}')
    lines += ["", "## Unresolved at the observation boundary", ""]
    for dest, raw in sorted(a["endings"].items()):
        lines.append(f"- {address(dest)} · {raw} raw")
    for reason, raw in sorted((a["stops"] or {}).items()):
        if int(raw):
            lines.append(f"- {reason} total · {raw} raw")
    return "\n".join(lines)+"\n"


def run(root, pin, out, previous=None, *, observations=None, paired=False):
    directory(root)
    directory(out.parent)
    require(not out.exists() and not out.is_symlink(), "choose a fresh output path")
    raw = read_input(root/"review.json")
    require(sha(raw) == pin, "review pin mismatch")
    p = parse(raw)
    separate = p.get("version") == "snapshot-review/2"
    exact(p, "version caseId chainId marker asOf windowSeconds previous selection" +
          (" observeUntil" if separate else ""), "review fields")
    require((separate or p["version"] == "snapshot-review/1") and re.fullmatch("[a-z0-9-]{1,64}", p["caseId"])
            and type(p["chainId"]) is int and p["chainId"] in (1, 137)
            and type(p["windowSeconds"]) is int and 1 <= p["windowSeconds"] <= 365*86400,
            "unsupported review")
    marker = utc(p["marker"]) if p["marker"] is not None else None
    until = utc(p["asOf"]) if p["asOf"] is not None else None
    require((marker is None and until is None) or (marker and until and until >= marker), "invalid as-of time")
    if separate:
        require(until and utc(p["observeUntil"]) <= until, "ledger boundary after information cutoff")
    version = "historical-snapshot/2" if paired else "historical-snapshot/1"
    old = None
    if previous is not None:
        directory(previous.parent)
        prior = read_input(previous, 40_000_000)
        require(sha(prior) == p["previous"], "previous pin mismatch")
        old = parse(prior)
        require(old.get("basis") == ("Reviewed retrieval" if observations is not None else None),
                "changed evidence basis")
        require(("observeUntil" in old) == separate and
                (not separate or utc(old["observeUntil"]) < utc(p["observeUntil"])),
                "incompatible ledger boundaries")
        require(old["notice"] == WARNING and old["version"] == version and old["revision"] == 1
                and all(old[k] == p[k] for k in ("caseId", "chainId", "marker", "windowSeconds"))
                and (until is None or utc(old["asOf"]) < until), "incompatible previous revision")
    else:
        require(p["previous"] is None, "previous snapshot required")
    a = None
    if marker and p["selection"] is not None:
        a = checked(root, p["selection"], p, until, marker, old and old["accounting"], observations, paired=paired)
    reason = None if a else ("No reliable UTC public marker." if not marker else
                             "No eligible archived credit and checked history by this cutoff.")
    if observations is not None and not a:
        reason = "No complete reviewed intake by this information cutoff."
    obj = dict(version=version, notice=WARNING, caseId=p["caseId"], chainId=p["chainId"],
               marker=p["marker"], asOf=p["asOf"], windowSeconds=p["windowSeconds"], previous=p["previous"],
               revision=2 if old else 1, status="reconciled" if a else "held", reason=reason, accounting=a)
    if separate:
        obj["observeUntil"] = p["observeUntil"]
    if observations is not None:
        obj["basis"] = "Reviewed retrieval"
    if paired:
        obj["reviewStatus"] = "reconciled" if a and a["tokenEvidence"]["status"] == "matched" else "held"
    obj["change"] = compare(old, obj)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp)/"out"
        stage.mkdir()
        write(stage/"snapshot.json", obj)
        require((stage/"snapshot.json").stat().st_size <= 40_000_000, "snapshot too large")
        (stage/"snapshot.md").write_text(render(obj))
        require(not out.exists() and not out.is_symlink(), "output already exists")
        stage.rename(out)
    return obj["status"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("root", "out", "previous"):
        parser.add_argument("--"+key, type=Path, required=key != "previous")
    parser.add_argument("--pin", required=True)
    args = parser.parse_args()
    try:
        print(run(args.root, args.pin, args.out, args.previous))
    except (ValueError, TypeError, LookupError, OSError, EOFError, ArithmeticError, AttributeError,
            RecursionError, zlib.error) as exc:
        print("No snapshot written.", type(exc).__name__, str(exc)[:200], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
