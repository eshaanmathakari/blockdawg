"""One historical review directory to a checked incident report. Offline only."""
import argparse
import io
import json
import re
import sys
import tempfile
import time
import zlib
from contextlib import redirect_stdout
from datetime import date, datetime, timezone
from fractions import Fraction
from pathlib import Path

from check_graph import graph
from credit_records import canonical, checked, policy
from fetch import Missing, Tape
from handoff import (EXCLUDE, POSITIVE, SOURCE, candidate, capture, compare_route, exact,
                     extract, instant, inventory, read_input, sha)
from incident_run import execute
from reconcile import load, number, parse, reconcile, require
from reporting import WARNING, write


def directory(path):
    require(".." not in path.parts and path.is_dir()
            and all(not p.is_symlink() for p in (path, *path.parents)), "unapproved directory")


def source(item, url, review):
    require(item["source"] == url and len(url) <= 512 and
            re.fullmatch(r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}/[A-Za-z0-9/_-]+", url),
            "source outside review")
    require((item["project"], item["day"]) == (review["project"], review["day"]),
            "mixed incident references")
    start, end = instant(item["lookupStarted"]), instant(item["retrieved"])
    require(date.fromisoformat(item["day"]) <= date.fromisoformat(item["published"]) <= start.date()
            and start <= end, "invalid source dates")
    return {key: item[key] for key in ("source", "published", "lookupStarted", "retrieved")}


def select(feed, corpus, review, *, capacity_only=False):
    """One explicitly authorized loss row per transaction. Context never creates a credit."""
    exact(review, "version project day sourceIndex chainId cutoff feedSHA256 corpusSHA256 "
          "checkerPin disclosure selections", "review fields")
    require(review["version"] == "historical-review/2" and sha(feed) == review["feedSHA256"]
            and sha(corpus) == review["corpusSHA256"], "unapproved inputs")
    snapshot, content = capture(feed), parse(corpus)
    lead = candidate(snapshot, review)
    chain = review["chainId"]
    require(chain in (1, 137), "unsupported checker network")
    exact(content, "version disclosure losses", "corpus fields")
    require(content["version"] == "incident-links/2", "corpus version")
    common = "project day source published lookupStarted retrieved purpose "
    d = content["disclosure"]
    exact(d, common+"excerpt", "project disclosure fields")
    context = source(d, review["disclosure"], review)
    require(d["purpose"] == "incident-confirmation" and 1 <= len(d["excerpt"]) <= 512
            and review["project"].casefold() in d["excerpt"].casefold()
            and (POSITIVE.search(d["excerpt"]) or re.search(r"\battacked\b", d["excerpt"], re.I))
            and not EXCLUDE.search(d["excerpt"])
            and not re.search(r"0x|https?:", d["excerpt"], re.I), "expected incident-only project context")
    losses, picks = content["losses"], review["selections"]
    require(type(losses) is list and type(picks) is list and 1 <= len(losses) == len(picks) <= 64,
            "need one approval per loss")
    rows, refs = [], {}
    for item, pick in zip(losses, picks, strict=True):
        exact(item, common+"chainId format evidence", "loss fields")
        exact(pick, "source publisherType credit", "selection fields")
        c = pick["credit"]
        exact(c, "block index sender recipient asset raw kind location", "credit fields")
        meta = source(item, pick["source"], review)
        publisher = pick["publisherType"]
        require(publisher in ("project", "security-publisher")
                and item["purpose"] == "initial-loss" and type(item["chainId"]) is int
                and item["chainId"] == chain, "unapproved role or chain")
        require(re.fullmatch("[1-9][0-9]{0,77}", c["raw"]), "raw integer units")
        evidence = item["evidence"]
        if item["format"] == "explorer-link":
            require(not re.search(r"\b(?:release\w*|repaid|returned|restor\w*|unlock\w*|reclaim\w*)\b",
                                  evidence, re.I), "ambiguous payment role")
            ref = dict(meta, purpose=item["purpose"], excerpt=evidence)
            doc = dict(version="incident-links/1", project=review["project"], day=review["day"],
                       references=[ref])
            tx, _ = extract(doc, dict(review, publisherType=publisher,
                                      publisherHost=item["source"].split("/")[2]))
        else:
            require(item["format"] == "published-table", "unknown evidence type")
            exact(evidence, "transaction asset recipient raw", "explicit transaction table required")
            tx = evidence["transaction"]
            require(re.fullmatch("0x[a-f0-9]{64}", tx) and int(tx, 16)
                    and all(evidence[k] == c[k] for k in ("asset", "recipient", "raw")),
                    "table identity or units disagree")
        require(tx not in refs, "duplicate credit")
        rows.append(dict(c, tx=tx, source=item["source"], support="published transaction"))
        refs[tx] = dict(meta, publisherType=publisher, format=item["format"])
    manifest = dict(version="incident-credits/1", chainId=chain, cutoff=review["cutoff"], credits=rows)
    manifest["credits"] = policy(manifest, chain)
    require((chain == 1 and (capacity_only or all(c["asset"] == "ETH" for c in rows))) or
            (chain == 137 and all(c["kind"] == "log" for c in rows)
             and len({(c["asset"], c["recipient"]) for c in rows}) == 1), "unsupported accounting profile")
    return manifest, dict(project=lead["project"], day=review["day"], sourceIndex=lead["sourceIndex"],
                          source=SOURCE, listedUsd=lead["usd"], feedAsOf=snapshot["at"], chainId=chain,
                          projectDisclosure=context, transactionReferences=refs)


def verify_seed(tape, c, day, ref):
    m = checked(tape, c)[0]
    proof = m["creditProof"]
    tx, _, block, _ = canonical(tape, c)
    ts = number(block["timestamp"])
    require(proof["rpcLocation"] == proof["indexLocation"] == c["location"]
            and datetime.fromtimestamp(ts, timezone.utc).date() == date.fromisoformat(day)
            and ts <= instant(ref["retrieved"]).timestamp(), "credit location or date mismatch")
    for r in tape.cache.values():
        if r["status"] != 200:
            continue
        if r["provider"] == "Routescan" and isinstance(r["value"], list):
            compare_route(r, c, tx)
        if r["provider"] == "SQD" and r["payload"]:
            for b in r["value"]:
                for other in b.get("transactions", []):
                    if other["hash"] == c["tx"]:
                        require(b["header"]["number"] == c["block"] and b["header"]["timestamp"] == ts
                                and (other["from"], other.get("to"), number(other["value"])) ==
                                (tx["from"], tx["to"], number(tx["value"])), "index conflict")
    ref.update(blockHash=proof["blockHash"], seedUnix=ts, providers=["dRPC", "SQD"],
               movementId=f'{tape.chain}/{c["tx"]}/{c["location"]}')


def run(root, pin, out):
    start = time.monotonic_ns()
    history = root/"history"
    for path in (root, history, out.parent):
        directory(path)
    require(not out.exists() and not out.is_symlink(), "choose a fresh output")
    raw = read_input(root/"review.json")
    require(sha(raw) == pin, "review pin mismatch")
    review = parse(raw)
    manifest, audit = select(read_input(root/"feed.gz", 8_000_000),
                             read_input(root/"links.json"), review)
    chain = manifest["chainId"]
    direct = chain == 137
    require(all(re.fullmatch("[0-9]{5}[.]gz", p.name) and not p.is_symlink()
                for p in history.iterdir()), "unexpected history entry")
    info = inventory(history, chain)
    labels = None if direct else Path(__file__).with_name("labels.json")
    if labels:
        parse(read_input(labels, 8_000_000))
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        file, stage = Path(tmp)/"manifest.json", Path(tmp)/"result"
        write(file, manifest)
        scope = file
        if not direct:
            scope = Path(tmp)/"graph.json"
            write(scope, dict(manifest, version="graph-scope/1", maxHops=8, aggregateFloor="1/1000"))
        inputs = argparse.Namespace(manifest=scope, tape=history, labels=labels, registry=None, events=None)
        digest, data = load(inputs)
        require(digest == review["checkerPin"], "unapproved checker evidence or manifest")
        tape = Tape(history, live=False, chain=chain)
        for c in manifest["credits"]:
            verify_seed(tape, c, review["day"], audit["transactionReferences"][c["tx"]])
        with redirect_stdout(io.StringIO()):
            execute(argparse.Namespace(incident=file, replay=history, chain=chain, out=stage,
                    asset=None, address=None, tx=None, block=None, recipient=None, history_only=False,
                    live=None, bridge=None, native_bridge=None, index_fallback=False, through=None, pools=None,
                    hops=8, floor=Fraction(1, 1000), token_debits=direct, budget=5000, reason=None))
        report = read_input(stage/"incident.json", 40_000_000)
        obj = parse(report)
        require(obj["notice"] == WARNING and (direct or (obj["coverage"] and
                all(row["through"] == manifest["cutoff"] for row in obj["coverage"]))),
                "incomplete frontier or missing notice")
        result = (reconcile if direct else graph)(obj, data)
        require(result["status"] == "reconciled", "accounting unresolved or unsupported")
        require(load(inputs)[0] == digest, "checker evidence changed")
        result.update(notice=WARNING, reportSHA256=sha(report), pin=digest)
        write(stage/"check.json", result)
        if scope != file:
            scope.rename(stage/scope.name)
        file.rename(stage/file.name)
        basis = ("The project statement confirms the incident. Transaction sources are listed separately. "
                 "Only selected credits are reconciled. Other seeds and incident-wide coverage remain unknown. "
                 "Feed estimates and selected raw units have different scopes.")
        audit.update(version="historical-handoff/2", notice=WARNING, history=info, onlineCalls=0,
                     reviewSHA256=pin, feedSHA256=review["feedSHA256"], corpusSHA256=review["corpusSHA256"],
                     checkerPin=digest, selectedRaw=result["totals"]["principal"], asset=result["asset"],
                     cutoff=manifest["cutoff"], basis=basis)
        write(stage/"provenance.json", audit)
        with (stage/"incident.md").open("a") as f:
            f.write("\n## Historical review\n\n"+basis+"\n\n")
            f.write(f'DefiLlama estimate USD {audit["listedUsd"]}. Project [disclosure]({review["disclosure"]}). '
                    "See provenance.json for source types and capture dates. Offline replay only.\n")
        require(not out.exists() and not out.is_symlink(), "output already exists")
        stage.rename(out)
    return dict(elapsedNs=time.monotonic_ns()-start, onlineCalls=0,
                interval="offline validation, allocation, check and local output excluding startup")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--pin", required=True, help="Trusted SHA256 of the authorized review.json")
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    try:
        print(json.dumps(run(a.root, a.pin, a.out)))
    except (ValueError, TypeError, LookupError, OSError, EOFError, ArithmeticError, AttributeError,
            RecursionError, Missing, zlib.error, SystemExit) as exc:
        print("No checked report.", type(exc).__name__, str(exc)[:200], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
