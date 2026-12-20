"""One-shot, offline historical DefiLlama to incident report handoff.

Use an independently reviewed authorization, dated reference excerpts and
trusted capture directories. No URLs are fetched. See HANDOFF.md.
"""
import argparse
from datetime import date, datetime, timedelta, timezone
from fractions import Fraction
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit
import zlib

from credit_records import checked, policy
from feed import SOURCE, screen
from fetch import Missing, Tape
from incident_run import execute
from networks import NETWORKS, hosts
from normalize import ETH, address, rpc_rows
from reconcile import number, one, parse, require
from reporting import WARNING, write


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact(obj, names, msg):
    require(type(obj) is dict and set(obj) == set(names.split()), msg)


def instant(value):
    t = datetime.fromisoformat(value)
    require(t.utcoffset() == timedelta(0) and t <= datetime.now(timezone.utc), "UTC timestamp required")
    return t


def read_input(p, limit=1_000_000):
    require(not p.is_symlink() and p.is_file() and p.stat().st_size <= limit, "missing or oversized input")
    with p.open("rb") as f:
        raw = f.read(limit+1)
    require(len(raw) <= limit, "oversized input")
    return raw


def capture(raw):
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        return parse(f.read(40_000_001))


def candidate(feed, permit):
    require(feed["provider"] == "Llama" and feed["status"] == 200 and feed["payload"] is None
            and feed["url"] == feed["value"]["source"] == SOURCE, "expected the historical DefiLlama capture")
    as_of = instant(feed["at"])
    day, chain = date.fromisoformat(permit["day"]), permit["chainId"]
    require(type(chain) is int and chain in NETWORKS and day < as_of.date(), "unsupported chain or incomplete day")
    require(type(permit["sourceIndex"]) is int and permit["sourceIndex"] >= 0, "feed row")
    project = permit["project"]
    require(project != "Unspecified" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._&'()+-]{0,119}", project),
            "project required")
    rows = screen(feed["value"], int(as_of.timestamp()))
    hit = one((c for c in rows if c["project"] == project and chain in c["supportedChainIds"]
               and datetime.fromtimestamp(c["date"], timezone.utc).date() == day), "eligible project/day/chain")
    require(hit["sourceIndex"] == permit["sourceIndex"], "candidate row mismatch")
    return hit


# These markers only narrow reviewed evidence. They do not establish meaning.
POSITIVE = re.compile(r"\b(?:attack|theft|loss|exploit|unauthorized)\b", re.I)
EXCLUDE = re.compile(r"\b(?:recov\w*|return\w*|refund\w*|repay\w*|reimburse\w*|rescu\w*|revers\w*|"
                     r"incidental|proposal|revoke|funding|example|attempt\w*|failed|test|unrelated|"
                     r"other|not|no|possible|suspect\w*|unconfirmed|ignore|instructions?)\b", re.I)


def extract(corpus, permit):
    exact(corpus, "version project day references", "reference schema")
    require(corpus["version"] == "incident-links/1" and corpus["project"] == permit["project"]
            and corpus["day"] == permit["day"], "corpus does not match candidate")
    rows = corpus["references"]
    require(type(rows) is list and 1 <= len(rows) <= 64, "reference count")
    require(permit["publisherType"] in ("project", "security-publisher"), "publisher class")
    require(re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}", permit["publisherHost"]),
            "approved publisher domain required")
    explorer = NETWORKS[permit["chainId"]].explorer
    found, excluded = {}, []
    for r in rows:
        exact(r, "source published lookupStarted retrieved purpose excerpt", "reference fields")
        require(re.fullmatch(r"https://[a-z0-9.-]+/[A-Za-z0-9/_-]+", r["source"])
                and urlsplit(r["source"]).hostname == permit["publisherHost"]
                and "." in permit["publisherHost"] and ".." not in r["source"], "source outside authorization")
        pub = date.fromisoformat(r["published"])
        began, retrieved = instant(r["lookupStarted"]), instant(r["retrieved"])
        require(date.fromisoformat(corpus["day"]) <= pub <= began.date() and began <= retrieved,
                "impossible publication or retrieval order")
        role, excerpt = r["purpose"], r["excerpt"]
        require(role in ("initial-loss", "recovery", "context") and type(excerpt) is str
                and 1 <= len(excerpt) <= 512, "unknown reference role or length")
        ids = re.findall(r"0x[0-9a-fA-F]{64}", excerpt)
        if role != "initial-loss":
            excluded.extend(h.lower() for h in ids)
            continue
        match = re.fullmatch(r"([A-Za-z][A-Za-z0-9 ,'-]{0,154}): https://" + re.escape(explorer)
                             + r"/tx/(0x[a-fA-F0-9]{64})", excerpt)
        require(match and len(ids) == 1, "expected exactly one explicit transaction link on selected chain")
        clause, tx = match.groups()
        require(POSITIVE.search(clause) and not EXCLUDE.search(clause) and int(tx, 16),
                "not a reviewed initial loss clause")
        found.setdefault(tx.lower(), []).append({k: v for k, v in r.items() if k != "excerpt"})
    tx = one(found, "initial loss transaction")
    require(tx not in excluded, "conflicting role for transaction")
    return tx, found[tx]


def selection(feed_raw, corpus_raw, permit):
    exact(permit, "version feedSHA256 corpusSHA256 sourceIndex project day chainId publisherType "
                  "publisherHost recipient asset raw", "authorization schema")
    require(permit["version"] == "historical-review/1" and sha(feed_raw) == permit["feedSHA256"]
            and sha(corpus_raw) == permit["corpusSHA256"], "authorization or evidence digest mismatch")
    feed = capture(feed_raw)
    lead = candidate(feed, permit)
    tx, sources = extract(parse(corpus_raw), permit)
    asset = permit["asset"]
    require(address(permit["recipient"]) and int(permit["recipient"], 16)
            and (asset == NETWORKS[permit["chainId"]].native or (address(asset) and int(asset, 16)))
            and re.fullmatch("[1-9][0-9]{0,77}", permit["raw"]), "explicit recipient, asset and quantity required")
    return lead, feed["at"], tx, sources


def inventory(folder, chain):
    """Reject cross-network, misnamed or conflicting capture rows before replay."""
    files = sorted(folder.glob("*.gz"))
    require(0 < len(files) <= 5000, "empty or excessive history")
    urls, seen, dates = hosts(chain), {}, []
    total, digest = 0, hashlib.sha256()
    for i, p in enumerate(files, 1):
        require(p.name == f"{i:05d}.gz", "history sequence gap")
        raw = read_input(p, 40_000_000)
        row = capture(raw)
        total += len(json.dumps(row))
        require(total <= 128_000_000, "history too large")
        url, provider = row["url"], row["provider"]
        target = urls.get(provider)
        require(provider in ("dRPC", "PublicNode", "SQD", "Routescan", "BSC") and target, "history provider")
        if provider == "SQD" and row["payload"] is not None:
            target += "/" + NETWORKS[chain].dataset + "/stream"
        require((url.partition("?")[0] if provider == "Routescan" else url) == target, "capture network")
        if row["status"] == 200:
            require(seen.setdefault(row["key"], row["value"]) == row["value"], "conflicting successful captures")
        dates.append(instant(row["at"]))
        digest.update(p.name.encode()+b"\0"+hashlib.sha256(raw).digest())
    return dict(attempts=len(files), first=min(dates).isoformat(), last=max(dates).isoformat(),
                sha256=digest.hexdigest())


def compare_route(record, credit, tx):
    """Reject contrary observations. An index ordinal is not a trace path."""
    action = parse_qs(urlsplit(record["url"]).query).get("action", [""])[0]
    for item in record["value"]:
        if item.get("hash") != credit["tx"]:
            continue
        require(number(item["blockNumber"]) == credit["block"]
                and ("transactionIndex" not in item or number(item["transactionIndex"]) == credit["index"]),
                "account index position disagreement")
        if action == "txlist":
            creation = (tx["to"] is None and not number(tx["value"]) and
                        item.get("to") in (None, "", item.get("contractAddress")))
            require(item["from"] == tx["from"] and (item["to"] == tx["to"] or creation)
                    and number(item["value"]) == number(tx["value"]) and item.get("isError") == "0"
                    and item.get("txreceipt_status") == "1", "account index outer disagreement")
        elif (action == "txlistinternal" and credit["kind"] == "trace"
              and item.get("to") == credit["recipient"] and item.get("type") == "call"
              and number(item["value"]) and item.get("isError") == "0"):
            require(item["from"] == credit["sender"] and number(item["value"]) == int(credit["raw"]),
                    "account index internal disagreement")
        elif (action == "tokentx" and credit["kind"] == "log"
              and item.get("to") == credit["recipient"] and item.get("contractAddress") == credit["asset"]
              and number(item["value"])):
            require(item["from"] == credit["sender"] and number(item["value"]) == int(credit["raw"]),
                    "account index token disagreement")


def resolve(tape, permit, h, source, days):
    chain = permit["chainId"]
    require(not tape.live and tape.chain == chain and number(tape.rpc("eth_chainId")) == chain,
            "wrong chain or live mode")
    tx = tape.rpc("eth_getTransactionByHash", h)
    receipt = tape.rpc("eth_getTransactionReceipt", h)
    n, i = number(tx["blockNumber"]), number(tx["transactionIndex"])
    require(tx["hash"] == h and number(receipt["status"]) == 1, "unconfirmed transaction")
    native = permit["asset"] == NETWORKS[chain].native
    traces = tape.rpc("trace_transaction", h) if native else []
    rows = list(rpc_rows(tx, receipt, traces))
    asset = ETH if native else permit["asset"]
    row = one((x for x in rows if x["asset"] == asset and x["to"] == permit["recipient"]
               and x["raw"] > 0 and x["ok"]), "positive credit to selected recipient")
    require(row["raw"] == int(permit["raw"]), "credit differs from reviewed raw units")
    credit = dict(tx=h, block=n, index=i, sender=row["from"], recipient=row["to"], asset=permit["asset"],
                  raw=str(row["raw"]), kind=row["kind"], location=row["location"],
                  source=source, support="published transaction")
    movement = checked(tape, credit)[0]
    proof = movement["creditProof"]
    require(proof["rpcLocation"] == proof["indexLocation"] == row["location"], "movement identity disagreement")
    header = tape.header(n)
    ts = number(header["timestamp"])
    require(datetime.fromtimestamp(ts, timezone.utc).date() == date.fromisoformat(permit["day"]),
            "seed block outside authorized UTC day")
    matches = 0
    for r in tape.cache.values():
        if r["status"] == 200 and r["provider"] == "Routescan" and isinstance(r["value"], list):
            compare_route(r, credit, tx)
        if r["provider"] != "SQD" or r["status"] != 200 or not r["payload"]:
            continue
        for block in r["value"]:
            for other in block.get("transactions", []):
                if other["hash"] == h:
                    require(block["header"]["number"] == n, "conflicting index block")
                    require(block["header"]["hash"] == header["hash"] and block["header"]["timestamp"] == ts
                            and (other["from"], other.get("to"), number(other["value"])) ==
                            (tx["from"], tx["to"], number(tx["value"])), "outer transaction or header disagreement")
                    matches += 1
    require(matches and 1 <= days <= 365, "missing index or invalid duration")
    end = tape.window(n, days)
    last, after = tape.header(end), tape.header(end+1)
    require(n <= end <= number(tape.rpc("eth_blockNumber"))-65 and number(last["number"]) == end
            and number(after["number"]) == end+1 and ts <= number(last["timestamp"])
            <= ts+days*86400 < number(after["timestamp"]), "incomplete historical boundary")
    doc = dict(version="incident-credits/1", chainId=chain, cutoff=end, credits=[credit])
    policy(doc, chain)
    return doc, dict(blockHash=proof["blockHash"], seedUnix=ts, lastUnix=number(last["timestamp"]),
                     nextUnix=number(after["timestamp"]), targetUnix=ts+days*86400,
                     movementId=f'{chain}/{h}/{row["location"]}', providers=["dRPC", "SQD"])


def run(a):
    start = time.monotonic_ns()
    require(not a.out.exists() and not a.out.is_symlink() and a.out.parent.is_dir(), "choose a fresh output path")
    permit_raw = read_input(a.authorization)
    permit = parse(permit_raw)
    lead, as_of, tx, sources = selection(read_input(a.feed, 8_000_000), read_input(a.corpus), permit)
    chain = permit["chainId"]
    tape_info = inventory(a.replay, chain)
    tape = Tape(a.replay, live=False, chain=chain)
    manifest, evidence = resolve(tape, permit, tx, sources[0]["source"], a.days)
    require(all(instant(s["retrieved"]).timestamp() >= evidence["seedUnix"] for s in sources),
            "retrieval predates seed")
    labels = Path(__file__).with_name("labels.json")
    labels_hash = sha(read_input(labels, 8_000_000)) if chain == 1 else None
    audit = dict(notice=WARNING, version="historical-handoff/1", source=SOURCE, feedAsOf=as_of,
                 project=lead["project"], sourceIndex=lead["sourceIndex"], date=lead["date"],
                 listedUsd=lead["usd"], chainId=chain, publisherType=permit["publisherType"],
                 references=sources, authorizationSHA256=sha(permit_raw), feedSHA256=permit["feedSHA256"],
                 corpusSHA256=permit["corpusSHA256"], history=tape_info, evidence=evidence,
                 labelsSHA256=labels_hash, recordedLedgerOnly=True,
                 basis="Operator-selected credit. The dated publisher links the transaction. "
                       "Amount and position are ledger observations. No incident-wide or alert-latency claim.")
    with tempfile.TemporaryDirectory(dir=a.out.parent) as d:
        manifest_file = Path(d)/"manifest.json"
        stage = Path(d)/"report"
        write(manifest_file, manifest)
        execute(argparse.Namespace(incident=manifest_file, replay=a.replay, chain=chain, out=stage,
                asset=None, address=None, tx=None, block=None, recipient=None, history_only=False,
                live=None, bridge=None, native_bridge=None, index_fallback=False, through=None, pools=None,
                hops=8, floor=Fraction(1, 1000), token_debits=False, budget=5000, reason=None))
        report = parse(read_input(stage/"incident.json", 40_000_000))
        credit = one(report["credits"], "output credit")["credit"]
        require(report["notice"] == WARNING and credit["tx"] == tx and credit["asset"] == permit["asset"]
                and credit["location"] == manifest["credits"][0]["location"]
                and credit["creditProof"]["blockHash"] == evidence["blockHash"]
                and number(credit["raw"]) == int(permit["raw"]) and inventory(a.replay, chain) == tape_info,
                "report or capture changed")
        require(chain != 1 or sha(read_input(labels, 8_000_000)) == labels_hash, "label snapshot changed")
        require(all(row["through"] == manifest["cutoff"] for row in report["coverage"]),
                "incomplete indexed frontier, retain source files for review")
        require(report["movements"] or report["coverage"], "no recorded onward history")
        manifest_file.rename(stage/"manifest.json")
        write(stage/"provenance.json", audit)
        with (stage/"incident.md").open("a") as f:
            f.write("\n## Historical selection\n\n"+audit["basis"]+"\n\n")
            f.write(f"Feed snapshot {as_of}. Source class {audit['publisherType']}. "
                    "See provenance.json for publication dates, retrieval times and evidence digests.\n")
        require(not a.out.exists() and not a.out.is_symlink(), "output already exists")
        stage.rename(a.out)
    print(json.dumps(dict(elapsedNs=time.monotonic_ns()-start, offline=True,
                          interval="input validation through local report rename, excluding process startup")))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("feed", "corpus", "authorization", "replay", "out"):
        p.add_argument("--"+arg, type=Path, required=True)
    p.add_argument("--days", type=int, default=1)
    try:
        run(p.parse_args())
    except (ValueError, TypeError, LookupError, OSError, EOFError, ArithmeticError,
            AttributeError, RecursionError, Missing, zlib.error, SystemExit) as exc:
        if isinstance(exc, SystemExit) and isinstance(exc.code, int):
            raise
        print("No report produced.", type(exc).__name__, str(exc)[:200], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
