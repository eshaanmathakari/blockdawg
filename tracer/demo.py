"""Self-contained synthetic Polygon exercise. No external input or live transport."""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory


def offline(event, _args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn")) or event == "os.system":
        raise RuntimeError("the synthetic demo cannot use the network or other processes")


if __name__ == "__main__":
    sys.addaudithook(offline)
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from acquire_history import pages
from feed import project_feed, SOURCE
from fetch import encode, digest
from handoff import sha
import packet
import prepare_packet as prepare
from reconcile import require, topic, TRANSFER
import revision_view
import update_packet as update


AT = "2024-02-01T00:00:00Z"
DAY = 1704067200
NAME = "SyntheticExample"
A, B, C, TOKEN = ("0x" + c * 40 for c in "abcd")
NOTICE = "Synthetic training example. No real transactions or incident evidence."


def word(n):
    return f"0x{n:064x}"


def store(file, obj):
    raw = encode(obj)
    file.write_bytes(raw)
    return sha(raw)


def compressed(obj):
    return gzip.compress(encode(obj), mtime=0)


def plan(source):
    source.mkdir()
    feed = compressed(dict(provider="Llama", status=200, url=SOURCE, payload=None, at=AT,
                           value=project_feed([dict(name=NAME, date=DAY, amount=1000000, chain="Polygon")])))
    (source/"feed.gz").write_bytes(feed)
    base = dict(project=NAME, day="2024-01-01")
    dated = dict(base, published="2024-01-03", lookupStarted=AT, retrieved=AT)
    disclosure = dict(dated, source="https://project.example.org/notice", purpose="incident-confirmation",
                      excerpt=NAME+" reported a synthetic loss")
    corpus = dict(version="incident-links/2", disclosure=disclosure, losses=[])
    review = dict(base, version="historical-review/2", chainId=137, cutoff=3, sourceIndex=0,
                  feedSHA256=sha(feed), disclosure=disclosure["source"], selections=[])
    for block, raw in ((1, "7"), (2, "5")):
        url = "https://example.org/illustration"
        evidence = dict(transaction=word(block), asset=TOKEN, recipient=B, raw=raw)
        corpus["losses"].append(dict(dated, purpose="initial-loss", source=url, chainId=137,
                                     format="published-table", evidence=evidence))
        credit = dict(sender=A, recipient=B, block=block, index=0, raw=raw, asset=TOKEN, kind="log",
                      location=f"log:{block}")
        review["selections"].append(dict(credit=credit, publisherType="security-publisher", source=url))
    review["corpusSHA256"] = store(source/"links.json", corpus)
    return store(source/"plan.json", dict(version="historical-acquisition/1", review=review,
                 startBlock=1, startTime="2024-01-01T00:00:10Z", endTime="2024-01-01T00:00:30Z",
                 sourcesBy="2024-02-01T00:01:00Z", maxAttempts=50))


def header(n):
    return dict(number=hex(n), hash=word(n+10), parentHash=word(n+9), timestamp=hex(DAY+10*n))


def rpc(method, *params, index=1):
    return dict(method=method, params=list(params), id=index, jsonrpc="2.0")


def history(folder, *, suffix=False, corroborate=True):
    """Generate only inputs to the production replay path. No stored trace or expected report."""
    folder.mkdir()
    counts = Counter()
    methods = 0

    def add(query, value, provider="dRPC"):
        nonlocal methods
        if provider == "dRPC":
            url = "https://polygon.drpc.org"
            methods += len(query) if isinstance(query, list) else 1
        else:
            url = "https://portal.sqd.dev/datasets/polygon-mainnet/stream"
        record = dict(provider=provider, status=200, url=url, payload=query, value=value, at=AT,
                      key=digest(encode([url, query])))
        counts[provider] += 1
        (folder/f"{sum(counts.values()):05d}.gz").write_bytes(compressed(record))

    if suffix:
        add([rpc("eth_getBlockByNumber", hex(n), False, index=n-4) for n in (5, 6, 7)],
            [header(n) for n in (5, 6, 7)])
    else:
        add(rpc("eth_chainId"), "0x89")
        add(rpc("eth_blockNumber"), 100)
        for n in (1, 2, 3, 4):
            add(rpc("eth_getBlockByNumber", hex(n), False), header(n))
    for n, amount in ([(5, 8)] if suffix else [(1, 7), (2, 5), (3, 9)]):
        sender, recipient = (A, B) if n < 3 else (B, C)
        entry = dict(address=TOKEN, topics=[TRANSFER, topic(sender), topic(recipient)],
                     logIndex=n, data=word(amount), removed=False)
        position = dict(blockNumber=n, transactionIndex=0, blockHash=header(n)["hash"])
        event = dict(entry, transactionHash=word(n), **position)
        if n >= 3:
            lo, hi = (4, 6) if suffix else (1, 3)
            query, = pages(dict(asset=TOKEN, recipient=B), lo, hi)
            add(query, [[event]])
        parties = {"from": B, "to": TOKEN}
        tx = dict(parties, hash=word(n), value=0, **position)
        receipt = dict(parties, transactionHash=word(n), gasUsed=1, effectiveGasPrice=1, status=1,
                       logs=[entry], **position)
        request = [rpc("eth_getTransactionByHash", word(n)), rpc("eth_getTransactionReceipt", word(n), index=2)]
        if suffix:
            add(request, [tx, receipt])
        else:
            add(request[0], tx)
            add(dict(request[1], id=1), receipt)
        if n < 3 or corroborate:
            block = dict(header=dict(hash=word(n+10), number=n, timestamp=DAY+10*n),
                         transactions=[dict(tx, status=1, gasUsed=1, effectiveGasPrice=1)], logs=[event])
            add(dict(type="evm", fromBlock=n, toBlock=n, transactions=[{"from": [B]}]), [block], "SQD")
    return dict(byProvider=counts, rpcMethods=methods, records=prepare.index(folder, 50), stage="history",
                started=None, finished=None, elapsedMs=0, hold=None)


def initial(root, *, corroborate=True):
    root.mkdir()
    pin = plan(root/"source")
    return store(root/"capture.json", dict(version="historical-capture/1", notice=prepare.WARNING,
                 chainId=137, planPin=pin, **history(root/"history", corroborate=corroborate)))


def extension(root, prior, *, corroborate=True):
    root.mkdir()
    plan_pin = store(root/"plan.json", dict(version="historical-extension/1", chainId=137, cutoff=6,
                     capturePin=sha((prior/"evidence/capture.json").read_bytes()),
                     resultPin=sha((prior/"result.json").read_bytes()), endBy="2024-01-01T00:01:00Z",
                     sourcesBy="2024-02-01T00:02:00Z", maxAttempts=12))
    return store(root/"capture.json", dict(version="extension-capture/1", planPin=plan_pin,
                 **history(root/"history", suffix=True, corroborate=corroborate)))


def run(work, *, corroborate=True):
    """Use the same offline operators as a private packet, in a disposable directory."""
    bundle, prior = work/"inputs", work/"first/review"
    first, _ = prepare.run(bundle, work/"first", initial(bundle), online=False)
    require(first["status"] == "reconciled", "synthetic preparation failed")
    shutil.copytree(bundle, prior/"evidence")
    delta, result = work/"delta", work/"second/review"
    pin = extension(delta, prior, corroborate=corroborate)
    replay = update.run(prior, delta, pin, work/"second", online=False)
    require(replay["newAttempts"] == 0 and replay["acquisitionWallMs"] == 0, "unexpected acquisition")
    reviewed = update.load(result/"result.json")
    if replay["status"] != "reconciled":
        raise ValueError("synthetic revision held: " + str(reviewed["reason"]))
    folder = result/"packet"
    view = json.loads(revision_view.export(folder, reviewed["packetFiles"]["manifest.json"]))
    # Reconcile distinct payments, allocated portions and overlap, not just the exit status.
    before, after = view["early"]["data"], view["update"]["data"]
    require(before["credits"] == after["credits"] == 2 and before["principal"] == after["principal"] == "12"
            and (before["retained"], after["retained"]) == ("3", "0")
            and before["payments"] == after["payments"][:1] and len(before["payments"]) == 1
            and [(p["raw"], p["allocated"], p["parts"], p["event"]) for p in after["payments"]]
            == [("9", "9", 2, "match"), ("8", "3", 1, "match")], "unexpected allocation or evidence")
    capacity = update.load(folder/"manifest.json")["capacity"]["update"]
    require(capacity["shared"] == 1 and capacity["excessPayments"] == 0
            and capacity["status"] == "within-capacity", "payment capacity mismatch")
    view.update(version="synthetic-revision/1", notice=NOTICE+" "+prepare.WARNING)
    return view


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--view", type=Path, help="Write one marked demo JSON outside Git, without overwriting")
    args = parser.parse_args()
    print(NOTICE)
    print(prepare.WARNING)
    try:
        with TemporaryDirectory(prefix="synthetic-blockdawg-") as tmp:
            view = run(Path(tmp))
        payload = encode(view)
        if args.view:
            path = args.view.absolute()
            packet.private(path.parent)
            require(path.suffix == ".json" and not path.is_symlink(), "use a fresh JSON file")
            with path.open("xb") as out:
                out.write(payload)
        a, b = view["early"]["data"], view["update"]["data"]
        print(f'Prepared {a["credits"]} synthetic Polygon credits totalling {a["principal"]} raw units.')
        for label, row in [("Initial", a), ("Updated", b)]:
            print(f'{label} through block {row["block"]} | {len(row["payments"])} payment(s) | '
                  f'{row["unresolved"]} forwarded, destination unresolved | {row["retained"]} retained')
        p, q = b["payments"]
        print(f'Independent check | Payment 1 draws from {p["parts"]} credits and counts once.')
        print(f'Payment 2 | {q["raw"]} observed, {q["allocated"]} selected, '
              f'{int(q["raw"])-int(q["allocated"])} outside the selection.')
        print("Both synthetic records match. Allocation is a first-out estimate. Zero network requests.")
        if args.view:
            print("Synthetic viewer file", path)
            print("Export SHA-256", sha(payload))
    except (ValueError, OSError, LookupError, RuntimeError, TypeError) as exc:
        print(f"Synthetic demo stopped ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
