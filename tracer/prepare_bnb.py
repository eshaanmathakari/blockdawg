"""One-shot native BNB preparation. Discovery and pinned review use the same traversal."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import tempfile
import time

import bnb_direct as direct
import packet
from acquire_history import PublicTape, Stop, HASH, ADDRESS, clean_result, now, rpc_allowed
from anchor import qty, require
from base_packet import stream
from fetch import Tape, Missing, digest, encode
from handoff import exact, read_input, sha
from networks import NETWORKS, hosts
from reconcile import parse
from reporting import WARNING, write

FIELDS = "chainId first through recipient tx amount location"
INVALID = (ValueError, LookupError, TypeError, AttributeError, ArithmeticError, RecursionError, Missing)


def approve(raw, pin):
    require(sha(raw) == pin, "approval digest mismatch")
    p = parse(raw)
    exact(p, FIELDS+" version maxAttempts", "BNB plan fields")
    require(p["version"] == "bnb-preparation/1" and p["chainId"] == 56
            and type(p["first"]) is type(p["through"]) is type(p["maxAttempts"]) is int
            and 0 < p["first"] <= p["through"] < 2**63 and p["through"]-p["first"] <= 500000
            and 1 <= p["maxAttempts"] <= 500
            and re.fullmatch(HASH, p["tx"]) and int(p["tx"], 16)
            and re.fullmatch(ADDRESS, p["recipient"]) and int(p["recipient"], 16)
            and re.fullmatch(r"trace:(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*", p["location"])
            and re.fullmatch("[1-9][0-9]{0,77}", p["amount"]) and int(p["amount"]) < 2**256,
            "invalid BNB scope")
    return p


class Reads(PublicTape):
    def permit(self, host, suffix, payload):
        if host == "SQD":
            return super().permit(host, suffix, payload)
        if suffix or type(payload) is not dict:
            return False
        method = payload["method"]
        if host == "dRPC":
            return method == "eth_blockNumber" and payload["params"] == []
        # rpc_allowed includes a bracketing header. Here the cutoff is inclusive.
        return (host == "BSC" and method in ("eth_chainId", "eth_getTransactionByHash",
                "eth_getTransactionReceipt", "eth_getBlockByNumber")
                and rpc_allowed(payload, self.start, self.end-1))

    @staticmethod
    def decode(host, payload, raw):
        if host == "BSC":
            clean_result("dRPC", payload, raw)
            return direct.projection(host, payload, raw)
        return clean_result(host, payload, raw)


class Requests(Tape):
    """Record exactly which successful reads the ordinary packet requires."""
    def __init__(self, ask):
        self.chain, self.net, self.hosts = 56, NETWORKS[56], hosts(56)
        self.fetch = ask
        self.used, self.cache = set(), {}
        self.stage = "boundary"
        self.sourceThrough = self.branchThrough = self.boundary = None

    def ask(self, host, suffix="", payload=None):
        k = digest(encode([self.hosts[host]+suffix, payload]))
        if k not in self.cache:
            if host == "SQD" and payload:
                self.stage = ("source-history" if "logs" in payload else
                              "branch-history" if "traces" in payload and "traces" not in payload["transactions"][0]
                              else "seed" if "traces" in payload["transactions"][0] else "sender-witness")
            elif host == "BSC" and self.stage not in ("boundary", "seed"):
                self.stage = "payments"
            answer = self.fetch(host, suffix, payload)
            if host == "SQD" and payload:
                cursor = payload["fromBlock"]
                require(type(answer) is list and answer, "empty page")
                for b in answer:
                    n = qty(b["header"]["number"])
                    require(cursor <= n <= payload["toBlock"], "page boundary")
                    if n == qty(self.boundary["number"]):
                        require(b["header"]["hash"] == self.boundary["hash"] and
                                qty(b["header"]["timestamp"]) == qty(self.boundary["timestamp"]),
                                "cutoff header mismatch")
                    cursor = n+1
                if self.stage == "source-history":
                    self.sourceThrough = n
                elif self.stage == "branch-history":
                    self.branchThrough = n
            self.cache[k] = answer
        self.used.add(k)
        return self.cache[k]

    def official(self, method, *params):
        return self.rpc(method, *params, host="BSC")

    def head(self):
        return qty(self.rpc("eth_blockNumber", host="dRPC"))


def discover(t, p):
    end = p["through"]
    require(qty(t.official("eth_chainId")) == 56 and t.head() > end+64, "chain or depth")
    header = t.official("eth_getBlockByNumber", hex(end), False)
    require(qty(header["number"]) == end and re.fullmatch(HASH, header["hash"]) and
            0 < qty(header["timestamp"]) <= (datetime.now(timezone.utc)-timedelta(days=7)).timestamp(),
            "historical cutoff")
    # Keep the authorizing header in the acquisition. Only pass it to packet.py if also
    # requested as a payment header. Reuse the cached response in that case.
    t.boundary = header
    t.used.clear()
    t.stage = "seed"
    t.cache.clear()
    result = direct.review(t, p)
    return result


def progress(t):
    return dict(stage=t.stage, sourceThrough=t.sourceThrough, branchThrough=t.branchThrough)


def acquire(root, pin, bundle):
    packet.children(root, {"plan.json"})
    raw = read_input(root/"plan.json")
    p = approve(raw, pin)
    bundle.mkdir(mode=0o700)
    (bundle/"plan.json").write_bytes(raw)
    log = Reads(bundle/"history", dict(chainId=56, credits=[dict(block=p["first"])],
                                      cutoff=p["through"]), p["maxAttempts"])
    t = Requests(log.ask)
    started, clock, hold = now(), time.monotonic(), None
    try:
        discover(t, p)
    except Stop as exc:
        hold = str(exc)
    except INVALID:
        hold = "invalid-or-conflicting-"+t.stage
    meta = dict(version="bnb-capture/1", planPin=pin, started=started, finished=now(),
                elapsedMs=int(1000*(time.monotonic()-clock)), byProvider=log.counts,
                hold=hold, **progress(t),
                records=[sha(read_input(f, 4_000_000)) for f in sorted((bundle/"history").iterdir())])
    write(bundle/"capture.json", meta)
    return sha(read_input(bundle/"capture.json"))


def prior(root, pin, p, answers, *, linked=None):
    """Use an older packet only as an exact-key, immutable response cache."""
    packet.children(root, {"packet.json", "history"})
    raw = read_input(root/"packet.json")
    require(sha(raw) == pin, "cache pin")
    doc = parse(raw)
    exact(doc, FIELDS+" version history", "cache fields")
    pins = doc["history"]
    require(doc["version"] == "bnb-direct/1" and all(doc[k] == p[k] for k in FIELDS.split())
            and type(pins) is list and 1 <= len(pins) <= 500, "different cache scope")
    packet.children(root/"history", {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
    records = list(stream(root/"history", pins))
    saved = direct.Evidence(records)
    if linked is not None:
        linked.update(saved.linked)
    additions = {}
    for i, row in enumerate(records, 1):
        k = row["key"]
        old = saved.cache[k]
        if k not in answers:
            additions[k] = (root/"history"/f"{i:05d}.gz", pins[i-1], old)
            continue
        current = answers[k][2]
        if row["provider"] == "dRPC" and row["payload"]["method"] == "eth_blockNumber":
            require(qty(current) >= qty(old) > p["through"]+64, "height conflict")
        elif row["provider"] == "BSC" and isinstance(old, dict):
            # Older projections omit input shape, nonce and log count. Require
            # every field actually present in the older response to agree.
            require(isinstance(current, dict) and old.keys() <= current.keys()
                    and all(encode(v) == encode(current[f]) for f, v in old.items()), "RPC conflict")
        else:
            require(encode(old) == encode(current), "index or state conflict")
    return additions, set(saved.cache)


def reproduce(p, answers, stop_key=None, *, linked=None):
    order = {}

    def lookup(host, suffix, payload):
        key = digest(encode([hosts(56)[host]+suffix, payload]))
        if key not in answers:
            require(stop_key in (None, key), "unexpected failed request")
            raise Stop("not-recorded")
        order[key] = True
        return answers[key][2]

    t = Requests(lookup)
    t.linked = linked
    try:
        review = discover(t, p)
    except Stop:
        return t, order, None, "not-recorded"
    except INVALID:
        return t, order, None, "invalid-or-conflicting-"+t.stage
    return t, order, review, None


def process(bundle, pin, result, cache=None, cache_pin=None):
    packet.children(bundle, {"plan.json", "history", "capture.json"})
    raw = read_input(bundle/"capture.json")
    require(sha(raw) == pin, "capture digest")
    meta = parse(raw)
    exact(meta, "version planPin started finished elapsedMs byProvider hold stage sourceThrough "
          "branchThrough records", "capture fields")
    p = approve(read_input(bundle/"plan.json"), meta["planPin"])
    pins = meta["records"]
    require(meta["version"] == "bnb-capture/1" and type(pins) is list and
            1 <= len(pins) <= p["maxAttempts"], "capture attempts")
    folder = bundle/"history"
    packet.children(folder, {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
    rows = list(stream(folder, pins))
    answers = {}
    for i, row in enumerate(rows, 1):
        host, q, url = row["provider"], row["payload"], row["url"]
        dest = hosts(56)[host]+("/binance-mainnet/stream" if host == "SQD" and q else "")
        k = row["key"]
        require(host in ("SQD", "BSC", "dRPC") and dest == url and digest(encode([url, q])) == k and k not in answers,
                "invalid or duplicate request")
        if row["status"] == 200 and "value" in row:
            answers[k] = (folder/f"{i:05d}.gz", pins[i-1], row["value"])
        elif i != len(rows):
            require(row["status"] in (0, 429) or row["status"] >= 500, "non-retryable")
            require(rows[i]["key"] == k, "skipped failure")
    require(dict(Counter(row["provider"] for row in rows)) == meta["byProvider"], "counts")
    summary = dict(version="bnb-prepared/1", notice=WARNING, status="held", reason=meta["hold"],
                   chainId=56, capturePin=pin, planPin=meta["planPin"], attempts=len(rows),
                   byProvider=meta["byProvider"], stage=meta["stage"], sourceThrough=meta["sourceThrough"],
                   branchThrough=meta["branchThrough"], packetPin=None)
    last = rows[-1]
    failure = None if last["key"] in answers else last["key"]
    t, order, expected, why = reproduce(p, answers, failure)
    require(list(order) == list(answers) and all(meta[k] == v for k, v in progress(t).items()),
            "capture order or bounds")
    hold = meta["hold"]
    if why == "not-recorded":
        if last["status"] in (401, 403):
            require(hold == "provider-refusal", "refusal")
        elif hold == "attempt-budget":
            require(len(rows) == p["maxAttempts"], "unspent budget")
        else:
            require(failure and hold in ("retry-limit", "invalid-retry-interval", "http-unavailable",
                    "invalid-provider-record", "capture-limit", "response-limit",
                    "rpc-missing-or-unsupported"), "unexplained missing response")
    else:
        require(hold == why and not failure, "invalid acquisition outcome")
    if cache is not None:
        require(hold in ("retry-limit", "attempt-budget") and why == "not-recorded"
                and (not failure or last["status"] in (0, 429) or last["status"] >= 500), "unsupported recovery")
        linked = {}
        additions, keys = prior(cache, cache_pin, p, answers, linked=linked)
        if linked:
            require(t.stage == "source-history" and t.sourceThrough is not None
                    and min(linked) == t.sourceThrough+1 and max(linked) <= p["through"],
                    "linked source pages must start at the held cursor")
            summary["linkedSourcePages"] = len(linked)
        answers.update(additions)
        t, order, expected, why = reproduce(p, answers, linked=linked)
        require(not why and set(order) == set(answers) and keys == t.used, "incomplete or unrelated cache")
        summary.update(acquisitionStatus="held", acquisitionReason=hold, cachePin=cache_pin,
                       reusedResponses=len(additions), preparedSourceThrough=t.sourceThrough,
                       preparedBranchThrough=t.branchThrough)
    if expected is not None:
        case = result/"packet"
        (case/"history").mkdir(parents=True)
        selected = []
        for k in order:
            if k in t.used:
                path, fingerprint, _ = answers[k]
                data = read_input(path, 4_000_000)
                require(sha(data) == fingerprint, "history changed")
                selected.append(fingerprint)
                (case/"history"/f"{len(selected):05d}.gz").write_bytes(data)
        spec = {k: p[k] for k in FIELDS.split()}
        write(case/"packet.json", dict(spec, version="bnb-direct/1", history=selected))
        key = sha(read_input(case/"packet.json"))
        state = packet.run(case, key, result/"checked")
        require(encode(parse(read_input(result/"checked/review.json", 4_000_000))) == encode(expected),
                "packet mismatch")
        summary.update(packetPin=key, status=state, reason="unknown-boundary-state",
                       selectedWei=expected["selectedWei"], walletContinuationWei=expected["walletContinuationWei"],
                       unclassifiedWei=expected["unclassifiedWei"], chargedWei=expected["chargedWei"],
                       sourceNonceGaps=expected["sourceNonceGaps"], terminalShare=None)
    else:
        require(re.fullmatch("[a-z-]{1,80}", meta["hold"]), "hold code")
    write(result/"summary.json", summary)
    return summary


def run(root, out, pin, online, *, cache=None, cache_pin=None):
    root, out = root.absolute(), out.absolute()
    packet.private(root)
    packet.private(out.parent)
    require(not out.exists() and not out.is_symlink() and out.name != ".git"
            and not out.is_relative_to(root), "fresh private output")
    require((cache is None) == (cache_pin is None), "cache and pin required together")
    if cache is not None:
        cache = cache.absolute()
        packet.private(cache)
        require(not online and not out.is_relative_to(cache), "offline recovery only")
    bundle = root
    if online:
        packet.children(root, {"plan.json"})
        approve(read_input(root/"plan.json"), pin)
        out.mkdir(mode=0o700)
        bundle = out/"evidence"
        pin = acquire(root, pin, bundle)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp)/"review"
        stage.mkdir(mode=0o700)
        result = process(bundle, pin, stage, cache, cache_pin)
        if not online:
            out.mkdir(mode=0o700)
        stage.rename(out/"review")
    return dict(result, offlineMs=int(1000*(time.monotonic()-started)),
                newAttempts=result["attempts"] if online else 0)
