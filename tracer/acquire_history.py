"""Bounded public historical reads for the private packet preparer only."""
import gzip
import io
import math
import re
import time
from datetime import datetime, timezone
from fractions import Fraction
from http.client import HTTPException
import zlib
from threading import BoundedSemaphore, Lock
from urllib.error import HTTPError
from urllib.request import build_opener, Request

from credit_records import canonical, checked
from discover import run_many
from fetch import Redirect, Tape, delay, digest, encode, project
from live import stream
from snapshot import iso
from multi import check_allocations
from multi_handoff import verify_seed
from reconcile import number, parse, require, token, topic, TRANSFER

HASH = r"0x[0-9a-f]{64}"
ADDRESS = r"0x[0-9a-f]{40}"
INTERVAL = {"BSC": .4, "dRPC": .4, "Routescan": .505, "SQD": .505}
MAX_BODY = 16_000_000


class Stop(Exception):
    """Controlled acquisition hold. Never expose provider-supplied text."""


def now():
    return datetime.now(timezone.utc).isoformat()


def pages(credit, start, end):
    """Sender-filtered Transfer logs, at most three 100-block pages per POST."""
    for base in range(start, end+1, 300):
        batch = []
        for n in range(base, min(end+1, base+300), 100):
            params = dict(address=credit["asset"], fromBlock=hex(n), toBlock=hex(min(end, n+99)),
                          topics=[TRANSFER, topic(credit["recipient"])])
            batch.append(dict(id=len(batch)+1, method="eth_getLogs", params=[params], jsonrpc="2.0"))
        yield batch


def rpc_allowed(req, start, end):
    method, args = req["method"], req["params"]
    if method in ("eth_blockNumber", "eth_chainId"):
        return args == []
    if method == "eth_getBlockByNumber":
        return len(args) == 2 and args[1] is False and start <= number(args[0]) <= end+1
    if method in ("eth_getTransactionByHash", "eth_getTransactionReceipt", "trace_transaction"):
        return len(args) == 1 and re.fullmatch(HASH, args[0])
    if method in ("eth_getCode", "eth_getBalance", "eth_getTransactionCount"):
        return len(args) == 2 and re.fullmatch(ADDRESS, args[0]) and start-1 <= number(args[1]) <= end
    return False


def clean_result(host, payload, body):
    # Require unique, complete RPC response IDs before using the existing tape projection.
    if host == "dRPC":
        data = parse(body)
        requests = payload if isinstance(payload, list) else [payload]
        replies = data if isinstance(payload, list) else [data]
        require(type(replies) is list and len(replies) == len(requests) and
                all(type(r["id"]) is int and r.get("jsonrpc") == "2.0" for r in replies)
                and sorted(r["id"] for r in replies) == [q["id"] for q in requests], "RPC identity")
        if any("error" in r or r.get("result") is None for r in replies):
            raise Stop("rpc-missing-or-unsupported")
        for req, res in zip(requests, sorted(replies, key=lambda r: r["id"]), strict=True):
            if req["method"] == "eth_getCode":
                require(re.fullmatch("0x(?:[a-f0-9]{2})*", res["result"]), "code response")
    value = project(host, payload, body)
    if host == "Routescan" and type(value) is not list:
        raise Stop("index-unavailable")
    return value


class PublicTape(Tape):
    """Serialize request starts, including retries. A refusal stops the entire acquisition."""
    decode = staticmethod(clean_result)

    def __init__(self, path, doc, budget, *, first=None):
        require(not path.exists(), "new capture required")
        super().__init__(path, True, budget, doc["chainId"])
        self.start = doc["credits"][0]["block"] if first is None else first
        self.end = doc["cutoff"]
        self.log_pages = ({encode(b) for b in pages(doc["credits"][0], self.start, self.end)}
                          if self.chain == 137 else set())
        self.serial = Lock()
        self.inflight = BoundedSemaphore(4)
        self.bookkeeping = Lock()
        self.pacing = Lock()
        self.defer = {}
        self.reason = None
        self.rpc_units = self.size = 0
        self.stage = "boundary"
        self.opener = build_opener(Redirect)

    def accepted(self, batch):
        """Checkpoint readers advance only after validating all page records."""

    def permit(self, host, suffix, payload):
        if host == "SQD":
            if not suffix:
                return payload is None
            return (suffix == "/"+self.net.dataset+"/stream" and payload["type"] == "evm"
                    and self.start <= payload["fromBlock"] <= payload["toBlock"] <= self.end)
        if host == "Routescan":
            return (self.chain == 1 and payload is None and re.fullmatch(
                r"\?module=account&action=(txlist|txlistinternal|tokentx)&address="+ADDRESS+
                f"&startblock={self.start}&endblock={self.end}&page=[1-9][0-9]*&offset=10000&sort=asc", suffix))
        if host != "dRPC" or suffix:
            return False
        batch = payload if isinstance(payload, list) else [payload]
        return (encode(payload) in self.log_pages or
                (1 <= len(batch) <= 3 and all(rpc_allowed(q, self.start, self.end) for q in batch)))

    def ask(self, host, suffix="", payload=None):
        # Only the existing payment checker fans out over distinct, already observed hashes.
        # All other queries remain serial. Refusals latch before any further reservations.
        with (self.inflight if self.stage == "payments" and host == "dRPC" else self.serial):
            if self.reason:
                raise Stop(self.reason)
            try:
                require(self.permit(host, suffix, payload), "outside approved route")
                url = self.hosts[host]+suffix
                key = digest(encode([url, payload]))
                if key in self.cache:
                    return self.cache[key]["value"]
                return self.read(host, url, payload, key)
            except Stop as exc:
                self.reason = self.reason or str(exc)
                raise
            except (ValueError, KeyError, TypeError, IndexError, ArithmeticError, AttributeError) as exc:
                self.reason = "invalid-request-or-record"
                raise Stop(self.reason) from exc

    def reserve(self, host, payload):
        with self.pacing:
            while True:
                with self.bookkeeping:
                    if self.reason:
                        raise Stop(self.reason)
                    if self.reserved >= self.budget:
                        raise Stop("attempt-budget")
                    when = max(self.last.get(host, 0)+INTERVAL[host], self.defer.get(host, 0))
                    pause = when-time.monotonic()
                    if pause <= 0:
                        self.last[host] = time.monotonic()
                        self.reserved += 1
                        if host == "dRPC":
                            self.rpc_units += len(payload) if isinstance(payload, list) else 1
                        return self.reserved
                time.sleep(pause)

    def read(self, host, url, payload, key):
        request = Request(url, encode(payload) if payload else None,
                          {"User-Agent": "BlockDawg-private-prototype/1", "Content-Type": "application/json",
                           "Accept-Encoding": "gzip"})
        for retry in range(6):
            slot = self.reserve(host, payload)
            row = dict(key=key, provider=host, url=url, payload=payload, at=now(), status=0)
            wait = 2**retry
            failure = None
            try:
                try:
                    response = self.opener.open(request, timeout=60)
                except HTTPError as error:
                    response = error
                with response:
                    row["status"] = response.code
                    if response.code in (401, 403):
                        with self.bookkeeping:
                            self.reason = "provider-refusal"
                        raise Stop("provider-refusal")
                    header = response.headers.get("Retry-After")
                    if header:
                        wait = delay(header, retry)
                        if not math.isfinite(wait):
                            raise Stop("invalid-retry-interval")
                        row["retrySeconds"] = math.ceil(wait)
                        with self.bookkeeping:
                            if wait > 120:
                                self.reason = "retry-limit"
                            else:
                                self.defer[host] = max(self.defer.get(host, 0), time.monotonic()+wait)
                    raw = response.read(MAX_BODY+1)
                    if len(raw) > MAX_BODY:
                        raise Stop("response-limit")
                    row.update(size=len(raw), sha256=digest(raw))
                    if response.code == 200:
                        if response.headers.get("Content-Encoding") == "gzip":
                            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
                                raw = f.read(MAX_BODY+1)
                        if len(raw) > MAX_BODY:
                            raise Stop("response-limit")
                        row["value"] = self.decode(host, payload, raw)
            except Stop as exc:
                failure = str(exc)
            except (OSError, EOFError, HTTPException, zlib.error):
                row["error"] = "transport"
            except (ValueError, TypeError, IndexError, KeyError, ArithmeticError, AttributeError, RecursionError):
                failure = "invalid-provider-record"
            if failure:
                row["error"] = failure
            body = encode(row)
            with self.bookkeeping:
                if self.size+len(body) > 115_000_000:
                    row.pop("value", None)
                    failure = row["error"] = "capture-limit"
                    body = encode(row)
                self.size += len(body)
                target = self.path/f"{slot:05d}.gz"
                with target.open("xb") as f:
                    f.write(gzip.compress(body, mtime=0))
                self.index(row)
                if failure:
                    self.reason = self.reason or failure
            if failure:
                raise Stop(failure)
            if "value" in row:
                return row["value"]
            status = row["status"]
            if status not in (0, 429) and status < 500 and "error" not in row:
                raise Stop("http-unavailable")
            if retry == 5 or wait > 120:
                raise Stop("retry-limit")
            if self.reserved >= self.budget:
                raise Stop("attempt-budget")
            time.sleep(wait)


def direct(t, credit):
    asset, owner = credit["asset"], credit["recipient"]
    blocks = set()
    for batch in pages(credit, t.start, t.end):
        result = t.ask("dRPC", "", batch)
        for q, events in zip(batch, result, strict=True):
            bounds = q["params"][0]
            require(type(events) is list and len(events) < 10000, "incomplete sender history")
            for log in events:
                n, i, tx = number(log["blockNumber"]), number(log["transactionIndex"]), log["transactionHash"]
                require(number(bounds["fromBlock"]) <= n <= number(bounds["toBlock"])
                        and token(log)[:2] == (asset, owner) and log["removed"] is False
                        and re.fullmatch(HASH, tx), "outside log scope")
                _, _, header, _ = canonical(t, dict(tx=tx, block=n, index=i, kind="log"))
                require(header["hash"] == log["blockHash"], "inconsistent historical block")
                blocks.add(n)
        t.accepted(batch)
    for n in sorted(blocks):
        list(stream(t, [owner], n, n))


def boundaries(t, plan, doc):
    start, end = plan["startBlock"], doc["cutoff"]
    require(number(t.rpc("eth_chainId")) == t.chain and number(t.rpc("eth_blockNumber")) > end+64,
            "network or depth")
    for n, stamp in [(start, plan["startTime"]), (end, plan["endTime"]), (end+1, None)]:
        header = t.rpc("eth_getBlockByNumber", hex(n), False)
        seen = iso(number(header["timestamp"]))
        require(number(header["number"]) == n and re.fullmatch(HASH, header["hash"]) and
                (seen == stamp if stamp else seen > plan["endTime"]), "wrong boundary")


def collect(t, plan, doc, audit):
    boundaries(t, plan, doc)
    t.stage = "credits"
    rows = doc["credits"]
    for c in rows:
        verify_seed(t, c, plan["review"]["day"], audit["transactionReferences"][c["tx"]])
    t.stage = "history"
    if t.chain == 137:
        direct(t, rows[0])
    else:
        credits = [checked(t, c) for c in rows]
        results = run_many(t, credits, t.end, 8, Fraction(1, 1000),
                           incident=True, use_labels=False)
        t.stage = "payments"
        check_allocations(t, [r[0] for r in credits], [list(r) for r in results], 8, incident=True)
        if getattr(t, "graph", None):
            t.graph.complete(results)
