"""Paced keyless historical reads and an optional private request cache."""
from __future__ import annotations

from collections import Counter
from email.utils import parsedate_to_datetime
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from urllib import error, parse, request

try:
    from . import ronin_capture as rc
except ImportError:  # script entry point
    import ronin_capture as rc


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def retry_seconds(header, attempt):
    delay = 2 ** attempt
    if header:
        try:
            return max(delay, int(header))
        except ValueError:
            try:
                return max(delay, int(parsedate_to_datetime(header).timestamp()) + 1 - int(time.time()))
            except (ValueError, TypeError, OverflowError):
                pass
    return delay


class Gate:
    """Share start times, Retry-After and refusals across all workers of a provider."""

    def __init__(self, interval_ms, limit=9500):
        if not 0 <= limit <= 9500:
            raise ValueError("request budget must be 0–9500")
        self.limit = limit
        self.failures = 0
        self.lock = threading.Lock()
        self.interval = interval_ms * 1_000_000
        self.after = 0
        self.refusal = None
        self.calls = 0

    def enter(self):
        while True:
            with self.lock:
                if self.refusal:
                    return self.refusal
                if self.calls >= self.limit:
                    return "local request ceiling"
                now = time.monotonic_ns()
                remaining = self.after - now
                if remaining <= 0:
                    self.after = now + self.interval
                    self.calls += 1
                    return None
            time.sleep(remaining / 1_000_000_000)

    def outcome(self, *, failed=False, refusal=None):
        """Do not keep hitting an unavailable provider across independent accounts."""
        with self.lock:
            self.failures = self.failures + 1 if failed else 0
            if not self.refusal:
                if refusal:
                    self.refusal = refusal
                elif self.failures >= 5:
                    self.refusal = "five consecutive provider failures"

    def pause(self, seconds):
        with self.lock:
            self.after = max(self.after, time.monotonic_ns() + seconds * 1_000_000_000)


class Readers:
    def __init__(self, cache=None, timeout=40, retries=3, *, offline=False, reuse_through=None,
                 offline_index=False, index_budget=9500):
        self.offline = offline
        self.offline_index = offline_index
        self.reuse_through = reuse_through
        self.cache = Path(cache) if cache else None
        if self.cache:
            self.cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.timeout = timeout
        self.retries = retries
        self.gates = {"Routescan": Gate(515, index_budget), "dRPC": Gate(180)}
        self.hits = Counter()
        self.cached_failures = Counter()
        self.lock = threading.Lock()

    def _obtain(self, provider, url, payload, *, cached_only=False, supplied=None):
        key = hashlib.sha256(rc.canonical_json([url, payload])).hexdigest()
        path = self.cache / (key + ".json.gz") if self.cache else None
        frozen = self.offline or (self.offline_index and provider == "Routescan")
        if path and path.exists():
            with gzip.open(path, "rb") as src:
                rec = json.load(src)
            if (rec["key"] != key or rec.get("provider", provider) != provider
                    or rec["digest"] != rc.sha256_hex(rec["data"])):
                raise ValueError("damaged arena cache entry")
            # Replay an interruption as that same gap. Live resumes can
            # repair a transient failure, but never reuse it as empty data.
            if rec["data"][1] == "complete" or frozen:
                with self.lock:
                    self.hits[provider] += 1
                    if rec["data"][1] != "complete":
                        self.cached_failures[provider] += 1
                return tuple(rec["data"])
        if cached_only or frozen:
            return None, "error", "checkpoint miss"
        value, status, note = supplied if supplied is not None else self._read(provider, url, payload)
        result = (value, status, note)
        if path:
            data = dict(provider=provider, key=key, digest=rc.sha256_hex(result), data=result)
            with tempfile.NamedTemporaryFile(dir=self.cache, delete=False) as tmp:
                tmp.write(gzip.compress(rc.canonical_json(data), mtime=0))
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        return result

    def _read(self, provider, url, payload):
        gate = self.gates[provider]
        req = request.Request(url, None if payload is None else rc.canonical_json(payload),
                              {"Content-Type": "application/json", "User-Agent": "BlockDawg-arena/1"})
        for attempt in range(self.retries + 1):
            blocked = gate.enter()
            if blocked:
                return None, "unserved_archive_limit", blocked
            header = None
            try:
                with request.build_opener(_NoRedirect).open(req, timeout=self.timeout) as resp:
                    data = json.load(resp)
                if not isinstance(data, dict):
                    gate.outcome(failed=True)
                    return None, "error", "invalid response"
                result = data.get("result")
                if payload is None:
                    msg = str(data.get("message", ""))
                    if isinstance(result, list) and str(data.get("status")) == "1":
                        gate.outcome()
                        return result, "complete", ""
                    if result in ([], "No transactions found", "No records found") and (
                            "no transactions" in msg.lower() or "no records" in msg.lower()):
                        gate.outcome()
                        return [], "complete", ""
                    note = (msg + " " + str(result))[:160]
                else:
                    if data.get("id") == 1 and not data.get("error") and result is not None:
                        gate.outcome()
                        return result, "complete", ""
                    note = str(data.get("error") or "missing RPC result")[:160]
                status = rc._classify_http_status(0, note)
                if any(term in note.lower() for term in ("access denied", "forbidden", "unauthorized")):
                    gate.outcome(refusal="provider refused request")
                    return None, "unserved_archive_limit", gate.refusal
                if status != "rate_limited":
                    gate.outcome(failed=status == "error")
                    return None, status, note
            except error.HTTPError as exc:
                status = rc._classify_http_status(exc.code)
                note = f"HTTP {exc.code}"
                header = exc.headers.get("Retry-After") if exc.headers else None
                exc.close()
                if exc.code in (401, 403):
                    gate.outcome(refusal=note)
                if exc.code != 429 and exc.code < 500:
                    gate.outcome(failed=True)
                    return None, status, note
            except (OSError, ValueError, http.client.HTTPException) as exc:
                status, note = "error", type(exc).__name__
            gate.outcome(failed=True)
            delay = retry_seconds(header, attempt)
            if delay > 120:
                gate.outcome(refusal="provider cooldown exceeds capture wait")
                return None, status, gate.refusal
            gate.pause(delay)
        if status == "rate_limited":
            gate.outcome(refusal="rate limit persisted after retries")
        return None, status, note

    def index(self, action, address, start, end, page, offset):
        if action not in ("txlist", "txlistinternal", "tokentx"):
            raise ValueError("unsupported history method")
        def url(last):
            query = parse.urlencode(dict(module="account", action=action, address=address,
                                         startblock=start, endblock=last, page=page, offset=offset, sort="asc"))
            return rc.ROUTESCAN_ETH_API + "?" + query

        if self.reuse_through and self.reuse_through > end and page == 1:
            old, status, _ = self._obtain("Routescan", url(self.reuse_through), None, cached_only=True)
            if status == "complete" and len(old) < offset:
                heights = [int(str(row["blockNumber"]), 0) for row in old]
                if all(start <= h <= self.reuse_through for h in heights):
                    return ([row for row, h in zip(old, heights) if h <= end],
                            "complete", f"filtered complete checkpoint through {self.reuse_through}")
        rows, status, note = self._obtain("Routescan", url(end), None)
        if status == "complete" and len(rows) >= offset:
            return rows, "truncated", "page at offset limit"
        return rows or [], status, note

    def rpc(self, method, params):
        if method not in ("eth_chainId", "eth_getTransactionByHash", "eth_getCode",
                          "eth_getTransactionReceipt", "trace_transaction"):
            raise ValueError("unsupported RPC method")
        return self._obtain("dRPC", rc.DRPC_ETH_RPC, dict(jsonrpc="2.0", id=1, method=method, params=params))
