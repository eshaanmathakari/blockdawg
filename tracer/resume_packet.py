"""Append-only checkpoints for reviewed historical Polygon logs and Ethereum graphs."""
import argparse
import gzip
import io
import json
import os
from pathlib import Path
import re
import signal
import sys
import time
import tempfile
from contextlib import redirect_stdout

import packet
import prepare_packet as pp
from acquire_history import INTERVAL, PublicTape, Stop, collect, now
from fetch import encode, number
from graph_checkpoint import Graph, GraphError
from handoff import instant, read_input, sha
from reconcile import LIMIT, parse, require
from reporting import WARNING, write


def save(path, raw):
    # Exclusive creation. Torn or unsealed pairs are never admissible.
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    sync(path.parent)


def sync(folder):
    fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def unpack(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        data = f.read(LIMIT+1)
    require(len(data) <= LIMIT, "oversized attempt")
    return parse(data)


def fingerprint(folder):
    packet.private(folder)
    return sha(encode(pp.index(folder, 5000)))


def journal_pin(root, plan_pin):
    """Check a closed prefix, including the intent for every provider attempt."""
    history, journal = root/"evidence/history", root/"journal"
    pins = pp.index(history, 5000)
    names = {f"{i:05d}.{suffix}" for i in range(1, len(pins)+1)
             for suffix in ("intent", "seal")}
    packet.children(journal, names)
    last = plan_pin
    for i, pin in enumerate(pins, 1):
        key = unpack(read_input(history/f"{i:05d}.gz", LIMIT))["key"]
        intent = encode([last, i, key])
        require(read_input(journal/f"{i:05d}.intent") == intent, "intent mismatch")
        last = sha(intent+pin.encode())
        require(read_input(journal/f"{i:05d}.seal") == last.encode(), "attempt not sealed")
    return last


class Cursor(PublicTape):
    """Reissue requests to the saved stream in exact order before allowing live reads."""

    def __init__(self, root, doc, limit, prior, pins, calls, plan_pin):
        super().__init__(root/"evidence/history", doc, limit)
        self.prior, self.pins = prior, pins
        self.journal = root/"journal"
        self.journal.mkdir()
        self.last_pin = plan_pin
        self.through = None
        self.next_request = None
        self.ceiling = len(pins)+calls
        self.ready = False
        self.stopping = lambda: False
        self.seen = set()
        self.start_live = None
        self.not_before = 0
        self.graph = None
        self.captured_order = {}
        if self.chain == 1:
            for i in range(1, len(pins)+1):
                q = unpack(read_input(prior/f"{i:05d}.gz", LIMIT))["payload"]
                if type(q) is list and q and q[0]["method"] == "eth_getTransactionByHash":
                    self.captured_order.setdefault(q[0]["params"][0], i)

    def ask(self, host, suffix="", payload=None):
        value = super().ask(host, suffix, payload)
        if self.graph:
            try:
                self.graph.observe(host, self.hosts[host]+suffix, payload, value)
            except pp.INVALID as exc:
                raise GraphError("malformed-graph-observation") from exc
        return value

    def intent(self, slot, key):
        self.pending = encode([self.last_pin, slot, key])
        save(self.journal/f"{slot:05d}.intent", self.pending)

    def index(self, row):
        slot = self.reserved
        path = self.path/f"{slot:05d}.gz"
        with path.open("rb") as f:
            os.fsync(f.fileno())
        sync(self.path)
        raw = read_input(path, LIMIT)
        require(encode(unpack(raw)) == encode(row), "attempt changed")
        self.last_pin = sha(self.pending+sha(raw).encode())
        save(self.journal/f"{slot:05d}.seal", self.last_pin.encode())
        super().index(row)

    def reserve(self, host, payload):
        if self.reserved >= self.ceiling:
            raise Stop("retry-interrupted")
        slot = super().reserve(host, payload)
        self.intent(slot, self.key)
        return slot

    def accepted(self, batch):
        self.through = number(batch[-1]["params"][0]["toBlock"])

    def replay(self, host, url, payload, key):
        for retry in range(6):
            slot = self.reserved+1
            require(slot <= len(self.pins), "unfinished retry")
            raw = read_input(self.prior/f"{slot:05d}.gz", LIMIT)
            require(sha(raw) == self.pins[slot-1], "changed history")
            row = unpack(raw)
            require(row["provider"] == host and row["url"] == url and row["key"] == key
                    and encode(row["payload"]) == encode(payload), "request order or filter")
            when = instant(row["at"]).timestamp()
            require(when >= getattr(self, "timestamp", 0), "attempt time order")
            self.timestamp = when
            self.size += len(encode(row))
            require(self.size <= 115_000_000, "capture size")
            self.reserved = slot
            if host == "dRPC":
                self.rpc_units += len(payload) if type(payload) is list else 1
            self.intent(slot, key)
            save(self.path/f"{slot:05d}.gz", raw)
            self.index(row)
            status = row["status"]
            if status in (401, 403):
                raise Stop("provider-refusal")
            require(type(status) is int and 0 <= row.get("retrySeconds", 0) <= 120,
                    "invalid status or backoff")
            if status == 200:
                if "retrySeconds" in row:
                    self.not_before = max(self.not_before, when+row["retrySeconds"]+60)
                require("error" not in row and row.get("value") is not None
                        and re.fullmatch("[0-9a-f]{64}", row["sha256"]), "incomplete record")
                return row["value"]
            require("value" not in row and (status == 429 or 500 <= status < 600 or
                    status == 0 and row.get("error") == "transport"), "non-retryable response")
        raise Stop("retry-limit")

    def read(self, host, url, payload, key):
        if self.reserved < len(self.pins):
            # On a held Ethereum run the diagnostic cursor identifies the
            # attempted request, just as it does after a fresh read.
            if self.graph:
                self.next_request = key
            val = self.replay(host, url, payload, key)
        else:
            # No live access until the entire old prefix, cursor and stage agree.
            self.next_request = key
            if not self.ready or self.reserved >= self.ceiling or self.stopping():
                raise Stop("paused")
            if self.start_live is None:
                self.start_live = time.monotonic()
                self.last.update(dict.fromkeys(INTERVAL, self.start_live))
                if self.not_before > time.time():
                    time.sleep(max(0, self.not_before-time.time()))
            self.key = key
            val = super().read(host, url, payload, key)
        if host == "dRPC" and isinstance(payload, list) and payload[0]["method"] == "eth_getLogs":
            require(type(val) is list and len(val) == len(payload), "missing page")
            for logs in val:
                require(type(logs) is list and len(logs) < 10000, "truncated page")
                for event in logs:
                    identity = event["transactionHash"], number(event["logIndex"])
                    require(identity not in self.seen, "duplicate transfer")
                    self.seen.add(identity)
        return val


def progress(t):
    data = dict(stage=t.stage, nextRequest=t.next_request, attempts=t.calls, journalPin=t.last_pin)
    if t.graph:
        data.update(graph=t.graph.view(), providers=t.counts, rpcMethods=t.rpc_units,
                    budgetRemaining=t.budget-t.calls)
    else:
        data["senderPagesThrough"] = t.through
    return data


def consume(t, plan, doc, audit):
    try:
        if t.chain == 1:
            t.graph = Graph(t)
        with redirect_stdout(io.StringIO()):
            collect(t, plan, doc, audit)
        t.next_request = None
        return None
    except (Stop, GraphError) as exc:
        return str(exc)
    except pp.INVALID:
        return "invalid-evidence"


def append_saved(source, out, pin, longer, longer_pin):
    """Rebuild an old paused Ethereum cursor before accepting a longer archive offline."""
    packet.private(longer)
    require(not out.is_relative_to(longer) and longer_pin, "need independent longer pin")
    raw = read_input(source/"state.json", 4_000_000)
    require(sha(raw) == pin, "checkpoint pin")
    state = parse(raw)
    require(state["version"] == "ethereum-checkpoint/1" and state["status"] == "paused",
            "only paused Ethereum checkpoints accept an archived continuation")
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        check = run(source, Path(work)/"verify", pin, resume=True)
        require(check["checkpointPin"] == pin, "old cursor changed")
    pins = pp.index(longer, 5000)
    n = state["cursor"]["attempts"]
    require(len(pins) > n and sha(encode(pins)) == longer_pin
            and sha(encode(pins[:n])) == state["historyPin"], "not an exact extension")
    first = unpack(read_input(longer/f"{n+1:05d}.gz", LIMIT))
    require(first["key"] == state["cursor"]["nextRequest"], "wrong continuation")
    return run(source/"evidence/source", out, state["planPin"], prior=longer, history_pin=longer_pin)


def run(source, out, pin, calls=0, *, prior=None, history_pin=None, resume=False, stopping=None):
    source, out = source.absolute(), out.absolute()
    packet.private(source)
    packet.private(out.parent)
    require(type(calls) is int and 0 <= calls <= 5000 and not out.exists()
            and not out.is_symlink() and not out.is_relative_to(source)
            and out.name != ".git", "use a fresh private destination")
    old = None
    if resume:
        if prior is not None:
            require(calls == 0, "archived continuation is offline only")
            return append_saved(source, out, pin, prior.absolute(), history_pin)
        require(history_pin is None, "mixed checkpoint inputs")
        raw = read_input(source/"state.json", 4_000_000)
        require(sha(raw) == pin, "checkpoint pin")
        old = parse(raw)
        completed = old["capturePin"] is not None
        require(old["version"] in ("polygon-checkpoint/1", "ethereum-checkpoint/1") and
                (old["status"] == "paused" and not completed or
                 completed and old["status"] in ("held", "reconciled")), "held checkpoint")
        require(not completed or old["status"] == "reconciled" or calls == 0,
                "held reports are replay only")
        packet.children(source, {"journal", "state.json", "evidence"} |
                        ({"checked"} if completed else set()))
        require(old["outputs"] == (packet.inventory(source/"checked") if (source/"checked").exists()
                else None), "changed outputs")
        pin, history_pin = old["planPin"], old["historyPin"]
        require(re.fullmatch("[a-f0-9]{64}", pin), "plan pin")
        prior = source/"evidence/history"
        packet.children(source/"evidence", {"source","history"} |
                        ({"capture.json"} if completed else set()))
        if completed:
            require(sha(read_input(source/"evidence/capture.json")) == old["capturePin"], "capture pin")
        require(journal_pin(source, pin) == old["cursor"]["journalPin"], "journal mismatch")
        source = source/"evidence/source"
    require((prior is None) == (history_pin is None), "missing history or pin")
    require(resume or prior is None or calls == 0, "import history offline first")
    if prior is not None:
        prior = prior.absolute()
        packet.private(prior)
        require(not out.is_relative_to(prior), "output under history")
    if old:
        approved = parse(read_input(source/"plan.json"))["review"]
        for name, field in (("links.json", "corpusSHA256"), ("feed.gz", "feedSHA256")):
            require(sha(read_input(source/name, 8_000_000)) == approved[field], "source changed")
    plan, doc, audit, available = pp.authorize(source, pin)
    require(available and doc["chainId"] in (1, 137), "requires eligible historical plan")
    version = "ethereum-checkpoint/1" if doc["chainId"] == 1 else "polygon-checkpoint/1"
    if old:
        require(old["version"] == version, "wrong checkpoint profile")
        require(old["chainId"] == doc["chainId"] and old["startBlock"] == plan["startBlock"]
                and old["cutoff"] == doc["cutoff"] and old["asset"] == doc["credits"][0]["asset"]
                and old["sender"] == doc["credits"][0]["recipient"]
                and type(old["uncertainAttempts"]) is int and old["uncertainAttempts"] in (0, 1),
                "checkpoint scope changed")
    reserve = old["uncertainAttempts"] if old else int(prior is not None)
    limit = plan["maxAttempts"]-reserve
    pins = pp.index(prior, limit) if prior is not None else []
    require(prior is None or ((pins or resume) and sha(encode(pins)) == history_pin), "history pin")
    out.mkdir(mode=0o700)
    bundle = out/"evidence"
    bundle.mkdir()
    plan, doc, audit, _ = pp.copy_inputs(source, bundle/"source", pin)
    t = Cursor(out, doc, limit, prior, pins, calls, pin)
    if stopping is not None:
        t.stopping = stopping
    started = now()
    reason = consume(t, plan, doc, audit)
    require(t.calls == len(pins), "unused, duplicate or conflicting history")
    if old:
        require(progress(t) == old["cursor"] and reason == (None if completed else old["reason"]),
                "cursor disagreement")
    if reason == "paused" and calls:
        # Re-enter the deterministic collector with validated successful responses cached.
        t.ready, t.reason, t.stage = True, None, "boundary"
        reason = consume(t, plan, doc, audit)
    if reason == "paused" and t.calls >= limit:
        reason = "attempt-budget"
    elapsed = int((time.monotonic()-t.start_live)*1000) if t.start_live is not None else 0
    records = pp.index(t.path, limit)
    require(records[:len(pins)] == pins and journal_pin(out, pin) == t.last_pin, "history changed")
    status = "paused" if reason == "paused" else "held"
    cap = outputs = None
    offline = 0
    if reason is None:
        meta = dict(version="historical-capture/1", notice=WARNING, planPin=pin, chainId=doc["chainId"],
                    started=started if elapsed else None, finished=now() if elapsed else None,
                    stage=t.stage, hold=None, byProvider=t.counts,
                    rpcMethods=t.rpc_units, elapsedMs=elapsed, records=records)
        if old and completed:
            meta = parse(read_input(source.parent/"capture.json"))
            require(meta["records"] == records, "capture mismatch")
        write(bundle/"capture.json", meta)
        cap = sha(read_input(bundle/"capture.json"))
        summary, offline = pp.run(bundle, out/"checked", cap, False)
        status, reason = summary["status"], summary["reason"]
        outputs = packet.inventory(out/"checked")
        if old and completed:
            require(outputs == old["outputs"] and status == old["status"] and reason == old["reason"],
                    "replay changed")
    state = dict(version=version, notice=WARNING, planPin=pin, chainId=doc["chainId"],
                 startBlock=t.start, cutoff=t.end, asset=doc["credits"][0]["asset"],
                 sender=doc["credits"][0]["recipient"], uncertainAttempts=reserve,
                 historyPin=sha(encode(records)), cursor=progress(t), outputs=outputs,
                 capturePin=cap, status=status, reason=reason)
    if old and completed:
        require(state == old, "changed completed checkpoint")
    save(out/"state.json", encode(state))
    sync(out.parent)
    return dict(status=status, reason=reason, cursor=progress(t), checkpointPin=sha(encode(state)),
                reused=len(pins), fresh=t.calls-len(pins), acquisitionMs=elapsed, offlineMs=offline)


def recover(root, out, plan_pin, history_pin):
    """Inspect an interrupted generation offline. Never retry an uncertain request."""
    root = root.absolute()
    packet.private(root)
    packet.children(root, {"evidence", "journal"})
    packet.children(root/"evidence", {"source", "history"})
    require(not out.absolute().is_relative_to(root), "separate output required")
    journal_pin(root, plan_pin)
    return run(root/"evidence/source", out, plan_pin,
               prior=root/"evidence/history", history_pin=history_pin)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--start", type=Path)
    p.add_argument("--resume", type=Path)
    p.add_argument("--recover", type=Path)
    p.add_argument("--history", type=Path)
    p.add_argument("--history-pin")
    p.add_argument("--pin", required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--calls", type=int, default=0)
    a = p.parse_args()
    try:
        require(sum(bool(x) for x in (a.start, a.resume, a.recover)) == 1, "choose one mode")
        if a.recover:
            require(a.calls == 0 and not a.history and a.history_pin, "offline inspection required")
            result = recover(a.recover, a.out, a.pin, a.history_pin)
        else:
            if a.history:
                require(not (a.history.absolute().parent.parent/"journal").exists(),
                        "use recover for interrupted checkpoints")
            # Finish the active logical read (including bounded provider retries)
            # before pausing. No receipt or refusal is lost to a normal stop.
            stop = False

            def pause(_signum, _frame):
                nonlocal stop
                stop = True

            handlers = {}
            try:
                if a.calls:
                    for sig in (signal.SIGINT, signal.SIGTERM):
                        handlers[sig] = signal.signal(sig, pause)
                result = run(a.start or a.resume, a.out, a.pin, a.calls, prior=a.history,
                             history_pin=a.history_pin, resume=bool(a.resume), stopping=lambda: stop)
            finally:
                for sig, handler in handlers.items():
                    signal.signal(sig, handler)
    except pp.INVALID + (OSError,):
        print("Held: invalid or conflicting checkpoint, plan, history or destination.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return {"reconciled": 0, "paused": 3, "held": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
