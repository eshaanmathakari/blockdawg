"""Sealed initial Ethereum token history, replayed in exact request order."""
from contextlib import contextmanager
import re
import signal
import threading
import time

from acquire_history import Stop
from fetch import encode
from graph_checkpoint import GraphError, check, unique
from handoff import instant, read_input, sha
import packet
import prepare_packet as pp
from prepare_token import validate_plan
from reconcile import parse, require
from reporting import WARNING, write
from resume_packet import Cursor, journal_pin, save, sync


@contextmanager
def interrupt(tape):
    """Finish the current request group before sealing. Never resend an in-flight call."""
    handlers = {}

    def pause(*_):
        tape.interrupted = True

    try:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                handlers[sig] = signal.signal(sig, pause)
        yield
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def load_checkpoint(source, pin):
    packet.children(source, {"journal", "checkpoint.json", "evidence"})
    packet.children(source/"evidence", {"history", "plan.json"})
    raw = read_input(source/"checkpoint.json")
    require(sha(raw) == pin, "checkpoint pin")
    state = parse(raw)
    plan = read_input(source/"evidence/plan.json", 16384)
    require(sha(plan) == state["planPin"], "plan changed")
    doc = validate_plan(parse(plan), ethereum=True)
    require(instant(doc["reviewedAt"]).timestamp() <= time.time(), "future review")
    pins = pp.index(source/"evidence/history", doc["traceBudget"])
    require(len(pins) <= doc["traceBudget"] and state["attempts"] == len(pins)
            and journal_pin(source, state["planPin"]) == state["journalPin"], "unsealed prefix")
    return doc, plan, pins, state


class TokenCursor(Cursor):
    serial_history = True

    def __init__(self, root, doc, pin, source, pins, state, allowance):
        scope = dict(chainId=1, credits=[doc], cutoff=doc["through"])
        super().__init__(root, scope, doc["traceBudget"], source/"evidence/history", pins, 0, pin)
        self.ceiling = self.budget
        self.pin = pin
        self.expected = state
        self.allowance = allowance
        self.requests = 0
        self.interrupted = False
        self.blocks = {self.start: doc["blockHash"], self.end: doc["throughHash"]}
        self.streams = {}
        self.events = {}
        self.heights = {}
        self.pending_key = None

    def checkpoint(self, key):
        return dict(version="token-history/1", chainId=1, planPin=self.pin, journalPin=self.last_pin,
                    through=self.end, attempts=self.calls, nextRequest=key, streams=self.streams,
                    order="serial-2-hop-0.001-v1")

    def read(self, host, url, payload, key):
        if self.reserved == len(self.pins) and self.start_live is None:
            if self.expected is not None:
                # No provider access on drift, even when every sealed file is readable.
                check(encode(self.checkpoint(key)) == encode(self.expected), "checkpoint mismatch")
                self.expected = None
            self.ready = True
        if self.reserved >= len(self.pins):
            if self.reserved >= self.budget:
                raise Stop("attempt-budget")
            if self.interrupted or self.requests >= self.allowance:
                self.pending_key = key
                raise Stop("paused")
            self.requests += 1
        value = super().read(host, url, payload, key)
        if host == "SQD" and payload:
            check(isinstance(value, list) and value, "empty page")
            group = sha(encode(payload["transactions"]))
            last = self.streams.get(group, self.start-1)
            check(payload["fromBlock"] == last+1 and payload["toBlock"] == self.end, "page range")
            for block in value:
                header = block["header"]
                n = header["number"]
                check(type(n) is int and last < n <= self.end, "out of order")
                check(re.fullmatch("0x[0-9a-f]{64}", header["hash"]), "bad block hash")
                unique(self.blocks, n, header["hash"])
                unique(self.heights, header["hash"], n)
                indices = {}
                for tx in block.get("transactions", []):
                    index = tx["transactionIndex"]
                    check(index not in indices, "duplicate transaction")
                    indices[index] = tx["hash"]
                    unique(self.events, (n, "tx", index), sha(encode(tx)))
                seen = set()
                for log in block.get("logs", []):
                    loc = log["logIndex"]
                    check(loc not in seen and indices[log["transactionIndex"]] == log["transactionHash"],
                          "duplicate or misplaced log")
                    seen.add(loc)
                    unique(self.events, (n, "log", loc), sha(encode(log)))
                last = n
            self.streams[group] = last
        if host == "Routescan":
            check(type(value) is list and len(value) <= 10000, "index page")
        return value


def acquire(a, source, out, plan, pin, trace, resume):
    root = out/"checkpoint"
    root.mkdir()
    folder = root/"evidence"
    folder.mkdir()
    raw, pins, state = resume or (read_input(source/"plan.json", 16384), [], None)
    require(sha(raw) == pin, "changed plan")
    save(folder/"plan.json", raw)
    limit = plan["traceBudget"]
    allowance = 0 if a.replay else a.history_requests or limit
    t = TokenCursor(root, plan, pin, source, pins, state, allowance)
    hold = None
    with interrupt(t):
        try:
            trace(t, plan)
            if t.expected is not None:
                check(t.calls == len(pins) and encode(t.checkpoint(None)) == encode(t.expected),
                      "unexpected end of prefix")
                t.expected = None
            if t.interrupted or a.replay:
                hold = "paused"
        except Stop as exc:
            hold = str(exc) if str(exc) in ("provider-refusal", "attempt-budget", "paused") else "trace-unavailable"
        except GraphError:
            hold = "history-conflict"
        except pp.INVALID:
            hold = "seed-or-history-unverified"
    require(t.expected is None, "checkpoint did not reproduce")
    require(journal_pin(root, pin) == t.last_pin, "journal mismatch")
    elapsed = int(1000*(time.monotonic()-t.start_live)) if t.start_live is not None else 0
    fresh = t.calls-len(pins)
    if hold == "paused":
        data = encode(t.checkpoint(t.pending_key))
        save(root/"checkpoint.json", data)
        sync(out)
        info = dict(version="token-history-result/1", notice=WARNING, status="held",
                    reason="history-checkpoint", checkpointPin=sha(data), traceAttempts=t.calls,
                    supportAttempts=0, terminalShare=None, through=t.end, streams=t.streams)
        write(out/"status.json", info)
        return None, None, elapsed, fresh, info
    require(not a.replay, "incomplete checkpoint replay")
    # Only a finished attempt sequence can enter the existing capture format.
    return folder.rename(out/"capture"), hold, elapsed, fresh, None
