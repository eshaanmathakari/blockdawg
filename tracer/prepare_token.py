"""One approved historical BNB token credit. Citations are never fetched."""
from collections import Counter
from datetime import date
from pathlib import Path
import re
import tempfile
import time

import bnb_token
import packet
from acquire_history import PublicTape, Stop, HASH, ADDRESS, clean_result, now, rpc_allowed
from anchor import qty, require
from fetch import Tape, Missing, digest, encode
from handoff import capture, exact, instant, read_input, sha
from networks import NETWORKS, hosts
from reconcile import parse
from reporting import WARNING, write


def approve(raw, pin):
    require(sha(raw) == pin, "plan pin")
    p = parse(raw)
    return validate_plan(p)


def validate_plan(p, *, ethereum=False):
    require(type(p) is dict, "plan object")
    extended = not ethereum and p.get("version") == "bnb-token-review/2"
    if extended:
        stops = p.get("observeOnly")
        require(type(stops) is list and len(stops) <= 64 and
                all(re.fullmatch(ADDRESS, w) for w in stops) and
                stops == sorted(set(stops)), "invalid stops")
    extra = " traceBudget" if ethereum else (" observeOnly" if extended else "")
    exact(p, "version incident source publishedDay reviewedAt chainId tx block blockHash index "
          "logIndex asset sender recipient raw through throughHash maxAttempts"+extra, "review fields")
    if ethereum:
        require(p["version"] == "ethereum-token-review/1" and p["chainId"] == 1
                and type(p["traceBudget"]) is int and 1 <= p["traceBudget"] < p["maxAttempts"], "trace budget")
    else:
        require((extended or p["version"] == "bnb-token-review/1") and p["chainId"] == 56, "BNB review")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,95}", p["incident"])
            and len(p["source"]) <= 512
            and re.fullmatch(r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}/[A-Za-z0-9/_-]+", p["source"])
            and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", p["publishedDay"])
            and date.fromisoformat(p["publishedDay"]) <= instant(p["reviewedAt"]).date(),
            "review scope")
    for field, pattern in (("tx", HASH), ("blockHash", HASH), ("throughHash", HASH),
                           ("sender", ADDRESS), ("recipient", ADDRESS), ("asset", ADDRESS)):
        require(re.fullmatch(pattern, p[field]) and
                (int(p[field], 16) or (ethereum and field == "sender")), "invalid identifier")
    require(all(type(p[k]) is int and 0 <= p[k] < 2**63
                for k in ("block", "through", "index", "logIndex", "maxAttempts"))
            and 0 < p["block"] <= p["through"] <= p["block"]+100000
            and 1 <= p["maxAttempts"] <= 500 and p["sender"] != p["recipient"]
            and re.fullmatch("[1-9][0-9]{0,77}", p["raw"]) and int(p["raw"]) < 2**256, "credit")
    return p


class Reads(PublicTape):
    def permit(self, host, suffix, payload):
        if host == "SQD":
            return super().permit(host, suffix, payload)
        if suffix:
            return False
        if host == "dRPC":
            return payload["method"] in ("eth_chainId", "eth_blockNumber") and not payload["params"]
        items = payload if type(payload) is list else [payload]
        return (host == "BSC" and 1 <= len(items) <= 3 and
                all(q["method"] in ("eth_chainId", "eth_getTransactionReceipt",
                                    "eth_getTransactionByHash", "eth_getBlockByNumber")
                    and rpc_allowed(q, self.start, self.end-1) for q in items))

    @staticmethod
    def decode(host, payload, body):
        return clean_result("dRPC" if host == "BSC" else host, payload, body)


class Replay(Tape):
    """Consume only the regenerated request sequence. Never use live Tape.ask."""

    def __init__(self, folder, pins, budget):
        self.net, self.hosts, self.chain = NETWORKS[56], hosts(56), 56
        self.pins, self.path, self.budget = pins, folder, budget
        self.calls, self.counts, self.cache, self.size = 0, Counter(), {}, 0

    def ask(self, host, suffix="", payload=None):
        key = digest(encode([self.hosts[host]+suffix, payload]))
        if key in self.cache:
            return self.cache[key]
        for retry in range(6):
            if self.calls == self.budget:
                raise Stop("attempt-budget")
            if self.calls >= len(self.pins):
                raise Stop("missing-response")
            raw = read_input(self.path/f"{self.calls+1:05d}.gz", 32_000_000)
            require(sha(raw) == self.pins[self.calls], "record pin")
            row = capture(raw)
            self.size += len(encode(row))
            require(self.size <= 116_000_000 and row["key"] == key and row["provider"] == host
                    and row["url"] == self.hosts[host]+suffix and encode(row["payload"]) == encode(payload),
                    "unexpected request")
            self.calls += 1
            self.counts[host] += 1
            status = row["status"]
            if status in (401, 403):
                raise Stop("provider-refusal")
            error = row.get("error")
            if error and error != "transport":
                require(error in {"rpc-missing-or-unsupported", "invalid-provider-record",
                                  "invalid-retry-interval", "response-limit", "capture-limit"},
                        "unsupported failure")
                raise Stop(error)
            if status == 200 and not error:
                require("value" in row, "missing projection")
                self.cache[key] = row["value"]
                return row["value"]
            require("value" not in row, "value on failed request")
            if status not in (0, 429) and status < 500 and not error:
                raise Stop("http-unavailable")
            if retry == 5 or row.get("retrySeconds", 0) > 120:
                raise Stop("retry-limit")


class Review(Tape):
    def __init__(self, records, start):
        self.records = records
        self.net, self.chain, self.cache = records.net, 56, {}
        self.as_of = instant(start).timestamp()
        self.stage, self.operation, self.checked = "boundary", None, 0
        self.cursor = None

    def cached(self, *args):
        # A fresh profile has no extra general RPC seed lookups.
        return False

    def ask(self, host, suffix="", payload=None):
        self.operation = (host+" "+(payload["method"] if host != "SQD" and type(payload) is dict
                          else "payment-batch" if host == "BSC" else "stream" if suffix else "datasets"))
        value = self.records.ask(host, suffix, payload)
        if host == "SQD" and suffix:
            n = payload["fromBlock"]
            require(value, "empty page")
            for row in value:
                pos = qty(row["header"]["number"])
                require(n <= pos <= payload["toBlock"], "invalid page")
                n = pos+1
            self.cursor = n-1
        self.calls, self.budget, self.counts = self.records.calls, self.records.budget, self.records.counts
        return value


def evaluate(p, tape, started):
    t = Review(tape, started)
    report = reason = None
    try:
        report = bnb_token.review(t, p["tx"], p["recipient"], p["asset"], p["through"], approved=p)
        if "observeOnly" in p:
            import token_onward
            report["continuation"] = token_onward.review(t, p, report)
            report["callAccounting"].update(total=tape.calls, byProvider=tape.counts)
    except Stop as exc:
        reason = str(exc)
    except (ValueError, LookupError, TypeError, AttributeError, ArithmeticError, Missing) as exc:
        # Never render malformed provider data or Python parser details.
        known = {"recipient scope", "recipient credit mismatch", "ambiguous transaction",
                 "ambiguous token log", "unexpected account", "capacity", "chain or depth mismatch", "cutoff mismatch", "seed position mismatch",
                 "seed log mismatch", "seed transfer mismatch", "publication predates credit",
                 "ambiguous seed", "selected asset or recipient missing",
                 "indexed credit mismatch", "incomplete interval", "empty page",
                 "invalid page", "payment position mismatch", "payment log disagreement",
                 "receipt, position or header mismatch", "boundary mismatch", "duplicate transfer"}
        reason = str(exc) if str(exc) in known else "invalid-or-missing-"+t.stage
    return report if reason is None else None, dict(stage=t.stage, operation=t.operation, reason=reason,
                        indexedThrough=t.cursor, checkedDebitTransactions=t.checked)


def acquire(bundle, raw, p, pin):
    bundle.mkdir(mode=0o700)
    (bundle/"plan.json").write_bytes(raw)
    log = Reads(bundle/"history", dict(chainId=56, credits=[dict(block=p["block"])],
                                      cutoff=p["through"]), p["maxAttempts"])
    start, clock = now(), time.monotonic()
    _, outcome = evaluate(p, log, start)
    meta = dict(version="bnb-token-capture/1", planPin=pin, started=start, finished=now(),
                elapsedMs=int(1000*(time.monotonic()-clock)), outcome=outcome, byProvider=log.counts,
                records=[sha(read_input(f, 32_000_000)) for f in sorted(log.path.iterdir())])
    write(bundle/"capture.json", meta)
    return sha(read_input(bundle/"capture.json"))


def process(bundle, pin, result):
    packet.children(bundle, {"plan.json", "capture.json", "history"})
    raw = read_input(bundle/"capture.json")
    require(sha(raw) == pin, "capture pin")
    meta = parse(raw)
    exact(meta, "version planPin started finished elapsedMs outcome byProvider records", "capture fields")
    p = approve(read_input(bundle/"plan.json"), meta["planPin"])
    pins = meta["records"]
    require(meta["version"] == "bnb-token-capture/1" and type(pins) is list and
            1 <= len(pins) <= p["maxAttempts"] and
            instant(p["reviewedAt"]) <= instant(meta["started"]) <= instant(meta["finished"])
            and type(meta["elapsedMs"]) is int and meta["elapsedMs"] >= 0, "capture bounds")
    folder = bundle/"history"
    packet.children(folder, {f"{i+1:05d}.gz" for i in range(len(pins))})
    tape = Replay(folder, pins, p["maxAttempts"])
    report, status = evaluate(p, tape, meta["started"])
    require(tape.calls == len(pins) and status == meta["outcome"]
            and dict(tape.counts) == meta["byProvider"], "unreproducible capture")
    summary = dict(version="bnb-token-prepared/1", notice=WARNING, status="partial" if report else "held",
                   planPin=meta["planPin"], capturePin=pin, attempts=tape.calls, byProvider=tape.counts,
                   acquisitionMs=meta["elapsedMs"], reviewedSeed=p, terminalShare=None, **status)
    if report:
        bnb_token.export(result, report)
        if "continuation" in report:
            import token_onward
            c = report["continuation"]
            summary["continuation"] = {k: v for k, v in c.items() if k not in ("branches", "method")}
            with (result/"report.md").open("a") as f:
                f.write(token_onward.markdown(c))
        summary["payments"] = report["directToken"]["positiveDebits"]
        summary["allocatedRaw"] = report["directToken"]["allocatedRaw"]
        summary["reportSHA256"] = sha(read_input(result/"report.json", 40_000_000))
    write(result/"summary.json", summary)
    return summary


def run(root, out, pin, online):
    root, out = root.absolute(), out.absolute()
    packet.private(root)
    packet.private(out.parent)
    require(not out.exists() and not out.is_symlink() and out.name != ".git"
            and not out.is_relative_to(root), "fresh private output")
    bundle = root
    if online:
        packet.children(root, {"plan.json"})
        raw = read_input(root/"plan.json")
        p = approve(raw, pin)
        out.mkdir(mode=0o700)
        bundle = out/"evidence"
        pin = acquire(bundle, raw, p, pin)
    start = time.monotonic()
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp)/"review"
        stage.mkdir(mode=0o700)
        summary = process(bundle, pin, stage)
        if not online:
            out.mkdir(mode=0o700)
        stage.rename(out/"review")
    return dict({k: v for k, v in summary.items() if k != "reviewedSeed"},
                offlineMs=int(1000*(time.monotonic()-start)),
                newAttempts=summary["attempts"] if online else 0)
