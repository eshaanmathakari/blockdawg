"""Explicit historical Ethereum external-payment review. No SQD history or labels."""
import argparse
from fractions import Fraction
from pathlib import Path
import re
import time
from urllib.parse import urlencode

from acquire_history import clean_result, Stop
from anchor import resolve_path, validate
from discover import run_many
from fetch import Tape, Missing, number, digest, encode
from normalize import index_rows, rpc_rows, address
from packet import private
from reconcile import require
from reporting import make, write, markdown, WARNING
from resume_packet import fingerprint


LIMITS = ("Routescan account history and dRPC receipts. No SQD history or service labels. "
          "External nonce coverage does not certify internal or token history. "
          "Only ETH outer payments are allocated. No conclusion about later custody.")


def batch(methods):
    return [dict(jsonrpc="2.0", id=i, method=m, params=params)
            for i, (m, params) in enumerate(methods, 1)]


def same(a, b, fields):
    return all(a[k] == b[k] for k in fields)


def check_nonce(rows, state):
    left, right = state["nonceStart"], state["nonceEnd"]
    require(state["code"] is False and state["priorWei"] is not None and
            None not in (left, right) and right >= left, "missing wallet state")
    require(len({(number(r["blockNumber"]), number(r["transactionIndex"])) for r in rows}) == len(rows),
            "duplicate external position")
    require(len(rows) == right-left and all(number(r["nonce"]) == left+i for i, r in enumerate(rows)),
            "outgoing nonce gap or ordering mismatch")


def check_payment(row, tx, receipt, header):
    outer, *logs = rpc_rows(tx, receipt, [])
    indexed, = index_rows([row], "txlist")
    require(same(indexed, outer, ("tx", "block", "index", "from", "to", "raw", "ok", "fee")),
            "payment position, value, status or fee disagreement")
    require(header["hash"] == tx["blockHash"] and number(header["number"]) == outer["block"],
            "payment block disagreement")
    require(outer["fee"] > 0 and number(receipt["status"]) in (0, 1) and
            number(receipt["gasUsed"]) == number(row["gasUsed"]) and
            number(receipt["effectiveGasPrice"]) == number(row["gasPrice"]), "unknown execution or fee")
    require(not (outer["raw"] and outer["ok"] and any(r["to"] == outer["from"] and r["raw"]
                                                       for r in logs)), "possible conversion")
    return outer


class ReviewTape(Tape):
    route_review = True

    def __init__(self, path, live, budget, *, paginate=False, max_pages=10, provisional=False):
        require(type(max_pages) is int and 1 <= max_pages <= 100, "invalid page limit")
        self.pages, self.headers, self.verified = {}, {}, {}
        self.used = set()
        self.paginate = bool(paginate)
        self.max_pages = max_pages
        self.provisional = bool(provisional)
        super().__init__(path, live, budget, 1)
        require(self.calls <= budget and not self.down and all(r["status"] == 200
                for r in self.cache.values()), "refusal or unresolved cached request")

    def index(self, row):
        require(row["provider"] in ("Routescan", "dRPC"), "unexpected provider")
        prior = self.cache.get(row["key"])
        require(prior is None or prior["status"] in (0, 429) or prior["status"] >= 500,
                "duplicate or denied prior request")
        super().index(row)

    @staticmethod
    def projection(provider, query, raw):
        try:
            return clean_result(provider, query, raw)
        except Stop as exc:
            raise ValueError("invalid provider response") from exc

    def ask(self, host, suffix="", payload=None):
        require(host in ("dRPC", "Routescan"), "unexpected provider")
        key = digest(encode([self.hosts[host]+suffix, payload]))
        self.used.add(key)
        try:
            return super().ask(host, suffix, payload)
        except Missing as exc:
            raise ValueError("missing historical request or budget exhausted") from exc

    def blocks(self, numbers):
        needed = sorted(set(numbers)-self.headers.keys())
        for pos in range(0, len(needed), 3):
            chunk = needed[pos:pos+3]
            result = self.ask("dRPC", "", batch([("eth_getBlockByNumber", [hex(b), False])
                                                for b in chunk]))
            for b, header in zip(chunk, result, strict=True):
                require(number(header["number"]) == b and re.fullmatch("0x[a-f0-9]{64}", header["hash"]),
                        "invalid header")
                self.headers[b] = header

    def seed(self, h, owner, end):
        head = number(self.rpc("eth_blockNumber"))
        require(number(self.rpc("eth_chainId")) == 1, "wrong chain or cutoff")
        if self.provisional:
            require(0 < end <= head, "wrong chain or cutoff")
        else:
            require(0 < end < head-64, "wrong chain or cutoff")
        self.blocks([end])
        if not self.provisional:
            require(number(self.headers[end]["timestamp"]) <= time.time()-7*86400, "historical cutoff required")
        tx = self.rpc("eth_getTransactionByHash", h)
        b = number(tx["blockNumber"])
        require(tx["hash"] == h and 0 < b <= end and end-b <= 1_000_000, "seed outside window")
        self.blocks([b])
        receipt = self.rpc("eth_getTransactionReceipt", h)
        validate(tx, receipt, self.headers[b])
        if tx["to"] == owner and number(tx["value"]) > 0:
            require(tx["from"] != owner, "self transfer")
            credit = next(rpc_rows(tx, receipt, []))
        else:
            traces = self.rpc("trace_transaction", h)
            credit = resolve_path(tx, receipt, self.headers[b], traces, owner, "dRPC", 1)
            require(credit["execution"]["recordType"] == "call", "unsupported execution")
            credit["execution"]["receiptProvider"] = "dRPC"
        self.origin = credit
        self.seed_pair = tx, receipt
        return credit

    @staticmethod
    def _row_identity(action, r):
        if action == "tokentx":
            return (r.get("hash"), r.get("blockNumber"), r.get("transactionIndex"),
                    r.get("logIndex"), r.get("contractAddress"), r.get("from"), r.get("to"), r.get("value"))
        if action == "txlistinternal":
            return (r.get("hash"), r.get("blockNumber"), r.get("transactionIndex"),
                    r.get("traceId"), r.get("from"), r.get("to"), r.get("value"))
        return (r.get("hash"), r.get("blockNumber"), r.get("transactionIndex"),
                r.get("nonce"), r.get("from"), r.get("to"), r.get("value"))

    def history(self, owner, action, start, end):
        if not self.paginate:
            query = dict(module="account", action=action, address=owner, startblock=start,
                         endblock=end, page=1, offset=10000, sort="asc")
            rows = self.ask("Routescan", "?"+urlencode(query))
            require(type(rows) is list and len(rows) <= 10000, "invalid account response")
            self.pages[owner][action] = dict(rows=len(rows), shortPage=len(rows) < 10000)
            require(len(rows) < 10000, "full account page, history incomplete")
            for r in rows:
                require(owner in (r["from"], r["to"]) and start <= number(r["blockNumber"]) <= end
                        and re.fullmatch("0x[a-f0-9]{64}", r["hash"]), "outside account scope")
            return rows

        deduped = []
        seen_prev_pages = set()
        duplicates = 0
        for page in range(1, self.max_pages + 1):
            query = dict(module="account", action=action, address=owner, startblock=start,
                         endblock=end, page=page, offset=10000, sort="asc")
            rows = self.ask("Routescan", "?"+urlencode(query))
            require(type(rows) is list and len(rows) <= 10000, "invalid account response")
            this_page = set()
            for r in rows:
                require(owner in (r["from"], r["to"]) and start <= number(r["blockNumber"]) <= end
                        and re.fullmatch("0x[a-f0-9]{64}", r["hash"]), "outside account scope")
                key = self._row_identity(action, r)
                if key in seen_prev_pages:
                    # Drop overlapping boundary row carried across consecutive pages.
                    duplicates += 1
                    continue
                this_page.add(key)
                deduped.append(r)
            seen_prev_pages.update(this_page)
            if len(rows) < 10000:
                self.pages[owner][action] = dict(
                    rows=len(deduped), shortPage=True, pagesFetched=page, duplicatesDropped=duplicates
                )
                return deduped
        self.pages[owner][action] = dict(
            rows=len(deduped), shortPage=False, pagesFetched=self.max_pages, duplicatesDropped=duplicates
        )
        raise ValueError("max account pages exhausted, history incomplete")

    def review_history(self, book, active, states, start, end):
        for owner in active:
            self.pages[owner] = {}
            rows, internal, tokens = [self.history(owner, k, start, end)
                                      for k in ("txlist", "txlistinternal", "tokentx")]
            require(len({x["hash"] for x in rows}) == len(rows), "duplicate external payment")
            require(all(r["isError"] in ("0", "1") for r in internal), "missing internal status")
            for r in rows:
                require((r["isError"], r["txreceipt_status"]) in (("0", "1"), ("1", "0")),
                        "unknown account transaction status")
            outgoing = sorted((r for r in rows if r["from"] == owner),
                              key=lambda r: (number(r["blockNumber"]), number(r["transactionIndex"])))
            check_nonce(outgoing, states[owner])
            if owner == self.origin["to"]:
                kind = "txlist" if self.origin["kind"] == "outer" else "txlistinternal"
                candidates = index_rows(rows if kind == "txlist" else internal, kind)
                hits = [r for r in candidates if same(r, self.origin,
                        ("tx", "block", "from", "to", "asset", "raw", "ok", "kind"))]
                require(len(hits) == 1, "missing or ambiguous indexed seed")
                hit = hits[0]
                if kind == "txlistinternal":
                    require(re.fullmatch(r"trace:[0-9]+", hit["location"]), "missing index ordinal")
                    hit["location"] = "index:"+hit["location"][6:]
                    book.add([hit], "Routescan")
                else:
                    indexed = next(r for r in rows if r["hash"] == hit["tx"])
                    check_payment(indexed, *self.seed_pair, self.headers[hit["block"]])
            require(not any(r["from"] == owner and number(r["value"]) for r in internal),
                    "unsupported internal outflow")
            # The index ordinal cannot order unrelated calls against canonical execution paths.
            self.pages[owner]["txlistinternal"]["otherInboundCandidates"] = [
                dict(tx=r["hash"], block=number(r["blockNumber"]), raw=str(number(r["value"])))
                for r in internal if r["to"] == owner and r["isError"] == "0" and number(r["value"])
                and r["hash"] != self.origin["tx"]]
            returns = {r["hash"] for r in tokens if r["to"] == owner and number(r["value"])}
            book.add(index_rows(rows, "txlist"), "Routescan")
            self.blocks(number(r["blockNumber"]) for r in outgoing)
            for r in outgoing:
                h = r["hash"]
                if h == self.origin["tx"]:
                    tx, receipt = self.seed_pair
                else:
                    tx, receipt = self.ask("dRPC", "", batch([("eth_getTransactionByHash", [h]),
                                                              ("eth_getTransactionReceipt", [h])]))
                block = self.headers[number(r["blockNumber"])]
                outer = check_payment(r, tx, receipt, block)
                require(not (h in returns and outer["raw"] and outer["ok"]), "possible token return")
                require(h not in self.verified, "duplicate outgoing payment")
                self.verified[h] = outer
                book.add([outer], "dRPC")

    def review(self, h, owner, end, hops, floor):
        origin = self.seed(h, owner, end)
        data, = run_many(self, [(origin, [origin], "dRPC", {})], end, hops, floor,
                         secondary=True, use_labels=False)
        book, allocation, states, _, skip, expanded, _ = data
        require(owner in expanded and not book.issues and
                all(states[a]["nonceMatch"] for a in expanded), "missing or conflicting history")
        require(set(self.cache) == self.used, "unexpected or unrelated capture")
        for flow in allocation["flows"]:
            require(flow["tx"] in self.verified and flow["kind"] == "outer"
                    and flow["confidence"] == "Confirmed", "unverified allocation")
        for a in expanded:
            if not any(x["from"] == a for x in allocation["flows"]):
                book.issues.add(a+" no allocated external payment observed, other history incomplete")
        history = dict(note=LIMITS, total=self.calls, byProvider=self.counts, budget=self.budget,
                       checkedTransactions=len(self.verified), sqdThrough=None)
        report = make(origin, end, hops, floor, data, history)
        report["method"] = ("Traced ETH leaves first, FIFO after the selected credit. External transfers consume "
                            "principal before their fees. No coin provenance or conversion is inferred.")
        report["routeReview"] = dict(scope="Ethereum outer ETH payments", pages=self.pages,
                                     otherHistory="unverified", externalTransactions=len(self.verified),
                                     observedNetworkFeesWei=str(sum(r["fee"] for r in self.verified.values())),
                                     verifiedHashes=sorted(self.verified))
        if self.provisional:
            report["routeReview"]["finality"] = "provisional"
        return report


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--routescan-first", required=True, action="store_true")
    p.add_argument("--chain", type=int, choices=[1], default=1)
    p.add_argument("--tx", type=str.lower, required=True)
    p.add_argument("--recipient", type=str.lower, required=True)
    p.add_argument("--through", type=int, required=True)
    p.add_argument("--budget", type=int, default=5000)
    p.add_argument("--hops", type=int, default=8)
    p.add_argument("--floor", type=Fraction, default=Fraction(1, 1000))
    p.add_argument("--paginate", action="store_true",
                   help="fetch multiple Routescan pages with boundary deduplication")
    p.add_argument("--max-pages", type=int, default=10,
                   help="maximum Routescan pages per account action when --paginate is set")
    p.add_argument("--provisional", action="store_true",
                   help="allow recent unfinalized cutoffs and tag output as provisional")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--pin", help="SHA256 inventory, required for replay or an approved prefix")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", type=Path)
    mode.add_argument("--replay", type=Path)
    a = p.parse_args()
    out, path = a.out.absolute(), (a.live or a.replay).absolute()
    if not (re.fullmatch("0x[a-f0-9]{64}", a.tx) and address(a.recipient) and
            0 < a.through < 2**63 and 1 <= a.budget <= 5000 and 1 <= a.hops <= 16 and 0 <= a.floor <= 1
            and 1 <= a.max_pages <= 100):
        p.error("invalid historical review scope")
    try:
        private(out.parent)
        private(path.parent)
        require(not out.exists() and not out.is_symlink() and not path.is_symlink() and
                not out.is_relative_to(path) and not path.is_relative_to(out), "distinct private outputs")
        if path.exists():
            private(path)
            require(fingerprint(path) == a.pin, "capture inventory mismatch")
        else:
            require(a.live and not a.pin, "no capture")
    except (ValueError, OSError):
        p.error("use fresh private directories or supply the exact approved tape pin")
    out.mkdir(mode=0o700)
    t = None
    try:
        t = ReviewTape(path, bool(a.live), a.budget,
                       paginate=a.paginate, max_pages=a.max_pages, provisional=a.provisional)
        report = t.review(a.tx, a.recipient, a.through, a.hops, a.floor)
        report["routeReview"]["historyPin"] = fingerprint(path)
        text = markdown(report).replace("RPC cross-check sample", "Outgoing transactions checked")
        text += ("\nObservation only. Gas across the checked transactions was "
                 + report["routeReview"]["observedNetworkFeesWei"] + " wei. Only the allocated "
                 "fee above reduces the selected principal. Other indexed internal credits are "
                 "unverified and excluded. See routeReview.pages in report.json.\n")
    except (ValueError, LookupError, TypeError, ArithmeticError, AttributeError, OSError, EOFError,
            Stop, Missing) as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch("[a-z ,]+", str(exc)) else "invalid or missing records"
        hold = dict(notice=WARNING, status="held", reason=reason, scope=LIMITS,
                    attempts=t.calls if t else None, pages=t.pages if t else {})
        if a.provisional:
            hold["finality"] = "provisional"
        try:
            hold["historyPin"] = fingerprint(path)
        except (ValueError, OSError):
            hold["historyPin"] = None
        write(out/"held.json", hold)
        print(WARNING, "Held.", reason)
        return 2
    write(out/"report.json", report)
    (out/"report.md").write_text(text)
    print(WARNING, "Scoped ETH review.", report["routeReview"]["historyPin"])
    return 0
