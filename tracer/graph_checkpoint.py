"""Ethereum checkpoint invariants. Derive progress only from validated historical reads."""
import re
from urllib.parse import parse_qs, urlsplit

from fetch import digest, encode, number
from normalize import index_rows, sqd_rows, rpc_rows
from networks import hosts
from live import TRANSFER


class GraphError(Exception):
    """A checkpoint invariant failed. Never let discovery downgrade this to a missing row."""


def check(condition, message):
    if not condition:
        raise GraphError(message)


def unique(table, key, value):
    check(table.setdefault(key, value) == value, "conflicting-event")


def signature(row):
    return (row["block"], row["from"], row["to"], row["asset"], row["raw"], row["ok"])


def profile():
    return dict(version="ethereum-frontier/1", chainId=1, hops=8, floor="1/1000",
                services=5000, labels=False, history="SQD+Routescan", pageSize=10000,
                order="sorted-addresses/serial", payments="recorded-batch-then-sorted",
                hosts={k: hosts(1)[k] for k in ("dRPC", "SQD", "Routescan")})


class Graph:
    validated_projections = True

    def __init__(self, tape):
        self.tape = tape
        self.blocks, self.txs, self.positions, self.events = {}, {}, {}, {}
        self.waves, self.expanded, self.stops = [], set(), {}
        self.payments, self.checked = set(), set()
        self.notes, self.routes = set(), {}
        self.accounted = False
        self.external = {}
        self.token_logs = {}

    def begin(self, todo):
        previous = self.expanded | self.stops.keys()
        check(todo == sorted(set(todo)) and not previous.intersection(todo), "repeated-frontier")
        self.token_logs.clear()
        self.waves.append(dict(planned=list(todo), active=None, through=None, pages=0,
                               routes={}, finished=False))

    def active(self, accounts, skip):
        wave = self.waves[-1]
        check(set(accounts) == set(wave["planned"])-skip.keys(), "lost-branch")
        wave["active"] = list(accounts)

    def finish(self, expanded, skip, states, book):
        wave = self.waves[-1]
        active = wave["active"]
        check(not active or wave["through"] == self.tape.end, "incomplete-stream")
        for addr in active:
            check(all(wave["routes"].get(addr, {}).get(action, {}).get("finished")
                      for action in ("txlist", "txlistinternal", "tokentx")), "incomplete-index")
            check(states[addr]["nonceMatch"], "external-nonce-gap")
            indexed = self.external.get((addr, "Routescan"), set())
            streamed = self.external.get((addr, "SQD"), set())
            check(indexed == streamed and len(indexed) == states[addr]["externalCount"],
                  "outgoing-index-disagreement")
        check(set(wave["planned"]) <= expanded | skip.keys(), "lost-branch")
        self.issues(book)
        self.expanded, self.stops = expanded.copy(), skip.copy()
        wave["finished"] = True

    def issues(self, book):
        # A zero-value outer may have a missing destination in one projection.
        # Preserve its exclusion. No positive movement conflict is tolerated.
        for issue in book.issues:
            tx = issue.split()[-1]
            check(issue.startswith("outer disagreement ") and tx in book.external
                  and book.external[tx]["raw"] == 0, "unresolved-history-issue")
            self.notes.add(issue)

    def payment_order(self, picks, captured):
        self.payments.update(picks)
        # Old payment workers could finish in any order. A saved permutation
        # is admissible only within the independently reconstructed batch.
        return sorted(picks, key=lambda h: (captured.get(h, 5001), h))

    def complete(self, results):
        self.issues(results[0][0])
        check(self.payments == self.checked and all(w["finished"] for w in self.waves),
              "unfinished-frontier")
        self.accounted = True

    def view(self):
        return dict(policy=profile(), waves=self.waves, expanded=sorted(self.expanded),
                    stops=self.stops, notes=sorted(self.notes), plannedChecks=len(self.payments),
                    finishedChecks=len(self.checked), checkedPin=digest(encode(sorted(self.checked))),
                    eventCount=len(self.events), eventsPin=digest(encode(sorted(self.events.items()))),
                    traversalFinished=self.accounted)

    def movement(self, row, source, local):
        tx, kind, n = row["tx"], row["kind"], row["block"]
        check(self.tape.start <= n <= self.tape.end and re.fullmatch("0x[a-f0-9]{64}", tx),
              "outside-historical-scope")
        if row["index"] is not None:
            unique(self.txs, tx, (n, row["index"]))
            unique(self.positions, (n, row["index"]), tx)
        if kind == "outer":
            if source in ("SQD", "Routescan") and self.tape.stage == "history":
                self.external.setdefault((row["from"], source), set()).add(tx)
            check((tx, "outer") not in local, "duplicate-transaction")
        if kind == "outer" and row["raw"] == 0:
            local.add((tx, "outer"))
            # Zero-value projections have no allocatable movement.
            unique(self.events, (tx, "outer"), (n, row["from"], "", "ETH", 0, row["ok"]))
            return
        if not row["ok"] or not row["raw"]:
            return
        location = row["location"]
        if kind == "log" and source == "SQD" and self.tape.stage == "history":
            # Keep the full set. Two identical transfers in one receipt are
            # distinct logs and an unindexed projection cannot choose one.
            self.token_logs.setdefault((tx, signature(row)), set()).add((row["index"], location))
        if source == "Routescan" and kind == "log" and location == "log:unindexed":
            self.check_projection(row, local)
            return
        if source == "Routescan" and kind != "outer":
            # Index ordinals are not canonical execution paths. Only compare
            # like-for-like within this provider. Never mint a second movement.
            check(location not in ("log:unindexed", "trace:None", "trace:"), "missing-event-index")
            location = "index/"+location
        key = (tx, location)
        check(key not in local, "duplicate-event")
        local.add(key)
        unique(self.events, key, signature(row))

    def check_projection(self, row, local):
        """Bind an index omission to an existing log for consistency only.

        Never insert another movement, assign the indexer a log ID, or use
        this alignment as independent token verification.
        """
        wave = self.waves[-1]
        check(wave["through"] == self.tape.end, "incomplete-stream")
        matches = self.token_logs.get((row["tx"], signature(row)), set())
        check(len(matches) == 1, "ambiguous-or-missing-token-log")
        index, location = next(iter(matches))
        check(index is not None and index == row["index"] and re.fullmatch(r"log:[0-9]+", location),
              "missing-event-index")
        key = (row["tx"], "index/"+location)
        check(key not in local, "duplicate-event")
        local.add(key)
        self.notes.add("Unindexed token rows aligned to unique SQD logs only. No token attribution.")

    def stream(self, query, response):
        check(isinstance(response, list) and response, "empty-stream")
        lo, hi = query["fromBlock"], query["toBlock"]
        wave = self.waves[-1] if self.tape.stage == "history" else None
        if wave:
            expected = self.tape.start if wave["through"] is None else wave["through"]+1
            active = wave["active"]
            topics = ["0x"+"0"*24+a[2:] for a in active]
            check(lo == expected and hi == self.tape.end and
                  query["transactions"] == [{k: active} for k in ("from", "to")] and
                  query["traces"] == [{k: active, "transaction": True} for k in ("callFrom", "callTo")] and
                  query["logs"] == [{"topic0": [TRANSFER], k: topics, "transaction": True}
                                    for k in ("topic1", "topic2")],
                  "frontier-filter-or-gap")
        last = lo-1
        local = set()
        for block in response:
            header = block["header"]
            n = header["number"]
            check(type(n) is int and last < n <= hi and re.fullmatch("0x[0-9a-f]{64}", header["hash"]),
                  "stalled-or-invalid-stream")
            unique(self.blocks, n, header["hash"])
            indices = {tx["transactionIndex"]: tx["hash"] for tx in block.get("transactions", [])}
            check(len(indices) == len(block.get("transactions", [])), "duplicate-transaction")
            for entry in block.get("traces", []) + block.get("logs", []):
                i = entry["transactionIndex"]
                check(i in indices and entry.get("transactionHash", indices[i]) == indices[i],
                      "orphan-event")
            for row in sqd_rows(block):
                self.movement(row, "SQD", local)
            last = n
        if wave:
            wave.update(through=last, pages=wave["pages"]+1)

    def route(self, url, rows):
        wave = self.waves[-1]
        query = parse_qs(urlsplit(url).query)
        addr, action, page = (query[k][0] for k in ("address", "action", "page"))
        check(addr in wave["active"] and type(rows) is list and len(rows) <= 10000,
              "unexpected-index-page")
        track = wave["routes"].setdefault(addr, {}).setdefault(action, dict(pages=0, finished=False))
        check(not track["finished"] and int(page) == track["pages"]+1, "noncontiguous-index")
        seen = self.routes.setdefault((addr, action), set())
        if action == "txlist":
            check(all(r.get("isError") in ("0", "1") for r in rows), "unknown-index-status")
        for row in index_rows(rows, action):
            check(addr in (row["from"], row["to"]), "unrelated-index-row")
            self.movement(row, "Routescan", seen)
        track.update(pages=int(page), finished=len(rows) < 10000)

    def observe(self, host, url, query, value):
        if host == "SQD":
            if query:
                self.stream(query, value)
        elif host == "Routescan":
            self.route(url, value)
        elif isinstance(query, list):
            check(isinstance(value, list) and len(query) == len(value), "missing-rpc-row")
            if query[0]["method"] == "eth_getTransactionByHash":
                tx, receipt = value[:2]
                h = query[0]["params"][0]
                check(tx["hash"] == h and number(receipt["status"]) == 1, "unconfirmed-payment")
                check(re.fullmatch("0x[0-9a-f]{64}", tx["blockHash"]), "missing-block-hash")
                unique(self.blocks, number(tx["blockNumber"]), tx["blockHash"])
                local = set()
                for row in rpc_rows(tx, receipt, value[2] if len(value) == 3 else []):
                    self.movement(row, "dRPC", local)
                if self.tape.stage == "payments":
                    check(h in self.payments, "unexpected-payment")
                    self.checked.add(h)
            else:
                check(all(number(x) >= 0 for x in value), "missing-state")
        elif query["method"] == "eth_getBlockByNumber":
            unique(self.blocks, number(value["number"]), value["hash"])
        elif query["method"] == "eth_getCode":
            check(type(value) is bool, "missing-code-state")
