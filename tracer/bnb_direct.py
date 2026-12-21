"""Pinned BNB direct payments. No archive-state or asset-conversion assumptions."""
from collections import defaultdict
import json
import re

import anchor
from anchor import qty, require
from base_packet import stream
from fetch import Tape, Missing, digest, encode, project
from handoff import exact
from live import fields, stream as history
from networks import NETWORKS, hosts
from normalize import address
from reporting import WARNING, txlink, write


def projection(host, request, raw):
    """Retain only extra BSC fields needed to distinguish direct sends."""
    value = project(host, request, raw)
    if host == "BSC" and value and isinstance(value, dict) and "error" not in value:
        result = json.loads(raw)["result"]
        if request["method"] == "eth_getTransactionByHash":
            value.update(nonce=result["nonce"], empty=result.get("input") == "0x",
                         chainId=result.get("chainId"), type=result.get("type"))
        if request["method"] == "eth_getTransactionReceipt":
            value.update(logCount=len(result["logs"]))
    return value


class Evidence(Tape):
    """In-memory, offline-only adapter over a small operator-pinned selection."""

    def __init__(self, rows):
        self.chain, self.net, self.hosts = 56, NETWORKS[56], hosts(56)
        self.cache, self.used, self.linked = {}, set(), {}
        for row in rows:
            url, payload, k = row["url"], row["payload"], row["key"]
            host = row["provider"]
            require(host in ("SQD", "BSC", "dRPC") and k == digest(encode([url, payload]))
                    and row["status"] == 200 and "value" in row and k not in self.cache,
                    "duplicate or invalid evidence")
            suffix = "/binance-mainnet/stream" if host == "SQD" and payload else ""
            require(url == self.hosts[host]+suffix, "wrong provider")
            if host == "SQD" and payload and "parentBlockHash" in payload:
                low = payload["fromBlock"]
                require("logs" in payload and type(low) is int and low not in self.linked,
                        "ambiguous source interval")
                self.linked[low] = payload["toBlock"]
            self.cache[k] = row["value"]

    def ask(self, host, suffix="", payload=None):
        k = digest(encode([self.hosts[host]+suffix, payload]))
        if k not in self.cache:
            raise Missing("missing pinned "+host+" response")
        self.used.add(k)
        return self.cache[k]

    def official(self, method, *args):
        return self.rpc(method, *args, host="BSC")


def seed(t, spec):
    h, wallet, n = spec["tx"], spec["recipient"], spec["first"]
    require(address(wallet) and re.fullmatch("0x[0-9a-f]{64}", h)
            and qty(t.official("eth_chainId")) == 56 and t.head() > spec["through"]+64,
            "chain, depth or seed scope")
    tx = t.official("eth_getTransactionByHash", h)
    rec = t.official("eth_getTransactionReceipt", h)
    header = t.official("eth_getBlockByNumber", hex(n), False)
    require(tx["hash"] == h and qty(tx["value"]) == 0 and
            anchor.validate(tx, rec, header)[0] == n, "selected transaction")
    block, tree = anchor.indexed(tx, anchor.portal(t, tx))
    require(block["hash"] == header["hash"], "execution header")
    c = anchor.resolve_path(tx, rec, block, tree, wallet, "SQD", 56, True)
    require(c["location"] == spec["location"] and str(c["raw"]) == spec["amount"],
            "selected credit mismatch")
    return c


def query(wallets, start, end, witness=False):
    q = dict(type="evm", fromBlock=start, toBlock=end,
             transactions=[{"from": wallets}],
             fields=dict(block=fields("number hash timestamp"),
                         transaction=fields("transactionIndex hash from to value status gasUsed effectiveGasPrice nonce")))
    if not witness:
        q["transactions"].append({"to": wallets})
        q["traces"] = [{k: wallets, "transaction": True} for k in ("callFrom", "callTo")]
        q["fields"]["trace"] = fields("transactionIndex traceAddress type callType callFrom callTo callValue error")
    return q


def pages(t, wallets, start, end, witness=False):
    while start <= end:
        rows = t.ask("SQD", "/binance-mainnet/stream", query(wallets, start, end, witness))
        require(type(rows) is list and rows, "missing index page")
        for b in rows:
            n = qty(b["header"]["number"])
            require(start <= n <= end, "history boundary")
            start = n+1
            yield b


def index(blocks, wallets):
    ledger, indirect = {}, defaultdict(list)
    seen = set()
    for b in blocks:
        n, bh = qty(b["header"]["number"]), b["header"]["hash"]
        for tx in b.get("transactions", []):
            pos = n, qty(tx["transactionIndex"])
            require(pos not in ledger and tx["hash"] not in seen, "duplicate transaction")
            seen.add(tx["hash"])
            ledger[pos] = dict(tx, blockHash=bh, block=n)
        for item in b.get("traces", []):
            if not item["traceAddress"]:
                continue
            a = item["action"]
            if item["type"] == "call" and a.get("type") == "call" and qty(a["value"]):
                pos = n, qty(item["transactionIndex"])
                require(pos in ledger, "missing execution parent")
                require(a["from"] not in wallets, "unsupported internal debit")
                if a["to"] in wallets:
                    indirect[a["to"]].append(pos)
    return ledger, indirect


def verify(t, pos, row, *, header=True):
    h = row["hash"]
    tx = t.official("eth_getTransactionByHash", h)
    r = t.official("eth_getTransactionReceipt", h)
    b = dict(number=pos[0], hash=row["blockHash"])
    if header:
        b = t.official("eth_getBlockByNumber", hex(pos[0]), False)
    require(anchor.validate(tx, r, b) == pos and b["hash"] == row["blockHash"]
            and qty(row["status"]) == 1 and tx["hash"] == h and
            all(tx[k] == row[k] for k in ("from", "to")) and qty(tx["value"]) == qty(row["value"]),
            "payment mismatch")
    gas, price = qty(r["gasUsed"]), qty(r["effectiveGasPrice"])
    require(gas > 0 and price > 0 and gas == qty(row["gasUsed"]) and price == qty(row["effectiveGasPrice"]),
            "fee mismatch")
    if header:
        require(qty(tx["chainId"]) == 56 and qty(tx["nonce"]) == qty(row["nonce"]),
                "network or nonce mismatch")
    simple = (header and tx["empty"] is True and qty(tx["type"]) in (0, 1, 2)
              and qty(r["logCount"]) == 0 and not r["logs"] and gas == 21000)
    return gas*price, simple


def allocate(t, ledger, wallet, start, amount, hop):
    """One lot per branch. Require exhaustion or report the unallocated remainder."""
    payments, nonce, left = [], None, amount
    for pos, row in sorted(ledger.items()):
        if pos <= start or row["from"] != wallet or not left:
            continue
        current = qty(row["nonce"])
        require(nonce is None or current == nonce+1, "sender nonce gap before exhaustion")
        nonce = current
        gross = qty(row["value"])
        require(address(row["to"]) and wallet != row["to"] and int(row["to"], 16), "unsupported recipient")
        fee, simple = verify(t, pos, row, header=bool(gross))
        paid = min(left, gross)
        cost = min(left-paid, fee)
        left -= paid+cost
        payments.append(dict(hop=hop, block=pos[0], index=pos[1], nonce=current,
                             tx=row["hash"], sender=wallet, receiver=row["to"], direct=simple,
                             grossWei=str(gross), paidWei=str(paid), feeWei=str(fee),
                             chargedWei=str(cost), remainingWei=str(left), confidence="Confirmed"))
    return payments, left


def witness(t, edge, end):
    addr = edge["receiver"]
    for b in pages(t, [addr], edge["block"], end, True):
        for tx in b.get("transactions", []):
            pos = qty(b["header"]["number"]), qty(tx["transactionIndex"])
            if pos <= (edge["block"], edge["index"]) or qty(tx["status"]) != 1:
                continue
            require(tx["from"] == addr and tx["hash"] != edge["tx"], "destination sender mismatch")
            verify(t, pos, dict(tx, blockHash=b["header"]["hash"]))
            return dict(tx=tx["hash"], sender=addr, block=pos[0], index=pos[1])
    return None

def gaps(ledger, wallet):
    values = [qty(row["nonce"]) for _, row in sorted(ledger.items()) if row["from"] == wallet]
    return [[a, b] for a, b in zip(values, values[1:]) if b != a+1]


class LinkedHistory:
    """Request the exact pinned subranges. Preserve their original request keys and responses."""

    def __init__(self, tape):
        self.tape, self.net = tape, tape.net
        self.previous = None
        self.remaining = dict(tape.linked)

    def ask(self, host, suffix="", payload=None):
        if payload is None:
            return self.tape.ask(host, suffix, payload)
        low, end = payload["fromBlock"], payload["toBlock"]
        linked = low in self.remaining
        if linked:
            high = self.remaining.pop(low)
            require(self.previous and low == qty(self.previous["number"])+1 and
                    type(high) is int and low <= high <= end and
                    re.fullmatch("0x[0-9a-f]{64}", self.previous["hash"]), "source link boundary")
            # Only the upper bound and the hash of the actual preceding block
            # can vary. The tape verifies the full generated query by digest.
            payload = dict(payload, toBlock=high, parentBlockHash=self.previous["hash"])
        rows = self.tape.ask(host, suffix, payload)
        require(type(rows) is list and rows, "empty source page")
        self.previous = rows[-1]["header"]
        last = qty(self.previous["number"])
        if linked:
            require(last == high and (last == end or last+1 in self.remaining),
                    "truncated or discontinuous source pages")
        require(not self.remaining or min(self.remaining) > last, "overlapping source pages")
        return rows


def review(t, spec):
    c = seed(t, spec)
    w, amount, end = c["to"], c["raw"], spec["through"]
    start = c["block"], c["index"]
    source = LinkedHistory(t) if getattr(t, "linked", None) else t
    first, indirect = index(history(source, [w], start[0], end), {w})
    require(qty(first[start]["status"]) == 1 and qty(first[start]["value"]) == 0, "seed history status")
    require(first[start]["hash"] == c["tx"] and first[start]["blockHash"] == c["execution"]["blockHash"],
            "seed absent from history")
    payments, left = allocate(t, first, w, start, amount, 1)
    edges = [p for p in payments if int(p["paidWei"])]
    receivers = sorted({p["receiver"] for p in edges})
    require(0 < len(receivers) <= 16, "expected bounded fanout")
    eligible = {p["receiver"] for p in edges if p["direct"] and
                sum(q["receiver"] == p["receiver"] for q in edges) == 1}
    second, extra = index(pages(t, receivers, edges[0]["block"], end), eligible)
    for pos in first.keys() & second.keys():
        require(first[pos] == second[pos], "conflicting wallet histories")
    all_hashes = {}
    for pos, tx in (first | second).items():
        if pos >= (edges[0]["block"], edges[0]["index"]) and (
                tx["from"] == w and tx["to"] in receivers or tx["from"] in receivers and tx["to"] == w):
            require(pos in first and pos in second, "one-sided shared transaction")
        require(all_hashes.setdefault(tx["hash"], pos) == pos, "conflicting transaction position")
    witnesses, endings, expanded = [], [], []
    for edge in edges:
        receiver = edge["receiver"]
        entry = edge["block"], edge["index"]
        require(second[entry]["hash"] == edge["tx"], "missing wallet receipt")
        value = int(edge["paidWei"])
        if receiver not in eligible:
            endings.append(dict(tx=edge["tx"], wei=str(value), address=receiver,
                                reason="non-simple or repeated destination"))
            continue
        more, residual = allocate(t, second, receiver, entry, value, 2)
        incoming = [pos for pos, tx in second.items() if pos != entry and
                    tx["to"] == receiver and qty(tx["status"]) == 1 and qty(tx["value"])]
        expanded.append(dict(address=receiver, fundingTx=edge["tx"], otherIncomingPositions=sorted(incoming),
                             internalCreditCandidates=len(extra[receiver]), residualWei=str(residual),
                             observedNonceGaps=gaps(second, receiver)))
        if residual:
            endings.append(dict(tx=edge["tx"], wei=str(residual), address=receiver, reason="history incomplete"))
        for p in more:
            p["fundingTx"] = edge["tx"]
            if int(p["paidWei"]):
                require(p["receiver"] not in [w, *receivers], "cycle or branch overlap")
                observed = witness(t, p, end) if p["direct"] else None
                if observed:
                    require(observed["tx"] not in all_hashes or
                            all_hashes[observed["tx"]] == (observed["block"], observed["index"]),
                            "sender observation conflicts with history")
                    witnesses.append(dict(observed, payment=p["tx"]))
                endings.append(dict(tx=p["tx"], wei=p["paidWei"], address=p["receiver"],
                                    reason="sender observed, depth limit" if observed else "unclassified"))
        payments.extend(more)
    fees = sum(int(p["chargedWei"]) for p in payments)
    unresolved = left + sum(int(p["wei"]) for p in endings)
    require(amount == fees+unresolved and len({p["tx"] for p in payments}) == len(payments),
            "allocation mismatch")
    require(t.used == set(t.cache), "unused or incompatible captures")
    return dict(version="bnb-direct-result/1", warning=WARNING, status="partial", chainId=56,
                through=end, first=start[0], selectedWei=str(amount), credit=c["execution"],
                creditConfidence="Probable", recipient=w, payments=payments, branches=expanded,
                observedSenders=witnesses, chargedWei=str(fees), unallocatedSourceWei=str(left),
                unclassifiedWei=str(unresolved), endings=endings, serviceCreditedWei="0",
                walletContinuationWei=str(sum(int(e["wei"]) for e in endings
                                              if any(v["payment"] == e["tx"] for v in witnesses))),
                sourceExternalCount=sum(x["from"] == w for x in first.values()),
                sourceNonceGaps=gaps(first, w),
                sourceOtherInternalCandidates=sum(pos > start for pos in indirect[w]),
                observedHistoryComplete=None, terminalShare=None, records=len(t.used))


def build(root, stage, spec, pin, children, inventory):
    exact(spec, "version chainId tx recipient location amount first through history", "BNB packet fields")
    pins = spec["history"]
    require(spec["chainId"] == 56 and type(spec["first"]) is type(spec["through"]) is int
            and 0 < spec["first"] <= spec["through"] <= spec["first"]+500000
            and type(pins) is list and 1 <= len(pins) <= 500, "BNB review bounds")
    children(root, {"packet.json", "history"})
    children(root/"history", {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
    result = review(Evidence(stream(root/"history", pins)), spec)
    write(stage/"review.json", result)
    lines = [WARNING, "", "# BNB Chain · partial historical review", "",
             f"Blocks {spec['first']}–{spec['through']}. All units are BNB wei.",
             f"Selected internal credit {result['selectedWei']} (Probable) at {txlink(spec['tx'], 56)}.",
             f"Second-hop direct payments with subsequent sender evidence at destination · {result['walletContinuationWei']} wei.",
             f"Allocated fees {result['chargedWei']}. Unclassified {result['unclassifiedWei']}.",
             "Zero service credit. Actual destination shares unknown.", "",
             "Observed payments consume selected funds first, then gas, starting after receipt.",
             "Only one selected credit is tracked. Hop amounts overlap. No coin provenance or conversion inferred.",
             "Confirmed means receipt and index agreement. Sender activity does not establish code or control.",
             "Filtered histories, unknown boundary balances, nonces and code. No completeness or holding claim.",
             f"Other internal credit candidates at source {result['sourceOtherInternalCandidates']}. "
             f"Observed source nonce discontinuities {result['sourceNonceGaps']}.",
             "", "Hop | Payment | Receiver | Allocated | Charged fee", "---|---|---|---:|---:"]
    for p in result["payments"]:
        lines.append(f"{p['hop']} | {txlink(p['tx'], 56)} | {p['receiver']} | {p['paidWei']} | {p['chargedWei']}")
    for v in result["observedSenders"]:
        lines.append(f"\nLater sender activity at {v['sender']} · {txlink(v['tx'], 56)} (excluded from allocation).")
    (stage/"REVIEW.md").write_text("\n".join(lines)+"\n")
    write(stage/"manifest.json", dict(version="bnb-direct-review/1", notice=WARNING, packetPin=pin,
                                     outputs=inventory(stage), status="partial"))
    return "partial"
