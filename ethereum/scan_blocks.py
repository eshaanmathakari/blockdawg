"""Bounded mainnet block audit. No account index or transaction hashes as search inputs."""
import argparse
import json
from pathlib import Path

from capture import DRPC, LOG, RECEIPT, TX, Reader, pick
from evidence import TRANSFER, addr, analyze, location, qty, require, transfer_logs, word
from history import BAD, MIN_AGE, digest
from report import encode

MAX_BLOCKS, MAX_MATCHES = 3, 12
HEAD = "number hash parentHash gasUsed transactionsRoot receiptsRoot"


class BlockReader(Reader):
    limit = 36
    max_bytes = 6_000_000
    rpc = {"eth_chainId", "eth_getBlockByNumber", "eth_getBalance", "eth_getBlockReceipts",
           "eth_getLogs", "eth_getTransactionReceipt"}


def validate(anchor, q):
    require(set(q) == {"start", "end", "token"}, "only explicit window and one contract")
    require(type(q["start"]) is type(q["end"]) is int
            and 0 < q["start"] <= q["end"] < q["start"] + MAX_BLOCKS, "invalid window")
    require(addr(q["token"]) == q["token"], "lowercase token required")
    seed = analyze(anchor)
    require(seed["mode"] == "public-rpc" and not seed["issues"] and len(anchor["records"]) == 1
            and int(seed["totals"]["seedWei"]) > 0, "validated ETH credit required")
    require(seed["cutoff"]["block"] < q["start"], "window must follow the anchor")
    return seed


def header(b):
    return pick(b, HEAD)


def full_block(b):
    transactions = []
    for t in b["transactions"]:
        require(isinstance(t["input"], str) and t["input"].startswith("0x"), "missing input shape")
        transactions.append(dict(pick(t, TX), emptyInput=t["input"] == "0x"))
    return dict(header(b), transactions=transactions)


def compact_receipt(r, token):
    # Check containment before dropping unrelated event payloads. Keep every log position.
    logs, positions = [], []
    for x in r["logs"]:
        require(x["removed"] is False and location(x) == location(r)
                and word(x["transactionHash"]) == word(r["transactionHash"]), "receipt log mismatch")
        positions.append(qty(x["logIndex"]))
        if addr(x["address"]) == token and x["topics"] and word(x["topics"][0]) == TRANSFER:
            logs.append(pick(x, LOG))
    return dict(pick(r, RECEIPT + " cumulativeGasUsed"), logPositions=positions, logs=logs)


def endpoint_pair(row):
    return addr(row["from"]), addr(row["to"]) if row["to"] is not None else None


def log_events(row, token):
    h = word(row["transactionHash"])
    return transfer_logs(row["logs"], h, location(row), {token})


def check_block(b, receipts, filtered, again, height, parent, token, focus):
    require(qty(b["number"]) == height and word(b["parentHash"]) == parent, "broken parent chain")
    require(header(b) == header(again), "changed canonical header")
    bh = word(b["hash"])
    transactions = b["transactions"]
    require([word(t["hash"]) for t in transactions] == list(map(word, again["transactions"])),
            "transaction list mismatch")
    require(isinstance(receipts, list) and isinstance(filtered, list), "malformed receipt or log set")
    require(len(transactions) == len(receipts), "missing or extra receipt")
    seen, matches, expected_logs = set(), [], []
    gas = log_count = 0
    for i, (t, r) in enumerate(zip(transactions, receipts)):
        h = word(t["hash"])
        require(h not in seen and word(r["transactionHash"]) == h and
                location(t) == location(r) == (height, i, bh), f"membership mismatch at {i}")
        seen.add(h)
        require(endpoint_pair(t) == endpoint_pair(r), f"party mismatch at {i}")
        require(type(t["emptyInput"]) is bool, "missing input flag")
        if t.get("chainId") is not None:
            require(qty(t["chainId"]) == 1, "wrong chain")
        qty(t["value"])
        status = qty(r["status"])
        require(status in (0, 1) and (status or not r["logPositions"]), "invalid status or reverted logs")
        gas += qty(r["gasUsed"])
        require(gas == qty(r["cumulativeGasUsed"]), f"gas discontinuity at {i}")
        for idx in r["logPositions"]:
            require(qty(idx) == log_count, f"log discontinuity at {i}")
            log_count += 1
        for x in r["logs"]:
            require(qty(x["logIndex"]) in r["logPositions"] and addr(x["address"]) == token
                    and word(x["topics"][0]) == TRANSFER, f"unexpected log at {i}")
        events = log_events(r, token)
        expected_logs.extend(r["logs"])
        if focus in endpoint_pair(t) or any(focus in v[1:3] for v in events.values()):
            matches.append((t, r, events))
    require(gas == qty(b["gasUsed"]), "block gas mismatch")
    require(expected_logs == filtered, "Transfer logs truncated, reordered or conflicting")
    return matches, dict(block=height, blockHash=bh, transactions=len(transactions),
                         receipts=len(receipts), logs=log_count, tokenTransfers=len(filtered),
                         candidates=len(matches))


def verify_candidate(t, r, events, second, focus):
    h = word(t["hash"])
    height, position, bh = location(t)
    require(second == r, "receipt disagreement")
    require(qty(r["type"]) in range(5), "unsupported fee type")
    paid = qty(r["gasUsed"]) * qty(r["effectiveGasPrice"])
    if qty(r["type"]) == 3:
        paid += qty(r["blobGasPrice"]) * qty(r["blobGasUsed"])
    source, target = endpoint_pair(t)
    base = dict(tx=h, block=height, position=position, blockHash=bh,
                link="https://etherscan.io/tx/" + h,
                sources=["chain", "finalized", "seed", "openingBlock", f"{height}.block",
                         f"{height}.receipts", f"{height}.logs", f"{height}.again", h])
    cost = dict(**base, wei=str(paid), payer=source, outerWei=str(qty(t["value"])))
    moves, nonplain = [], []
    if not qty(r["status"]):
        return cost, moves, nonplain, [h]
    if focus in (source, target) and qty(t["value"]):
        if target is None or not t["emptyInput"]:
            nonplain.append(h)
        else:
            events = {"outer": ("ETH", source, target, qty(t["value"])), **events}
    for key, (asset, a, b, value) in events.items():
        if focus not in (a, b):
            continue
        relation = "self" if a == b else "send" if a == focus else "other credit"
        moves.append(dict(**base, source=a, target=b, raw=str(value), asset=asset, location=key,
                          id=f"1:{h}:{key}", relation=relation))
    return cost, moves, nonplain, []


class Session:
    """Live and replay execute the same ordered read plan. Replay has no HTTP client."""
    def __init__(self, tape, directory=None):
        self.tape = tape
        self.directory = directory
        self.client = BlockReader() if directory else None
        self.used = []
        self.failed_at = None

    def get(self, key, method, params, project=lambda x: x, optional=False):
        self.failed_at = key
        require(len(self.used) < BlockReader.limit and key not in self.used, "request cap or duplicate")
        self.used.append(key)
        if self.client:
            require(not self.client.halted, "source stopped")
            value = self.client.read(key, method, params, project)
            record = self.client.records[key]
            record["value"] = value
            self.tape["reads"][key] = record
            temp = self.directory / "pending.json"
            temp.write_text(encode(self.tape))
            temp.replace(self.directory / "capture.json")
            print(len(self.used), key, record.get("http"), record.get("rpcCode"),
                  record.get("error", "ok"), flush=True)
        record = self.tape["reads"].get(key)
        require(record is not None, "missing response")
        require(record["method"] == method and record["params"] == params and record["url"] == DRPC,
                "wrong request")
        if optional and record.get("error") == "null" and record.get("http") == 200:
            return None
        require(record.get("http") == 200 and not record.get("error") and record.get("value") is not None,
                record.get("error", "missing data") + " " + str(record.get("rpcCode", "")))
        return record["value"]

    def block(self, key, height, full=False, hashes=False):
        def project(b):
            if full:
                return full_block(b)
            if hashes:
                return dict(header(b), transactions=b["transactions"])
            return header(b)
        tag = "finalized" if height is None else hex(height)
        b = self.get(key, "eth_getBlockByNumber", [tag, full], project)
        require(word(b["hash"]) and (height is None or qty(b["number"]) == height), "wrong header")
        return b


def run(session):
    tape = session.tape
    q = tape["query"]
    seed = validate(tape["anchor"], q)
    focus, token = seed["scope"]["focus"], q["token"]
    start, end = q["start"], q["end"]
    state = dict(blocks=[], fees=[], ledger=[], nonplain=[], failed=[], final=None, issues=[],
                 lastCompleteBlock=None, firstUnverified=None, opening=None, closing=None,
                 lastEnumeratedBlock=None, boundaryVerified=False)
    current = start
    try:
        require(session.get("chain", "eth_chainId", []) == "0x1", "wrong network")
        final = session.block("finalized", None)
        require(qty(final["number"]) >= end + MIN_AGE, "insufficient historical finality")
        state["final"] = pick(final, "number hash")
        initial = session.block("seed", seed["cutoff"]["block"], hashes=True)
        require(word(initial["hash"]) == seed["ledger"][0]["blockHash"]
                and initial["transactions"][seed["cutoff"]["position"]] == seed["scope"]["tx"],
                "changed anchor")
        opening = session.block("openingBlock", start - 1)
        balance = session.get("balanceBefore", "eth_getBalance", [focus, hex(start-1)], optional=True)
        parent = word(opening["hash"])
        for current in range(start, end + 1):
            b = session.block(f"{current}.block", current, full=True)
            rs = session.get(f"{current}.receipts", "eth_getBlockReceipts", [hex(current)],
                             lambda rows: [compact_receipt(r, token) for r in rows])
            logs = session.get(f"{current}.logs", "eth_getLogs",
                               [dict(fromBlock=hex(current), toBlock=hex(current),
                                     address=token, topics=[TRANSFER])],
                               lambda rows: [pick(x, LOG) for x in rows])
            again = session.block(f"{current}.again", current, hashes=True)
            matches, counts = check_block(b, rs, logs, again, current, parent, token, focus)
            require(len(matches) + len(state["fees"]) <= MAX_MATCHES, "candidate cap")
            pending = []
            for t, r, events in matches:
                h = word(t["hash"])
                second = session.get(h, "eth_getTransactionReceipt", [h], lambda x: compact_receipt(x, token))
                pending.append(verify_candidate(t, r, events, second, focus))
            # Commit whole blocks only. Later gaps cannot create partial-block totals.
            for fee, movements, nonplain, failed in pending:
                state["fees"].append(fee)
                state["ledger"].extend(movements)
                state["nonplain"].extend(nonplain)
                state["failed"].extend(failed)
            state["blocks"].append(counts)
            state["lastEnumeratedBlock"] = current
            state["lastCompleteBlock"] = current
            parent = word(b["hash"])
        current = None
        repeated = session.get("balanceAgain", "eth_getBalance", [focus, hex(start-1)], optional=True)
        close = session.get("balanceEnd", "eth_getBalance", [focus, hex(end)], optional=True)
        require(opening == session.block("openingAgain", start-1), "opening reorg")
        require(parent == word(session.block("endAgain", end)["hash"]), "closing reorg")
        state["boundaryVerified"] = True
        require(balance is not None and repeated is not None and close is not None
                and qty(balance) == qty(repeated), "missing or inconsistent balances")
        state.update(opening=qty(balance), closing=qty(close))
    except BAD as exc:
        cause = str(exc) if type(exc) is ValueError else "malformed evidence"
        state["issues"].append(f"{session.failed_at} · {cause}")
        if current is None and not state["boundaryVerified"]:
            # Whole-window header checks anchor the entire enumerated interval.
            # A missing result is as inconclusive as a mismatched result.
            # Keep enumeration progress but withdraw any unanchored totals.
            current = start
            state.update(blocks=[], fees=[], ledger=[], nonplain=[], failed=[], lastCompleteBlock=None)
        state["firstUnverified"] = current
    return state


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--anchor", type=Path, required=True)
    p.add_argument("--window", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    tape = dict(format="canonical-1", anchor=json.loads(a.anchor.read_text()),
                query=json.loads(a.window.read_text()), reads={})
    validate(tape["anchor"], tape["query"])
    a.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    state = run(Session(tape, a.out))
    print(encode({k: state[k] for k in ("blocks", "lastEnumeratedBlock", "boundaryVerified",
                                           "lastCompleteBlock", "firstUnverified", "issues")}))
    print("SHA256", digest(tape))
    return 2 if state["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
