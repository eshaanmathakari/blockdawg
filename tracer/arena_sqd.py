"""Bounded finalized Ethereum history. https://docs.sqd.dev/en/portal/evm/api"""
import collections
import hashlib
import http.client
import json
import tempfile
from pathlib import Path
from urllib import request, error

import ronin_capture as rc
from arena_reads import Gate, retry_seconds, _NoRedirect

URL = rc.SQD_ETH_STREAM.removesuffix("stream") + "finalized-stream"


def query(accounts, start, end):
    tx = ("transactionIndex hash status from to contractAddress value gasUsed "
          "effectiveGasPrice blobGasUsed blobGasPrice sighash")
    trace = ("transactionIndex traceAddress type error callCallType callFrom callTo "
             "callValue createFrom createValue createResultAddress suicideAddress "
             "suicideRefundAddress suicideBalance")
    filters = ("callFrom", "callTo", "createFrom", "createResultAddress",
               "suicideAddress", "suicideRefundAddress")
    return dict(type="evm", fromBlock=start, toBlock=end,
                fields=dict(block={"number": True}, transaction=dict.fromkeys(tx.split(), True),
                            trace=dict.fromkeys(trace.split(), True)),
                transactions=[{side: accounts} for side in ("from", "to")],
                traces=[{side: accounts, "transaction": True, "parents": True}
                        for side in filters])


def uint(x):
    n = int(str(x), 0)
    if n < 0:
        raise ValueError("negative quantity")
    return n


def movements(block):
    """Join by transaction index. Root value and gas belong to the outer row only."""
    number = uint(block["header"]["number"])
    txs = {}
    for tx in block.get("transactions", []):
        i = uint(tx["transactionIndex"])
        status = uint(tx["status"])
        if status > 1 or i in txs:
            raise ValueError("invalid transaction")
        pos = dict(hash=rc._norm_hash(tx["hash"]), blockNumber=number, transactionIndex=i)
        txs[i] = pos, status
        sender = rc._norm_addr(tx["from"])
        dest = tx.get("to") or tx.get("contractAddress") or (sender if not status else None)
        blob = uint(tx.get("blobGasUsed") or 0)
        yield "txlist", {**pos, "from": sender, "to": rc._norm_addr(dest),
                         "value": str(uint(tx["value"]) if status else 0),
                         "gasUsed": str(uint(tx["gasUsed"])), "gasPrice": str(uint(tx["effectiveGasPrice"])),
                         "blobFee": blob * uint(tx["blobGasPrice"]) if blob else 0,
                         "input": tx.get("sighash") or ""}
    paths = {}
    for trace in block.get("traces", []):
        path = trace["traceAddress"]
        if not isinstance(path, list) or any(type(i) is not int or i < 0 for i in path):
            raise ValueError("invalid trace path")
        key = uint(trace["transactionIndex"]), tuple(path)
        if key in paths:
            raise ValueError("duplicate trace path")
        paths[key] = trace
    for (i, path), trace in paths.items():
        pos, success = txs[i]
        if not success or not path or any(paths[i, path[:k]].get("error") for k in range(len(path) + 1)):
            continue
        action = trace["action"]
        if trace["type"] == "suicide":
            action = {"from": action["address"], "value": action["balance"]}
            dest = trace["action"]["refundAddress"]
        elif trace["type"] == "call":
            if action["callType"] != "call":
                continue
            dest = action["to"]
        elif trace["type"] == "create":
            dest = trace["result"]["address"]
        else:
            continue
        if uint(action["value"]):
            yield "txlistinternal", {**pos, "from": rc._norm_addr(action["from"]),
                                     "to": rc._norm_addr(dest), "value": str(uint(action["value"])),
                                     "traceId": ".".join(map(str, path))}


class History:
    def __init__(self, readers, pages, batch):
        if not 1 <= batch <= 200 or pages < 1:
            raise ValueError("invalid SQD page or batch limit")
        self.readers = readers
        self.pages = pages
        self.batch = batch
        self.gate = readers.gates["SQD"] = Gate(1000)
        self.results = {}
        self.stats = collections.Counter()

    def download(self, data):
        for attempt in range(self.readers.retries + 1):
            blocked = self.gate.enter()
            if blocked:
                raise OSError(blocked)
            try:
                req = request.Request(URL, data, {"Content-Type": "application/json"})
                with request.build_opener(_NoRedirect).open(req, timeout=self.readers.timeout) as response:
                    body = response.read(32 << 20)
                    if len(body) == 32 << 20:
                        self.gate.refusal = "page byte ceiling"
                        break
                    return body
            except error.HTTPError as exc:
                note = f"HTTP {exc.code}"
                delay = retry_seconds(exc.headers.get("Retry-After"), attempt)
                exc.close()
                if exc.code not in (429, 502, 503, 504, 529) or delay > 60:
                    self.gate.refusal = note
                    break
            except (OSError, http.client.HTTPException):
                note, delay = "stream interrupted", 2 ** attempt
            self.gate.pause(delay)
            if attempt == self.readers.retries:
                self.gate.refusal = note
        raise OSError(self.gate.refusal)

    def page(self, payload):
        data = rc.canonical_json(payload)
        cache = self.readers.cache
        path = cache and cache / (hashlib.sha256(URL.encode() + data).hexdigest() + ".sqd")
        if path and path.exists():
            digest, body = path.read_bytes().split(b"\n", 1)
            if digest != hashlib.sha256(data + body).hexdigest().encode():
                raise ValueError("checkpoint digest mismatch")
            self.readers.hits["SQD"] += 1
        elif self.readers.offline or self.readers.offline_index:
            raise OSError("offline page missing")
        else:
            body = self.download(data)
        last = payload["fromBlock"] - 1
        rows = []
        for line in body.splitlines():
            block = json.loads(line)
            number = uint(block["header"]["number"])
            if not last < number <= payload["toBlock"]:
                raise ValueError("invalid cursor")
            rows.extend(movements(block))
            last = number
        if last < payload["fromBlock"]:
            raise ValueError("empty stream")
        if path and not path.exists():
            with tempfile.NamedTemporaryFile(dir=cache, delete=False) as f:
                f.write(hashlib.sha256(data + body).hexdigest().encode() + b"\n" + body)
            Path(f.name).replace(path)
        return last, rows

    def prepare(self, accounts, start, end):
        self.stats["sqdBatches"] += 1
        grouped = {a: collections.defaultdict(list) for a in accounts}
        status, note = "truncated", "page ceiling"
        for _ in range(self.pages):
            self.stats["sqdPagesRequested"] += 1
            try:
                last, rows = self.page(query(accounts, start, end))
            except OSError as exc:
                status, note = "error", str(exc)
                break
            except (KeyError, ValueError, AttributeError, TypeError):
                status, note = "error", "invalid block or incomplete trace ancestry"
                self.gate.refusal = note
                break
            self.stats["sqdPagesValidated"] += 1
            for action, row in rows:
                for account in {row["from"], row["to"]} & grouped.keys():
                    grouped[account][action].append(row)
            start = last + 1
            if start > end:
                status, note = "complete", "filtered native traces; provider omissions cannot be independently excluded"
                break
        if status != "complete":
            note = f"{note}; unserved blocks {start}–{end}"
        for account, actions in grouped.items():
            self.results[account] = actions, status, note

    def take(self, addr, actions):
        rows, status, note = self.results.pop(addr)
        return {action: (rows[action], status, note, ()) for action in actions}
