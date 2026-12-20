"""Bounded public Ethereum reads. Store only fields used for reporting."""
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

DRPC = "https://eth.drpc.org"
ROUTE = "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api?"
MAX_BYTES = 2_000_000
RPC = {"eth_chainId", "eth_getBlockByNumber", "eth_getTransactionReceipt",
       "eth_getTransactionByHash", "trace_transaction"}
TX = "hash blockNumber transactionIndex blockHash from to value chainId"
RECEIPT = ("transactionHash blockNumber transactionIndex blockHash from to "
           "status gasUsed effectiveGasPrice type blobGasPrice blobGasUsed")
LOG = "transactionHash transactionIndex blockNumber blockHash logIndex removed address topics data"
FRAME = "blockHash blockNumber transactionHash transactionPosition traceAddress type subtraces error"


def pick(obj, fields):
    return {k: obj[k] for k in fields.split() if k in obj}


def receipt(obj):
    return dict(pick(obj, RECEIPT), logs=[pick(x, LOG) for x in obj["logs"]])


def traces(rows):
    return [dict(pick(t, FRAME), action=pick(t["action"], "from to value callType"),
                 executed=isinstance(t.get("result"), dict)) for t in rows]


def internal(rows):
    if len(rows) >= 100 or not isinstance(rows, list):
        raise ValueError("pagination uncertain")
    return [pick(t, "blockNumber from to value isError type") for t in rows]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Reader:
    limit = 10
    max_bytes = MAX_BYTES
    rpc = RPC

    def __init__(self):
        self.records = {}
        self.halted = set()
        self.client = build_opener(NoRedirect)

    def extra_read(self, method, params):
        raise ValueError("unsupported read")

    def read(self, key, method, params, project=lambda x: x):
        if len(self.records) >= self.limit:
            raise ValueError("request cap")
        if method in self.rpc:
            url = DRPC
            data = json.dumps(dict(id=1, jsonrpc="2.0", method=method, params=params)).encode()
        elif method in ("txlistinternal", "eth_getTransactionReceipt.peer", "eth_getTransactionByHash.peer"):
            url = ROUTE + urlencode(dict(module="account" if method == "txlistinternal" else "proxy",
                                         action=method.split(".")[0], txhash=params[0]))
            data = None
        else:
            url, data = self.extra_read(method, params), None
        host = url.split("/")[2]
        record = self.records[key] = dict(url=url, method=method, params=params)
        if host in self.halted:
            record["error"] = "source stopped"
            return None
        time.sleep(1.1)
        record["at"] = datetime.now(timezone.utc).isoformat()
        try:
            request = Request(url, data, {"Content-Type": "application/json",
                                         "User-Agent": "BlockDawg/0.1 historical review"})
            with self.client.open(request, timeout=25) as response:
                record["http"] = response.status
                raw = response.read(self.max_bytes + 1)
                if len(raw) > self.max_bytes:
                    record["error"] = "truncated"
                    return None
                if response.headers.get("x-ratelimit-remaining") == "0":
                    self.halted.add(host)
            record["sha256"] = hashlib.sha256(raw).hexdigest()
            payload = json.loads(raw)
            if isinstance(payload.get("error"), dict) and type(payload["error"].get("code")) is int:
                record["rpcCode"] = payload["error"]["code"]
            if ((method == "txlistinternal" or method.startswith("history.")) and payload.get("status") == "0"
                    and payload.get("message") in ("No transactions found", "No token transfers found")
                    and payload.get("result") == [] and not payload.get("error")
                    and not any(payload.get(k) for k in ("next", "next_page_params", "truncated"))):
                return project([])
            if method.startswith("history.") and payload.get("status") != "1":
                self.halted.add(host)
                record["error"] = "history unavailable or throttle"
            elif payload.get("error") or payload.get("status") == "0":
                self.halted.add(host)
                record["error"] = "provider error or throttle"
            elif payload.get("result") is None:
                record["error"] = "null"
            elif payload.get("next_page_params") or payload.get("next") or payload.get("truncated"):
                record["error"] = "incomplete pagination"
            else:
                return project(payload["result"])
        except HTTPError as exc:
            self.halted.add(host)
            record.update(http=exc.code, error="throttled" if exc.code == 429 else "HTTP failure")
        except (HTTPException, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            record["error"] = "unreadable or truncated " + type(exc).__name__
        return None


def collect(seed):
    h = seed["tx"]
    if not re.fullmatch(r"0x[0-9a-f]{64}", h):
        raise ValueError("invalid transaction hash")
    reader = Reader()
    read = reader.read
    bundle = dict(seed=seed, sources=reader.records, mode="public-rpc", records=[],
                  pagination="one explicit transaction, no account history")
    bundle["chain"] = read("chain", "eth_chainId", [])
    if bundle["chain"] != "0x1":
        return bundle
    r = read("receipt", "eth_getTransactionReceipt", [h], receipt)
    if not r or r.get("transactionHash") != h or not re.fullmatch(
            r"0x[0-9a-f]+", str(r.get("blockNumber"))):
        return bundle
    tx = read("transaction", "eth_getTransactionByHash", [h], lambda x: pick(x, TX))
    header = read("canonical", "eth_getBlockByNumber", [r["blockNumber"], False],
                  lambda b: pick(b, "number hash transactions"))
    bundle["finalized"] = read("finalized", "eth_getBlockByNumber", ["finalized", False],
                               lambda b: pick(b, "number hash"))
    trace = read("trace", "trace_transaction", [h], traces)
    peer = read("secondReceipt", "eth_getTransactionReceipt.peer", [h], receipt)
    peer_tx = read("secondTx", "eth_getTransactionByHash.peer", [h], lambda x: pick(x, TX))
    other = read("secondTrace", "txlistinternal", [h], internal)
    bundle["records"].append(dict(hash=h, tx=tx, receipt=r, trace=trace, other=other,
                                  peer=peer, peerTx=peer_tx, header=header,
                                  sources=sorted(reader.records), kind="seed"))
    return bundle
