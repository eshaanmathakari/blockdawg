"""Classify generated Ethereum report notices against the same pinned intake records."""
from urllib.parse import parse_qs

from anchor import resolve_path, validate
from incident_run import COVERAGE_NOTICE
from networks import hosts
from normalize import address
from reconcile import number, one, require


def creation_address(sender, nonce):
    """Standard Ethereum address check using only the public sender and transaction nonce."""
    from Crypto.Hash import keccak
    require(address(sender) and int(sender, 16) and type(nonce) is int and 0 <= nonce < 2**64 - 1,
            "invalid sender or nonce")
    # RLP([sender, nonce]). A 20-byte address and a uint64 always fit a short list.
    digits = nonce.to_bytes((nonce.bit_length()+7)//8, "big")
    encoded = digits if 0 < nonce < 128 else bytes([128 + len(digits)]) + digits
    body = b"\x94" + bytes.fromhex(sender[2:]) + encoded
    digest = keccak.new(digest_bits=256, data=bytes([192 + len(body)]) + body).digest()
    return "0x" + digest[-20:].hex()


def observations(rows, credit):
    """Require agreement across repeated answers, including records superseded in a cache."""
    h, n = credit["tx"], credit["block"]
    expected = {"eth_getTransactionByHash": [h], "eth_getTransactionReceipt": [h],
                "trace_transaction": [h], "eth_getBlockByNumber": [hex(n), False]}
    rpc, indexed, routes = {}, [], []
    urls = hosts(1)
    for i, row in enumerate(rows, 1):
        if row["status"] != 200:
            continue
        host, url, data = row["provider"], row["url"], row["value"]
        if host == "dRPC":
            require(url == urls[host], "unexpected RPC")
            q = row["payload"]
            pairs = [(q, data)] if isinstance(q, dict) else zip(q, data, strict=True)
            for request, result in pairs:
                method = request["method"]
                if method in expected and request["params"] == expected[method]:
                    saved, ids = rpc.setdefault(method, (result, []))
                    require(saved == result, "conflicting RPC projection")
                    ids.append(i)
        elif host == "SQD" and row["payload"]:
            require(url == urls[host]+"/ethereum-mainnet/stream", "unexpected index")
            for block in data:
                for tx in block.get("transactions", []):
                    if tx["hash"] == h or (block["header"]["number"] == n and
                                           tx["transactionIndex"] == credit["index"]):
                        indexed.append((i, block["header"], tx))
        elif host == "Routescan" and type(data) is list:
            base, _, query = url.partition("?")
            params = parse_qs(query)
            if params.get("action") != ["txlist"]:
                continue
            for tx in data:
                if tx["hash"] == h:
                    require(base == urls[host] and params["address"] == [credit["to"]],
                            "unexpected account projection")
                    routes.append((i, tx))
    require(set(rpc) == set(expected) and indexed and routes, "missing creation evidence")
    return rpc, indexed, routes


def verify_alias(rows, credit):
    """Only a zero-value outer creation with a separate checked internal credit."""
    require(credit["kind"] == "trace" and credit["asset"] == "ETH", "unsupported seed")
    rpc, indexed, routes = observations(rows, credit)
    tx = rpc["eth_getTransactionByHash"][0]
    receipt = rpc["eth_getTransactionReceipt"][0]
    header = rpc["eth_getBlockByNumber"][0]
    traces = rpc["trace_transaction"][0]
    n, pos = validate(tx, receipt, header)
    sender, h = tx["from"], tx["hash"]
    require((n, pos, h) == (credit["block"], credit["index"], credit["tx"])
            and tx["to"] is None and receipt["to"] is None and number(tx["value"]) == 0
            and sender == credit["to"], "not a zero-value creation")
    root = one((r for r in traces if r["traceAddress"] == []), "execution root")
    require(root["type"] == "create" and root["error"] is None and
            root["action"].get("to") is None, "missing creation root")
    selected = resolve_path(tx, receipt, header, traces, sender, "dRPC", 1)
    require(selected["execution"]["recordType"] == "call" and selected["from"] == credit["from"]
            and selected["raw"] == number(credit["raw"]) and selected["location"] == credit["location"]
            and credit["creditProof"]["blockHash"] == header["hash"], "internal credit changed")
    nonce = number(indexed[0][2]["nonce"])
    created = creation_address(sender, nonce)
    gas, price = number(receipt["gasUsed"]), number(receipt["effectiveGasPrice"])
    require(gas > 0 and price > 0 and receipt.get("contractAddress", created) == created
            and number(tx.get("nonce", nonce)) == nonce, "receipt or nonce conflict")
    for _, block, t in indexed:
        require(block["hash"] == header["hash"] and number(block["number"]) == n
                and number(block["timestamp"]) == number(header["timestamp"])
                and t["hash"] == h and t["from"] == sender and t["to"] is None
                and number(t["transactionIndex"]) == pos and number(t["status"]) == 1
                and number(t["value"]) == 0 and number(t["nonce"]) == nonce
                and number(t["gasUsed"]) == gas and number(t["effectiveGasPrice"]) == price,
                "index creation mismatch")
    for _, t in routes:
        require(t["from"] == sender and number(t["blockNumber"]) == n
                and number(t["timeStamp"]) == number(header["timestamp"])
                and number(t["transactionIndex"]) == pos and number(t["nonce"]) == nonce
                and t["isError"] == "0" and t["txreceipt_status"] == "1"
                and number(t["value"]) == 0 and t["to"] == t["contractAddress"] == created
                and number(t["gasUsed"]) == gas and number(t["gasPrice"]) == price,
                "account creation mismatch")
    return dict(state="creation-alias", tx=h, blockHash=header["hash"], block=n, index=pos,
                nonce=nonce, createdAddress=created, outerValueWei="0", internalLocation=selected["location"],
                outerFeeWei=str(gas*price), rpcRecords={m: v[1] for m, v in rpc.items()},
                indexRecords=[i for i, _, _ in indexed], accountRecords=[i for i, _ in routes])


def classify(report, rows):
    """Only for freshly generated, pinned intake. Keep the report and its digest untouched."""
    require(report["chainId"] == 1 and type(report["issues"]) is list, "expected Ethereum report")
    if report["issues"] == [COVERAGE_NOTICE]:
        return [dict(state="coverage-notice")]
    results = []
    for issue in report["issues"]:
        item = dict(state="unresolved")
        if issue.startswith("outer disagreement "):
            try:
                c = one((s["credit"] for s in report["credits"]
                         if issue == "outer disagreement "+s["credit"]["tx"]), "selected credit")
                item = verify_alias(rows, c)
            except (KeyError, TypeError, IndexError, ValueError, AttributeError, ImportError, ArithmeticError):
                item = dict(state="unresolved", reason="missing or contradictory creation evidence")
        results.append(item)
    return results
