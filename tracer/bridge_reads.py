"""Supplementary historical ledger records for previously observed ETH movements."""

import argparse
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from fetch import Missing, Tape, compact, number, project

# Deposit(address indexed to, address indexed asset, uint256 amount, string memo)
DEPOSIT = "0xef519b7eb82aaf6ac376a6df2d793843ebfd593de5f1a0601d3cc6ab49ebb395"


def registry(path):
    config = json.loads(Path(path).read_text())
    if (config["chainId"] != 1 or not re.fullmatch("0x[0-9a-f]{40}", config["address"])
            or not 0 < config["fromBlock"] <= config["toBlock"]
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", config["retrieved"])):
        raise ValueError("invalid historical router manifest")
    for name in ("source", "historicalSource", "eventSource"):
        url = urlsplit(config[name])
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError("public source required")
    return config


def deposit_log(log):
    # Preserve the ABI fields and structure, never the memo or its destination.
    data = log.get("data", "")
    if not re.fullmatch(r"0x[0-9a-f]{192,}", data):
        return {"invalid": True}
    size = int(data[130:194], 16)
    if (int(data[66:130], 16) != 64 or len(data) != 194 + ((size+31)//32)*64
            or data[194+2*size:].strip("0")):
        return {"invalid": True}
    keys = ("address", "topics", "logIndex", "transactionHash", "blockHash",
            "transactionIndex", "blockNumber", "removed")
    return {k: log.get(k) for k in keys} | {"amount": data[2:66], "memoBytes": size}


class EntryTape(Tape):
    @staticmethod
    def projection(provider, payload, body):
        if not isinstance(payload, list):
            return project(provider, payload, body)
        response = json.loads(body)
        if not isinstance(response, list):
            return []
        answers = {r["id"]: r for r in response}
        if len(answers) != len(response) or set(answers) != {q["id"] for q in payload}:
            return []
        rows = []
        for q in payload:
            reply = answers[q["id"]]
            raw = reply.get("result")
            if not raw or "error" in reply:
                rows.append(None)
            elif q["method"] == "eth_getTransactionReceipt":
                meta = {k: raw.get(k) for k in ("blockHash", "blockNumber", "transactionHash",
                                               "transactionIndex", "from", "to", "status")}
                meta["deposits"] = [deposit_log(log) for log in raw["logs"]
                                    if log.get("topics", [])[:1] == [DEPOSIT]]
                rows.append(meta)
            else:
                rows.append(compact(q["method"], raw))
        return rows


def candidates(report, config):
    if report["chainId"] != 1:
        raise ValueError("Ethereum only")
    # Review only existing terminal stops. Do not reclassify an intermediate node.
    addr = config["address"]
    stops = [e for e in report["endpoints"] if e["address"] == addr]
    if (not stops or any(e["ending"] != "unresolved contract" for e in stops)
            or any(r["from"] == addr for r in report["movements"])):
        return []
    return sorted({r["tx"] for r in report["movements"]
                   if r["to"] == config["address"] and r["asset"] == "ETH"
                   and r["kind"] == "outer" and r["ok"] is True and "swapOutput" not in r
                   and config["fromBlock"] <= r["block"] <= config["toBlock"]
                   and re.fullmatch("0x[0-9a-f]{64}", r["tx"])})


def collect(tape, report, config):
    hashes = candidates(report, config)
    if not hashes:
        return {}
    result = {h: {} for h in hashes}
    for host in ("dRPC", "PublicNode"):
        missing = [h for h in hashes if len(result[h]) != 2]
        if not missing:
            break
        try:
            if number(tape.rpc("eth_chainId", host=host)) != 1:
                continue
            if number(tape.rpc("eth_blockNumber", host=host)) <= max(report["cutoff"], config["toBlock"]) + 64:
                raise ValueError("historical records only")
        except Missing:
            continue
        jobs = [(h, m) for h in missing for m in ("eth_getTransactionByHash", "eth_getTransactionReceipt")]

        def batch(items):
            payload = [dict(jsonrpc="2.0", id=i, method=m, params=[h])
                       for i, (h, m) in enumerate(items, 1)]
            try:
                values = tape.ask(host, "", payload)
            except Missing:
                return []
            if not isinstance(values, list) or len(values) != len(items):
                return []
            return [(h, method, obj) for (h, method), obj in zip(items, values) if obj]

        groups = [jobs[i:i+3] for i in range(0, len(jobs), 3)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            for group in pool.map(batch, groups):
                for h, method, obj in group:
                    result[h][method] = (host, obj)
        # Never combine a partial transaction and a receipt from different hosts.
        for h in missing:
            if len(result[h]) != 2:
                result[h].clear()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--capture", required=True, type=Path)
    parser.add_argument("--limit", type=int, required=True)
    parser.add_argument("--reason", required=True)
    args = parser.parse_args()
    if not args.reason.strip() or not 1 <= args.limit <= 5000:
        parser.error("bounded supplementary budget and reason required")
    t = EntryTape(args.capture, True, args.limit)
    records = collect(t, json.loads(args.report.read_text()), registry(args.registry))
    print("pairs", sum(len(v) == 2 for v in records.values()), "of", len(records), "calls", t.calls)
