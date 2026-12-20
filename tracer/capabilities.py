"""Historical evidence limits and optional local capture diagnostics. No provider requests."""
import argparse
from collections import Counter, defaultdict
import gzip
import io
import json
from pathlib import Path
import sys
from urllib.parse import parse_qs
import zlib

from fetch import READS, digest, encode
from handoff import read_input
from multi_handoff import directory
from networks import NETWORKS, hosts
from reconcile import parse, require
from reporting import WARNING


# Curated, deliberately narrow. Adding a network to discovery confers no accounting profile.
COMMON = ("eth_getBlockByNumber", "eth_getTransactionByHash", "eth_getTransactionReceipt")
STATE = ("eth_getBalance", "eth_getCode", "eth_getTransactionCount")
INDEX = ("txlist", "txlistinternal", "tokentx")
PROFILES = {
    1: dict(
        assets=["ETH", "ERC-20"],
        scope="Multi-credit ETH graphs, ordered payments and fees. Token events and selected conversion receipts.",
        checks=["check_graph.py", "packet.py historical-packet/1"],
        observed={"SQD": ("stream",), "Routescan": INDEX,
                  "dRPC": COMMON + STATE + ("trace_transaction",)},
        gaps=["Token conversion receipts do not establish onward token allocation.",
              "Incomplete histories and unsupported conversions can leave graphs partial.",
              "Bridge and pool entries end the path."]),
    56: dict(
        assets=["BNB", "ERC-20 observations"],
        scope="BNB outer payments and receipts observed separately. No independent incident packet.",
        checks=[],
        observed={"SQD": ("stream",), "BSC": COMMON, "dRPC": ("eth_getTransactionByHash",)},
        gaps=["Missing historical balances, code and nonce boundaries. Sender nonce gap unresolved.",
              "BSC evidence came from separate checks. Stock seed lookup stopped after missing dRPC receipts and refusal.",
              "Routescan reported unsupported. PublicNode refused access."]),
    42161: dict(
        assets=["ETH"],
        scope="One internal ETH credit and direct sender payments. Graph checker always returns partial at best.",
        checks=["check_graph.py (partial only)"],
        observed={"SQD": ("stream",), "dRPC": COMMON},
        gaps=["One internal execution source. Opening balance and nonce boundaries unavailable.",
              "No complete account funding or onward attribution.",
              "Routescan reported unsupported. PublicNode refused access."]),
    8453: dict(
        assets=["ETH", "WETH9", "ERC-20 observations"],
        scope="Ecotone only for accounting. WETH9 ledger, one direct withdrawal, ETH checkpoints and L1/L2 fees.",
        checks=["packet.py base-weth/1", "packet.py base-native/1"],
        observed={"SQD": ("stream",), "dRPC": COMMON + STATE + ("eth_getLogs", "eth_getStorageAt")},
        gaps=["Withdrawal child trace has one index source. Positive onward wallet payment is synthetic-only.",
              "No general token conversion attribution or internal history proof.",
              "Historical log pages used 100 blocks. Routescan reported unsupported."]),
    137: dict(
        assets=["ERC-20"],
        scope="One token and recipient, multiple credits, exact direct log matching and shared allocations.",
        checks=["packet.py historical-packet/2"],
        observed={"SQD": ("stream",), "dRPC": COMMON + ("eth_getLogs", "eth_getCode")},
        gaps=["No native fee reconciliation or second-wallet token allocation.",
              "Multiple eligible debits in one transaction remain unsupported.",
              "Matching transfers do not upgrade allocation confidence."]),
}
STATES = {
    "reconciled": "Only the selected accounting scope balanced. Later destinations can remain unknown.",
    "partial": "Review limitations and missing evidence before using amounts.",
    "held": "A required check or observation did not qualify. Never substitute zero.",
    "unverified": "The checker could not support the claim with the supplied records.",
    "error": "Invalid, incomplete or conflicting input can stop the command before output.",
}
LIMITS = ("Offline snapshot. Recorded methods only. Availability, terms and historical depth can change. "
          "A successful lookup or smoke trace cannot establish complete incident coverage.")


def describe(chain):
    network = NETWORKS[chain]
    profile = PROFILES.get(chain, dict(assets=[], checks=[], observed={}, scope="No reviewed scope.",
                                       gaps=["Historical support unverified."]))
    return dict(chainId=chain, network=network.name, native=network.native, **profile)


def method(provider, url, request, chain):
    allowed = hosts(chain)
    require(provider in allowed and provider != "Llama" and isinstance(url, str), "unknown provider")
    endpoint = allowed[provider]
    if provider == "SQD":
        if request is None:
            require(url == endpoint, "unexpected dataset request")
            return "datasets"
        require(url == endpoint+"/"+NETWORKS[chain].dataset+"/stream" and request.get("type") == "evm",
                "other dataset or query")
        return "stream"
    if provider == "Routescan":
        require(url.startswith(endpoint+"?") and request is None, "other network or index")
        action = parse_qs(url[len(endpoint)+1:], max_num_fields=32).get("action", [])
        require(len(action) == 1 and action[0] in (*INDEX, "tokenbalancehistory"), "unknown index action")
        return action[0]
    require(url == endpoint and type(request) is dict and request.get("method") in
            READS | {"eth_getLogs", "eth_getStorageAt"}, "unexpected RPC or network")
    return request["method"]


def outcome(name, value, chain):
    if value is None:
        return "missing"
    if isinstance(value, dict) and "error" in value:
        return "providerError"
    if name == "eth_chainId":
        require(type(value) is str and value == hex(chain), "chain ID mismatch")
    if name == "eth_getTransactionReceipt":
        if not isinstance(value, dict) or type(value.get("status")) not in (str, int) or value["status"] not in ("0x0", "0x1", 0, 1):
            return "unknownReceipt"
        if value["status"] in ("0x0", 0):
            return "failedExecution"
    if value in ([], {}, ""):
        return "empty"
    return "returned"


def inspect_tape(path, chain):
    """Count projected response shapes. Do not derive transfers from this summary."""
    directory(path.absolute())
    files = []
    for item in path.iterdir():
        require(len(files) < 5000, "too many capture files")
        files.append(item)
    require(files, "empty tape")
    counts = defaultdict(Counter)
    size = total = 0
    for index, file in enumerate(sorted(files), 1):
        require(file.name == f"{index:05d}.gz", "nonconsecutive or unexpected tape file")
        raw = read_input(file, 8_000_000)
        size += len(raw)
        require(size <= 128_000_000, "capture set too large")
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            data = stream.read(min(40_000_000, 300_000_000-total)+1)
        total += len(data)
        require(len(data) <= 40_000_000 and total <= 300_000_000, "oversized expanded capture")
        row = parse(data)
        provider, url, q = row["provider"], row["url"], row["payload"]
        require(row["key"] == digest(encode([url, q])), "request key mismatch")
        status, value = row["status"], row.get("value")
        require(type(status) is int and (status == 0 or 100 <= status <= 599), "invalid HTTP status")
        batch = type(q) is list
        requests = q if batch else [q]
        require(1 <= len(requests) <= 1000 and (not batch or provider not in ("SQD", "Routescan")),
                "unsupported batch")
        names = [method(provider, url, req, chain) for req in requests]
        if status != 200:
            label = f"http{status}" if status else "transportError"
            for name in names:
                counts[provider, name][label] += 1
        elif batch and (type(value) is not list or len(value) != len(requests)):
            for name in names:
                counts[provider, name]["batchError"] += 1
        else:
            for name, result in zip(names, value if batch else [value], strict=True):
                counts[provider, name][outcome(name, result, chain)] += 1
    return dict(attempts=len(files), methods=[
        dict(provider=p, method=m, counts=dict(sorted(c.items()))) for (p, m), c in sorted(counts.items())],
        note="Counts include retries. Batches count per item. Returned means a projected response only. "
             "No authentication, event validation or completeness inference.")


def render(report):
    lines = [WARNING, report["limits"]]
    for item in report["chains"]:
        lines += ["", f'{item["network"]} ({item["chainId"]}) · {item["scope"]}']
        if len(report["chains"]) == 1:
            lines.append("  Observed assets: " + (", ".join(item["assets"]) or "unknown"))
        if item["checks"]:
            lines.append("  Offline checks: " + ", ".join(item["checks"]))
        if len(report["chains"]) == 1:
            for provider, methods in item["observed"].items():
                lines.append(f'  {provider}: {", ".join(methods)}')
            lines.extend("  " + gap for gap in item["gaps"])
        else:
            lines.append("  " + item["gaps"][0])
    if "capture" in report:
        capture = report["capture"]
        lines.extend(["", f'Local capture · {capture["attempts"]} HTTP attempts', capture["note"]])
        for entry in capture["methods"]:
            values = ", ".join(f"{k}={v}" for k, v in entry["counts"].items())
            lines.append(f'  {entry["provider"]} {entry["method"]} · {values}')
    lines.append("")
    if len(report["chains"]) > 1:
        lines.append("Add --chain ID for observed provider methods and limits, or --json for structured output.")
    else:
        lines.extend(f"{state} · {meaning}" for state, meaning in report["states"].items())
    return "\n".join(lines)


def main(args):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--capabilities", action="store_true", required=True)
    p.add_argument("--chain", type=int, choices=sorted(NETWORKS))
    p.add_argument("--json", action="store_true", help="emit a machine-readable capability summary")
    p.add_argument("--replay", type=Path, help="count methods in one chain-specific capture directory")
    a = p.parse_args(args)
    if a.replay and a.chain is None:
        p.error("capture diagnostics require --chain")
    report = dict(version="historical-capabilities/1", notice=WARNING, limits=LIMITS, states=STATES,
                  chains=[describe(c) for c in ([a.chain] if a.chain is not None else NETWORKS)])
    if a.replay:
        try:
            report["capture"] = inspect_tape(a.replay, a.chain)
        except (AttributeError, TypeError, ValueError, OSError, KeyError, ArithmeticError,
                EOFError, RecursionError, zlib.error):
            print("Cannot summarize capture. Check the chain, sequence, provider, request keys and size.",
                  file=sys.stderr)
            return 1
    print(json.dumps(report, indent=2, sort_keys=True) if a.json else render(report))
    return 0
