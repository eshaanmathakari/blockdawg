"""Validate a pinned Base WETH9 review packet. No acquisition, conversion or service claims."""
import base_weth as weth
from fetch import digest, encode
from handoff import capture, exact, read_input, sha
from live import fields
from reconcile import require
from reporting import WARNING, write


def query(wallet, start, end):
    topic = "0x" + wallet[2:].zfill(64)
    return dict(type="evm", fromBlock=start, toBlock=end, transactions=[{"from": [wallet]}],
                logs=[dict(address=[weth.WETH], topic0=[weth.TRANSFER, weth.DEPOSIT, weth.WITHDRAWAL],
                           topic1=[topic], transaction=True),
                      dict(address=[weth.WETH], topic0=[weth.TRANSFER], topic2=[topic], transaction=True)],
                fields=dict(block=fields("hash number timestamp"),
                            transaction=fields("hash transactionIndex nonce from to status gasUsed effectiveGasPrice"),
                            log=fields("transactionHash transactionIndex logIndex topics address data")))


def observations(spec, records, *, request=query):
    wallet, cursor, end = spec["wallet"], spec["first"], spec["cutoffs"][-1]
    blocks, reads = [], {}
    for row in records:
        q, url, provider = row["payload"], row["url"], row["provider"]
        require(row["key"] == digest(encode([url, q])), "request mismatch")
        if provider == "SQD":
            require(url == "https://portal.sqd.dev/datasets" + ("/base-mainnet/stream" if q else ""),
                    "unexpected index source")
        else:
            require(provider == "dRPC" and url == "https://base.drpc.org", "unexpected RPC source")
        if row["status"] != 200 or "value" not in row:
            continue
        value = row["value"]
        if provider == "SQD":
            if q is None:
                continue
            require(q == request(wallet, cursor, end) and type(value) is list and value, "index scope")
            blocks.extend(value)
            cursor = weth.qty(blocks[-1]["header"]["number"])+1
        else:
            exact(q, "id jsonrpc method params", "RPC envelope")
            require(q["jsonrpc"] == "2.0" and q["id"] == 1, "RPC ID")
            k = encode([q["method"], q["params"]])
            require(k not in reads, "duplicate RPC result")
            reads[k] = None if type(value) is dict and "error" in value else value
    require(cursor == end+1, "incomplete history")
    return blocks, lambda method, *params: reads.get(encode([method, params]))


def stream(history, pins):
    size = 0
    for i, expected in enumerate(pins, 1):
        raw = read_input(history / f"{i:05d}.gz", 4_000_000)
        require(sha(raw) == expected, "history pin mismatch")
        row = capture(raw)
        size += len(encode(row))
        require(size <= 32_000_000, "history too large")
        yield row


def build(root, stage, spec, pin, children, inventory):
    exact(spec, "version chainId asset wallet first cutoffs credits history", "Base fields")
    weth.validate_scope(spec)
    pins = spec["history"]
    require(type(pins) is list and 1 <= len(pins) <= 1000, "capture size")
    children(root, {"packet.json", "history"})
    history = root / "history"
    children(history, {f"{n:05d}.gz" for n in range(1, len(pins)+1)})
    blocks, rpc = observations(spec, stream(history, pins))
    windows = weth.review(spec, blocks, rpc)
    lines = ["# Base WETH9 review", "", WARNING, "",
             "Historical receipts only. Amounts are raw WETH units and network fees are ETH wei.",
             "Selected WETH credits leave first in chronological order. This does not prove coin identity,",
             "a conversion from a different asset or where withdrawn ETH went. No internal history claim.",
             "The sender fee subset counts each transaction once. Fees include failed sender transactions.",
             "Later captures may corroborate earlier events. No historical publication time is inferred.", ""]
    for i, window in enumerate(windows):
        name = ("early", "update")[i]
        ledger = window["weth"]
        costs = window["senderFees"]
        write(stage/(name+".json"), dict(version="base-weth-observation/1", notice=WARNING, chainId=8453,
                                         wallet=spec["wallet"], asset=weth.WETH, **window))
        lines += [f'## {name.title()} through block {window["end"]["height"]} · {window["status"]}',
                  f'Selected {ledger["selectedRaw"]}, transferred {ledger["selectedTransferred"]}, '
                  f'withdrawn {ledger["selectedWithdrawn"]}, remaining {ledger["selectedRemaining"]}.',
                  f'Execution {costs["l2Execution"]}, L1 data {costs["l1Data"] or "unknown"}, '
                  f'total {costs["total"] or "unknown"}.']
        if window["missing"]:
            lines.append("Missing evidence for "+", ".join(window["missing"])+".")
        for entry in ledger["ledger"]:
            tx = entry["tx"]
            lines.append(f'- {entry["operation"]} {entry["raw"]} · [{tx}](https://basescan.org/tx/{tx}) '
                         f'log {entry["log"]}')
        lines.append("")
    if len(windows) == 2:
        first, last = windows
        check_prefix(first, last)
        write(stage/"comparison.json", dict(version="base-weth-comparison/1", notice=WARNING,
                                           additionalEvents=len(last["weth"]["ledger"])-len(first["weth"]["ledger"]),
                                           additionalCharges=len(last["charges"])-len(first["charges"]),
                                           rawChanges={k: str(int(last["weth"][k])-int(first["weth"][k]))
                                                       for k in ("selectedRaw", "otherCredits", "allDebits",
                                                                 "selectedTransferred", "selectedWithdrawn",
                                                                 "selectedRemaining")}))
    status = "reconciled" if all(x["status"] == "reconciled" for x in windows) else "partial"
    (stage/"REVIEW.md").write_text("\n".join(lines)+"\n")
    write(stage/"manifest.json", dict(version="base-weth-review/1", notice=WARNING, packetPin=pin,
                                     outputs=inventory(stage), status=status))
    return status


def check_prefix(first, last):
    for a, b in ((first["weth"]["ledger"], last["weth"]["ledger"]), (first["charges"], last["charges"])):
        require(a == b[:len(a)], "earlier history changed")
