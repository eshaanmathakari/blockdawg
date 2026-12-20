"""Paired Base snapshots. Only materialize ETH after the independent withdrawal check."""
from collections import Counter
from datetime import datetime, timezone

import base_native
import base_packet
import base_weth
from base_weth import check
from fetch import encode
from handoff import exact, sha
from reporting import WARNING, write


WETH = "selectedRaw otherCredits allDebits selectedTransferred selectedWithdrawn selectedRemaining".split()
ETH = "selectedCredit selectedFees selectedPayments selectedRemaining otherClosing externalIn externalOut totalFees".split()
COST = "l2Base l2Priority l2Execution l1Data total".split()
GAPS = {"nonce boundary": "nonce-unavailable", "two log filters": "log-coverage-incomplete",
        "WETH state": "weth-state-unavailable", "L1 fees": "l1-cost-unavailable"}
READS = {"eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_getTransactionReceipt",
         "eth_getLogs", "eth_getCode", "eth_getStorageAt", "eth_getBalance", "eth_getTransactionCount",
         "eth_getTransactionByHash"}


class Gap(ValueError):
    """Missing data must never become a zero entry."""


def inputs(root, spec, children):
    native = spec["version"] == "base-native/1"
    check(native or spec["version"] == "base-weth/1", "paired Base input required")
    fields = "version chainId asset wallet first cutoffs credits history"
    exact(spec, fields + (" nativeHistory withdrawal" if native else ""), "paired Base fields")
    base_weth.validate_scope(dict(spec, version="base-weth/1"))
    check(len(spec["cutoffs"]) == 2, "two cutoffs required")
    files = {"history": spec["history"]}
    if native:
        anchor = spec["withdrawal"]
        exact(anchor, "tx log", "withdrawal fields")
        base_weth.word(anchor["tx"])
        check(type(anchor["log"]) is int and anchor["log"] >= 0, "withdrawal index")
        files["native"] = spec["nativeHistory"]
    children(root, {"packet.json", *files})
    tapes, attempts = {}, {}
    for name, pins in files.items():
        check(type(pins) is list and 1 <= len(pins) <= 1000, "capture count")
        children(root/name, {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
        rows = list(base_packet.stream(root/name, pins))
        counts = Counter()
        for row in rows:
            check(row["provider"] in ("dRPC", "SQD") and type(row["status"]) is int and
                  0 <= row["status"] <= 599, "invalid provider record")
            if row["provider"] == "dRPC":
                check(row["payload"]["method"] in READS, "unknown read")
            counts[f'{row["provider"]}/{row["status"]}'] += 1
        attempts[name] = dict(counts)
        tapes[name] = rows
    return tapes, attempts


def consistency(tapes):
    # Chain tips can change between acquisitions. Immutable overlapping RPC reads must agree.
    prior = {}
    for rows in tapes.values():
        for r in rows:
            v = r.get("value")
            if (r["provider"] != "dRPC" or r["status"] != 200 or v is None or
                    r["payload"]["method"] == "eth_blockNumber" or isinstance(v, dict) and "error" in v):
                continue
            key = r["key"]
            check(encode(prior.setdefault(key, v)) == encode(v),
                  "conflicting overlapping reads")


def required(source, optional=()):
    def read(method, *params):
        v = source(method, *params)
        if v is None and method not in optional:
            if method in ("eth_getCode", "eth_getBalance", "eth_getTransactionCount"):
                raise Gap("state-unavailable")
            if method in ("eth_getBlockByNumber", "eth_blockNumber", "eth_chainId"):
                raise Gap("header-or-chain-unavailable")
            raise Gap("transaction-or-receipt-unavailable")
        return v
    return read


def issue(error):
    if isinstance(error, Gap):
        return "partial", str(error)
    if str(error) == "incomplete history":
        return "partial", "history-incomplete"
    if str(error) in ("outside historical fee schedule", "unexpected fee components",
                      "unsupported transaction type", "unsupported boundary"):
        return "held", "unsupported-fee-or-block"
    if str(error) in ("additional internal movement unsupported", "unsupported withdrawal shape",
                      "withdrawal block is not isolated", "expected one withdrawal"):
        return "held", "unsupported-execution"
    if str(error) == "Base balance verification requires pycryptodome":
        raise error
    return "held", "conflicting-or-invalid-evidence"


def token_pair(spec, tapes):
    consistency(tapes)
    token = dict(spec, version="base-weth/1")
    blocks, rpc = base_packet.observations(token, tapes["history"])
    optional = ("eth_getLogs", "eth_getStorageAt", "eth_getCode", "eth_getTransactionCount")
    pair = base_weth.review(token, blocks, required(rpc, optional))
    base_packet.check_prefix(*pair)
    for window in pair:
        a, b = window["start"], window["end"]
        check(b["timestamp"] - a["timestamp"] == 2*(b["height"] - a["height"]), "Base block timing")
    return pair, rpc


def check_link(window, result):
    check(window["end"]["height"] == result["through"] and
          window["weth"]["selectedWithdrawn"] == result["selectedCredit"] and
          window["senderFees"]["total"] == result["totalFees"], "unbound native window")
    for key, point in (("start", result["checkpoints"][0]), ("end", result["checkpoints"][-1])):
        check(all(point[k] == window[key][k] for k in ("height", "blockHash", "timestamp", "nonce")),
              "checkpoint mismatch")


def evaluate(spec, tapes):
    try:
        windows, token_rpc = token_pair(spec, tapes)
    except (ValueError, TypeError, LookupError) as error:
        status, reason = issue(error)
        return [(status, [reason], None, None)] * 2
    outcomes = []
    for window in windows:
        reasons = [GAPS[item] for item in window["missing"]]
        if "native" not in tapes:
            reasons.append("native-not-supplied")
        if reasons:
            outcomes.append(("partial", reasons, window, None))
            continue
        try:
            blocks, rpc = base_packet.observations(spec, tapes["native"], request=base_native.query)
            # A header in either tape cannot override a differing historical block.
            for block in blocks:
                h = block["header"]
                n = base_weth.qty(h["number"])
                if n > window["end"]["height"]:
                    break
                observed = token_rpc("eth_getBlockByNumber", hex(n), False)
                if observed:
                    check(observed["hash"] == h["hash"] and
                          base_weth.qty(observed["timestamp"]) == base_weth.qty(h["timestamp"]),
                          "conflicting index header")
            result = base_native.evidence(spec, window, blocks,
                                          required(rpc, ("eth_getTransactionCount",)), token_rpc)
            check_link(window, result)
            first = outcomes[0][3] if outcomes else None
            if first:
                old = first["ledger"]
                check(result["ledger"][:len(old)] == old and
                      first["withdrawalLog"] == result["withdrawalLog"], "native prefix")
            outcomes.append(("reconciled", [], window, result))
        except (ValueError, TypeError, LookupError) as error:
            status, reason = issue(error)
            outcomes.append((status, [reason], window, None))
    return outcomes


def project(spec, height, outcome, previous, pin):
    status, reasons, window, eth = outcome
    clock = None
    token = costs = subset = link = None
    if window:
        check(window["end"]["height"] == height, "cutoff mismatch")
        clock = datetime.fromtimestamp(window["end"]["timestamp"], timezone.utc).isoformat()
        token = {key: window["weth"][key] for key in WETH}
        token.update(credits=len(window["weth"]["credits"]), contract=spec["asset"],
                     status=window["status"], unit="raw WETH")
        costs, subset = window["senderFees"], window["senderFeesOnSelectedTx"]
    native = None
    if eth:
        native = {key: eth[key] for key in ETH}
        native.update(unit="ETH wei", nextStatus=eth["nextStatus"], nextWallet=eth["nextWallet"])
        link = dict(**eth["withdrawalLog"], path=eth["traceAddress"],
                    event=eth["withdrawalEvent"], execution=eth["internalTrace"],
                    external=eth["externalValues"])
    return dict(version="base-pair-snapshot/1", notice=WARNING, chainId=8453, wallet=spec["wallet"],
                packetPin=pin, previousSnapshot=previous, through=height, throughUTC=clock,
                status=status, reasons=reasons, weth=token, eth=native, withdrawal=link,
                senderFeesWei=costs, selectedTransactionFeesWei=subset,
                upstreamConversion=None, combinedPrincipal=None)


def changes(a, b, keys):
    if a is None or b is None:
        return None
    return {k: None if None in (a[k], b[k]) else str(int(b[k])-int(a[k])) for k in keys}


def compare(a, b, pin):
    check(a["packetPin"] == b["packetPin"] == pin and a["wallet"] == b["wallet"] and
          a["through"] < b["through"], "incompatible observations")
    states = {"early": a["status"], "update": b["status"]}
    status = next(k for k in ("held", "partial", "reconciled") if k in states.values())
    # Never subtract a missing or disputed baseline. A verified token pair can stand alone.
    token = changes(a["weth"], b["weth"], [*WETH, "credits"])
    costs = changes(a["senderFeesWei"], b["senderFeesWei"], [*COST, "attempted", "failed"])
    subset = changes(a["selectedTransactionFeesWei"], b["selectedTransactionFeesWei"], COST)
    native = changes(a["eth"], b["eth"], ETH)
    if native is not None:
        check(status == "reconciled", "invalid native status")
        check(a["withdrawal"] == b["withdrawal"] and native["selectedCredit"] == "0", "anchor changed")
    return dict(version="base-pair-comparison/1", notice=WARNING, chainId=8453, packetPin=pin,
                observations=states, status=status, cutoffs=[a["through"], b["through"]],
                wethRaw=token, ethWei=native, senderFeesWei=costs, selectedTransactionFeesWei=subset,
                combinedPrincipal=None)


def markdown(rows, diff):
    lines = ["# Base historical comparison", "", WARNING, "", f'Paired review · {diff["status"]}', ""]
    for name, row in zip(("Early", "Update"), rows):
        lines.append(f'{name} through {row["through"]} · {row["throughUTC"] or "time unknown"} · '
                     f'{row["status"]} ' + ", ".join(row["reasons"]))
        lines.append("")
    lines += ["| Measure | Early | Update | Change |", "|---|---:|---:|---:|"]
    for asset, delta, title, keys in [
            ("weth", "wethRaw", "WETH raw", ["credits", *WETH]),
            ("eth", "ethWei", "ETH wei", ETH[:-1]),
            ("senderFeesWei", "senderFeesWei", "Sender fees in wei", ["attempted", "failed", *COST]),
            ("selectedTransactionFeesWei", "selectedTransactionFeesWei", "Selected tx subset in wei", ["total"])]:
        for key in keys:
            cells = [(row[asset] or {}).get(key) for row in rows] + [(diff[delta] or {}).get(key)]
            text = " | ".join(str(v) if v is not None else "unknown" for v in cells)
            lines.append(f"| {title} · {key} | {text} |")
    lines += ["", "Counts are credits, attempts and failures. Amounts use raw units.",
              "Partial WETH entries show observed records only. Unknown amounts stay out of changes.",
              "The selected withdrawal becomes the ETH credit once. Never add the two asset balances.",
              "Sender fees include failed attempts. Selected transaction fees and ETH allocated to fees",
              "are overlapping views of sender costs. Do not add them to the sender total.", "",
              "Selected credits leave first, oldest first. ETH fees precede the withdrawal credit or payment.",
              "This convention proves neither coin identity nor upstream conversion. Only direct payments",
              "are checked. No qualifying payment observed does not rule out other activity.", ""]
    for name, row in zip(("Early", "Update"), rows):
        if row["eth"]:
            link = row["withdrawal"]
            tx = link["tx"]
            lines += [f'{name} · [{tx}](https://basescan.org/tx/{tx}) · log {link["log"]} Confirmed · '
                      f'trace [0] Probable · next wallet {row["eth"]["nextStatus"]}.', ""]
    return "\n".join(lines)+"\n"


def review(root, stage, spec, pin, children, inventory):
    tapes, attempts = inputs(root, spec, children)
    pair = evaluate(spec, tapes)
    snapshots, previous = [], None
    for name, height, outcome in zip(("early", "update"), spec["cutoffs"], pair):
        status, reasons, window, native = outcome
        target = stage/name/"check"
        target.mkdir(parents=True)
        snapshot = project(spec, height, outcome, previous, pin)
        write(target/"snapshot.json", snapshot)
        previous = sha((target/"snapshot.json").read_bytes())
        snapshots.append(snapshot)
        write(stage/name/"decision.json", dict(version="base-pair-decision/1", notice=WARNING,
              status=status, reasons=reasons, packetPin=pin, through=height, captureStatuses=attempts,
              historicalAvailability="unknown", assetEvidence="pinned historical records"))
        if window:
            write(target/"weth.json", dict(version="base-weth-observation/1", notice=WARNING,
                  chainId=8453, wallet=spec["wallet"], asset=spec["asset"], **window))
        if native:
            write(target/"native.json", native)
    diff = compare(*snapshots, pin)
    write(stage/"comparison.json", dict(diff, snapshotPins=[snapshots[1]["previousSnapshot"], previous]))
    (stage/"comparison.md").write_text(markdown(snapshots, diff))
    (stage/"REVIEW.md").write_text(
        f'# Private Base review · {diff["status"]}\n\n{WARNING}\n\n'
        'See comparison.md for both observations and any gaps. Each decision.json lists historical '
        'capture statuses across both windows. See check/snapshot.json for scoped totals and check/ '
        'for supporting ledgers where available. No historical publication time is established.\n')
    write(stage/"manifest.json", dict(version="base-pair-review/1", notice=WARNING, packetPin=pin,
          status=diff["status"], observations=diff["observations"], outputs=inventory(stage)))
    return diff["status"]
