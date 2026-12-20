"""Verify a private two-observation packet and export a small, local-only comparison."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

import dated
import packet
import packet_tokens
from handoff import read_input, sha
from reconcile import LIMIT, number, parse, require
from reporting import WARNING
from snapshot import compare, utc

MAX_BYTES = 8_000_000
HASH = r"0x[0-9a-f]{64}"
PIN = r"[0-9a-f]{64}"


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def checked(root, path, pins):
    # Callers provide fixed relative names. Never resolve a name from a manifest.
    data = read_input(root/path, LIMIT)
    require(sha(data) == pins[path], "packet file changed")
    return parse(data)


def payments(a, chain):
    events = a.get("tokenEvidence")
    reviews = packet_tokens.by_event(events) if events is not None else {}
    groups = dated.payments(a)
    parts = Counter((m["tx"], m["location"]) for m in a["movements"])
    require(sum(parts.values()) == a["allocations"] <= 50000 and len(groups) <= 10000
            and all(number(m["amount"]) > 0 and 1 <= number(m["origin"]) <= len(a["credits"])
                    for m in a["movements"]), "invalid allocations")
    rows = []
    for (tx, location), p in groups.items():
        require(re.fullmatch(HASH, tx) and p["asset"] == a["asset"] and p["block"] <= a["lastBlock"]
                and p["confidence"] in ("Probable", "Confirmed") and re.fullmatch(
                    "outer" if chain == 1 else "log:(0|[1-9][0-9]{0,9})", location), "payment identity")
        state = None
        if events is not None:
            e = reviews.pop((chain, tx, int(location[4:])))
            state = e["state"]
            require(state in ("match", "missing", "conflict") and
                    (e["block"], e["transactionIndex"], e["token"], e["sender"], e["receiver"], number(e["raw"])) ==
                    (p["block"], p["index"], p["asset"], p["from"], p["to"], number(p["raw"])), "event mismatch")
        rows.append(dict(tx=tx, location=location, block=p["block"], raw=str(number(p["raw"])),
                         allocated=str(p["allocated"]), parts=parts[tx, location], confidence=p["confidence"],
                         event=state))
    require(not reviews and Counter(r["confidence"] for r in rows) == Counter(a["counts"]), "counts")
    if events is not None:
        counts = Counter(r["event"] for r in rows)
        state = ("conflict" if counts["conflict"] else "missing" if counts["missing"] else
                 "matched" if rows else "no payments")
        require(chain == 137 and events["status"] == state and counts == Counter(events["counts"]), "event totals")
    return rows


def project(root, name, m, snap):
    a = snap["accounting"]
    decision = checked(root, name+"/decision.json", m["outputs"])
    status = m["observations"][name]
    require(snap["notice"] == decision["notice"] == WARNING and
            decision["status"] == status == snap.get("reviewStatus", snap["status"])
            and status in ("held", "reconciled") and decision["asOf"] == snap["asOf"]
            and snap["version"] in ("historical-snapshot/1", "historical-snapshot/2"), "observation")
    asof = utc(snap["asOf"])
    out = dict(pin=m["outputs"][name+"/check/snapshot.json"], previous=snap["previous"],
               status=status, asOf=snap["asOf"], data=None)
    if a is None:
        require(status == snap["status"] == "held" and not decision["sourceEvidence"], "unavailable")
        return out
    token = snap["chainId"] == 137
    paired = snap["version"] == "historical-snapshot/2"
    require(snap["status"] == "reconciled" and paired == ("tokenEvidence" in a)
            and (not paired or token) and a["credits"] == decision["sourceEvidence"]
            and 1 <= len(a["credits"]) <= 64 and decision["evidencePin"] == a["evidencePin"]
            and re.fullmatch(PIN, a["evidencePin"]) and utc(a["lastBlockTime"]) <= utc(a["cutoff"]) <= asof
            and (re.fullmatch(r"0x[a-f0-9]{40}", a["asset"]) if token else a["asset"] == "ETH"),
            "accounting or cutoff")
    latest = max(c["documentedBy"] for c in a["credits"])
    path = name+"/intake-audit.json"
    if path in m["outputs"]:
        audit = checked(root, path, m["outputs"])
        require(utc(audit["sourcesBy"]) <= asof and audit["ledgerBlock"] == a["lastBlock"],
                "source unavailable")
        latest = max(latest, audit["sourcesBy"])
    require(all(utc(c["blockTime"]) <= utc(c["documentedBy"]) <= asof and c["asset"] == a["asset"]
                and c["block"] <= a["lastBlock"] for c in a["credits"]), "source eligibility")
    rows = payments(a, snap["chainId"])
    if paired:
        require((status == "reconciled") == (a["tokenEvidence"]["status"] == "matched"), "review status")
    totals = a["totals"]
    principal, fees = number(totals["principal"]), number(totals["fees"])
    retained = number(totals["retained"]) if token else 0
    unresolved = number(totals["unclassified" if token else "unresolved"])
    require(principal == sum(number(c["raw"]) for c in a["credits"]) > 0 and
            principal == fees+retained+unresolved == fees+sum(number(v) for v in a["endings"].values())
            and (not token or fees == 0) and number(totals["labelled"]) == 0, "conservation")
    service = None
    path = name+"/services.json"
    if path in m["outputs"]:
        s = checked(root, path, m["outputs"])
        require(status == "reconciled" and s["notice"] == WARNING and s["knowledgeCutoff"] == snap["asOf"]
                and s["registryPin"] == m["registryPin"] and s["observedThrough"] == a["cutoff"]
                and s["block"] == a["lastBlock"] and number(s["fees"]) == fees and
                number(s["supported"])+number(s["unknown"])+fees == principal, "service balance")
        if s["supportedShare"] is not None:
            require(s["supportedShare"] == f'{s["supported"]}/{principal}', "dated fraction")
            service = str(number(s["supported"]))
        else:
            require(number(s["supported"]) == 0, "missing service fraction")
    out["data"] = dict(asset=a["asset"], block=a["lastBlock"], through=a["lastBlockTime"],
                       sourceTime=latest, evidence=a["evidencePin"], creditPin=sha(encode(a["credits"])),
                       credits=len(a["credits"]), principal=str(principal), fees=str(fees),
                       retained=str(retained) if token else None, unresolved=str(unresolved), service=service,
                       events=paired, payments=rows)
    return out


def export(root, pin):
    packet.private(root)
    raw = read_input(root/"manifest.json")
    require(sha(raw) == pin, "manifest mismatch")
    m = parse(raw)
    files = packet.inventory(root)
    require(files.pop("manifest.json") == pin and files == m["outputs"]
            and m["version"] in {"review-manifest/"+str(n) for n in range(1, 5)}
            and m["notice"] == WARNING and set(m["observations"]) == {"early", "update"}
            and re.fullmatch(PIN, m["packetPin"]), "packet inventory")
    names = ("early", "update")
    a, b = [checked(root, n+"/check/snapshot.json", files) for n in names]
    require(a["revision"] == 1 and b["revision"] == 2 and a["previous"] is None
            and b["previous"] == files["early/check/snapshot.json"] and utc(a["asOf"]) < utc(b["asOf"])
            and type(a["chainId"]) is int and a["chainId"] in (1, 137)
            and all(a[k] == b[k] for k in ("version", "caseId", "chainId", "marker", "windowSeconds"))
            and a.get("basis") == b.get("basis") in (None, "Reviewed retrieval")
            and compare(a, b) == b["change"], "revision lineage")
    first, last = [project(root, n, m, s) for n, s in zip(names, (a, b))]
    states = [first["status"], last["status"]]
    conflict = any(p["event"] == "conflict" for item in (first, last) if item["data"]
                   for p in item["data"]["payments"])
    status = "held" if conflict or states == ["held"]*2 else "partial" if "held" in states else "reconciled"
    require(status == m["status"], "packet status")
    if first["data"] and last["data"]:
        for k in ("creditPin", "principal", "asset"):
            require(first["data"][k] == last["data"][k], "selection changed")
        diff = checked(root, "comparison.json", files)
        require(diff["packetPin"] == m["packetPin"] and diff["chainId"] == a["chainId"]
                and diff["asset"] == first["data"]["asset"] and diff["delta"]["newPayments"] ==
                len(last["data"]["payments"])-len(first["data"]["payments"]), "payment comparison")
        if first["data"]["events"]:
            review = packet_tokens.revision(a["accounting"]["tokenEvidence"], b["accounting"]["tokenEvidence"])
            require(all(diff["tokenReview"][k] == v for k, v in review.items()), "event comparison")
    result = encode(dict(version="revision-view/1", notice=WARNING, chain=a["chainId"], manifest=pin,
                         basis="retrieval" if a.get("basis") else "archive", status=status, early=first, update=last))
    require(len(result) <= MAX_BYTES, "export too large")
    return result


def run(root, pin, out):
    root, out = root.absolute(), out.absolute()
    packet.private(out.parent)
    require(out.suffix == ".json" and not out.is_relative_to(root) and not out.is_symlink(), "separate output")
    result = export(root, pin)
    with out.open("xb") as f:
        f.write(result)
    return sha(result)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--packet", type=Path, required=True)
    cli.add_argument("--pin", required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    try:
        print(run(args.packet, args.pin, args.out))
    except (OSError, ValueError, TypeError, LookupError, ArithmeticError, RecursionError, AttributeError):
        print("Cannot export. Check the manifest pin, complete paired packet and fresh private path.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
