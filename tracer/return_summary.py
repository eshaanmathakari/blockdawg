"""Optional, offline documented-return overlay on a newly checked Polygon packet."""
import argparse
from pathlib import Path
import re

import dated
from handoff import exact, read_input, sha
from packet_tokens import by_event, event_link
from reconcile import LIMIT, Tape, load, number, parse, require
from reporting import WARNING, write
from service_summary import percentage
from snapshot import iso, utc


def arguments(parser):
    parser.add_argument("--return-summary", action="store_true",
                        help="Export the latest paired Polygon observation, see RETURNS.md")
    parser.add_argument("--return-source", type=Path, help="Private reviewed designation JSON")
    parser.add_argument("--return-pin", help="Trusted SHA-256 of that source file")


def citation(doc, snap, pin):
    """Validate a pinned operator review. Never infer a designation from ledger activity."""
    exact(doc, "version inputPin chainId caseId asset destination citations", "return source")
    a = snap["accounting"]
    require(doc["version"] == "return-source/1" and doc["inputPin"] == pin and
            doc["caseId"] == snap["caseId"] and doc["chainId"] == snap["chainId"] == 137
            and doc["asset"] == a["asset"], "return incident or selection mismatch")
    dest = doc["destination"]
    require(re.fullmatch("0x[a-f0-9]{40}", dest) and int(dest, 16) and
            all(c["recipient"] != dest for c in a["credits"]), "invalid return destination")
    refs = doc["citations"]
    require(type(refs) is list and 1 <= len(refs) <= 8, "reviewed citation required")
    seen, approved = set(), []
    for r in refs:
        exact(r, "source purpose designation context published reviewedAt firstBlock lastBlock", "citation")
        url = r["source"]
        require(len(url) <= 512 and re.fullmatch(
            r"https://(?:[a-z0-9][a-z0-9-]*[.])+[a-z]{2,63}/[A-Za-z0-9/_-]+", url)
            and url not in seen, "invalid or duplicate public citation")
        seen.add(url)
        require(r["purpose"] == "documented-return" and
                isinstance(r["context"], str) and len(r["context"]) <= 512 and
                re.search(r"\breturn(?:s|ing|ed)?\b", r["context"], re.I) and
                r["designation"].lower() == "polygon: " + dest, "conflicting designation")
        published = utc(r["published"]+"T00:00:00Z")
        require(published <= utc(a["lastBlockTime"]) and
                published <= utc(r["reviewedAt"]) <= utc(snap["asOf"]), "late return evidence")
        require(type(r["firstBlock"]) is type(r["lastBlock"]) is int and
                0 < r["firstBlock"] <= r["lastBlock"] <= a["lastBlock"], "invalid applicable blocks")
        approved.append({k: r[k] for k in ("source", "published", "reviewedAt", "firstBlock", "lastBlock")})
    return dict(destination=dest, citations=approved)


def project(snap, packet_status, pin, doc, services, tape):
    a = snap["accounting"]
    require(snap["chainId"] == 137 and snap["status"] == "reconciled" and a
            and re.fullmatch("0x[a-f0-9]{40}", a["asset"]) and
            len({c["recipient"] for c in a["credits"]}) == 1, "direct Polygon token accounting required")
    src = citation(doc, snap, pin) if doc is not None else None
    dest = src and src["destination"]
    principal, fees = (int(a["totals"][k]) for k in ("principal", "fees"))
    require(principal > 0 and fees >= 0 and
            principal == sum(int(c["raw"]) for c in a["credits"]) == fees+sum(map(int, a["endings"].values())),
            "unbalanced selected principal")
    groups = dated.payments(a)
    evidence = a["tokenEvidence"]
    lookup = by_event(evidence)
    require(len(groups) == len(lookup) <= 5000, "unpaired payment or excessive size")
    classified = {x["address"] for x in services["services"]} if services else set()
    require(dest not in classified, "service and return overlap")
    receipts, rows = {}, []
    origin = a["credits"][0]["recipient"]
    for (tx, loc), p in groups.items():
        require(re.fullmatch(r"log:(0|[1-9][0-9]*)", loc) and p["from"] == origin and
                p["to"] != origin and p["asset"] == a["asset"], "direct log required")
        idx = int(loc[4:])
        ev = lookup[137, tx, idx]
        require((ev["token"], ev["sender"], ev["receiver"], int(ev["raw"]), ev["block"],
                 ev["transactionIndex"]) ==
                (a["asset"], origin, p["to"], int(p["raw"]), p["block"], p["index"]),
                "canonical event disagreement")
        ok = ev["state"] == "match"
        require(ev["state"] in ("match", "conflict", "missing") and
                (not ok or (set(ev["interfaces"]) == {"dRPC", "SQD"} and ev["receiptRecords"])),
                "unverified evidence interface")
        header = tape.rpc("eth_getBlockByNumber", hex(p["block"]), False)
        when = iso(number(header["timestamp"]))
        require(number(header["number"]) == p["block"] and header["hash"] == ev["blockHash"] and
                when <= a["lastBlockTime"], "payment header mismatch")
        receipts[p["to"]] = receipts.get(p["to"], 0) + p["allocated"]
        rows.append(dict(tx=tx, logIndex=idx, block=p["block"], blockTime=when, to=p["to"], raw=str(p["raw"]),
                         allocated=str(p["allocated"]), evidence=ev["state"], confidence=p["confidence"],
                         service=p["to"] in classified))
    require(receipts == {k: int(v) for k, v in a["endings"].items() if k != origin and int(v)},
            "unsupported downstream allocation")
    matched = (packet_status != "held" and snap["reviewStatus"] == "reconciled" and
               evidence["status"] == "matched" and rows and all(p["evidence"] == "match" for p in rows))
    selected = [p for p in rows if p["to"] == dest]
    if selected:
        require(all(all(r["published"] <= p["blockTime"][:10] and
                        r["firstBlock"] <= p["block"] <= r["lastBlock"] for r in src["citations"])
                    for p in selected), "return outside reviewed interval")
    state = ("unavailable" if not src else "withheld" if not matched else
             "credited" if selected else "no-match")
    gross = sum(int(p["raw"]) for p in selected)
    allocated = sum(int(p["allocated"]) for p in selected)
    credited = allocated if state == "credited" else 0
    service = sum(int(p["allocated"]) for p in rows if p["service"])
    require(service == (int(services["supported"]) if services else 0) and
            service+credited+fees <= principal, "duplicate or excess terminal credit")
    return dict(version="return-summary/1", notice=WARNING, chainId=137, caseId=snap["caseId"],
                inputPin=pin, review=packet_status, observation=snap["reviewStatus"], state=state,
                asOf=snap["asOf"], through=a["lastBlockTime"], block=a["lastBlock"], asset=a["asset"],
                source=src, principal=str(principal), fees=str(fees), service=str(service),
                serviceAssessed=services is not None, credited=str(credited),
                share=percentage(credited, principal) if state in ("credited", "no-match") else None,
                gross=str(gross) if src else None, overage=str(gross-allocated) if src else None,
                remaining=str(principal-fees-service-credited), payments=rows)


def markdown(d):
    lines = ["# Documented returns", "", WARNING, "",
             f'Polygon · {d["asset"]} · raw token units · through {d["through"]} · as of {d["asOf"]}',
             f'Packet {d["review"]} · observation {d["observation"]} · return evidence {d["state"]}',
             f'Selected {d["principal"]} · allocated token fees {d["fees"]} · native network fees outside scope.',
             f'Return credit {d["credited"]} · share {d["share"] or "unknown"} · '
             f'service credit {d["service"] if d["serviceAssessed"] else "unassessed"} · other or unresolved {d["remaining"]}.',
             "Traced funds leave first. A payment to a documented address does not establish control, "
             "coin provenance, restitution or actual recovery. No change to service coverage."]
    if d["source"]:
        lines += [f'Address {d["source"]["destination"]} · observed gross {d["gross"]} · '
                  f'outside selection {d["overage"]}.', ""]
        for r in d["source"]["citations"]:
            lines.append(f'- {r["published"]} · reviewed {r["reviewedAt"]} · {r["source"]}')
        for p in d["payments"]:
            if p["to"] == d["source"]["destination"]:
                lines.append(f'- {event_link((137, p["tx"], p["logIndex"]))} · {p["blockTime"]} · gross {p["raw"]} · '
                             f'allocated {p["allocated"]} · {p["confidence"]} · {p["evidence"]}')
    return "\n".join(lines)+"\n"


def wrap(builder, args):
    if not args.return_summary:
        require(args.return_source is args.return_pin is None, "request --return-summary")
        return builder
    require((args.return_source is None) == (args.return_pin is None), "source and pin must accompany each other")
    doc = None
    if args.return_source is not None:
        import packet
        packet.private(args.return_source.absolute().parent)
        raw = read_input(args.return_source, 32_768)
        require(sha(raw) == args.return_pin, "return source digest mismatch")
        doc = parse(raw)
        require(isinstance(doc, dict), "return source object required")

    def run(root, pin, work, stage):
        status = builder(root, pin, work, stage)
        manifest = parse(read_input(stage/"manifest.json"))
        require(manifest["version"] == "review-manifest/2", "paired Polygon packet required")
        folder = stage/("update" if "update" in manifest["observations"] else "early")
        snap = parse(read_input(folder/"check/snapshot.json", LIMIT))
        services = folder/"services.json"
        history = (work/"checks" if "intakePin" in manifest else work)/folder.name/"history"
        require(history.is_dir(), "no checked observation for a return summary")
        digest, saved = load(argparse.Namespace(manifest=history.parent/"scope.json", tape=history,
                                                labels=None, registry=None, events=None))
        require(digest == snap["accounting"]["evidencePin"], "changed capture")
        tape = Tape([r for r in saved["history"] if r["provider"] == "dRPC"], 137)
        data = project(snap, status, pin, doc,
                       parse(read_input(services, LIMIT)) if services.exists() else None, tape)
        data.update(sourcePin=args.return_pin, snapshotPin=sha((folder/"check/snapshot.json").read_bytes()))
        write(stage/"summary.json", data)
        (stage/"SUMMARY.md").write_text(markdown(data))
        for name in ("summary.json", "SUMMARY.md"):
            manifest["outputs"][name] = sha(read_input(stage/name, LIMIT))
        write(stage/"manifest.json", manifest)
        return status
    return run


def show(args):
    if args.return_summary:
        path = args.out/"summary.json"
        data = parse(read_input(path, LIMIT))
        print("Documented return", data["state"], data["credited"], "/", data["principal"],
              data["asset"], "share", data["share"] or "unknown", "summaryPin", sha(path.read_bytes()))
