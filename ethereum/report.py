"""Private read-only Ethereum transaction report. No application imports."""
import argparse
import hashlib
import json
from pathlib import Path

from capture import collect
from evidence import analyze, validate_seed


def encode(data):
    return json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n"


def markdown(report):
    r = report
    cutoff = r["cutoff"]
    label = "unknown"
    if cutoff:
        pos = cutoff["position"] if cutoff["position"] is not None else "end of block"
        label = f'{cutoff["block"]} / {pos} inclusive'
    lines = [f'# {r["case"]} · Ethereum · private v{r["revision"]}', "",
             f'**{r["status"]}** · {r["mode"]} · cutoff {label}', "",
             f'[Incident lead]({r["scope"]["lead"]}) · [seed](https://etherscan.io/tx/{r["scope"]["tx"]})',
             "", 'Account under review ' + r["scope"]["focus"], "",
             "## Limits and missing evidence", "", r["pagination"], "",
             *["- " + s for s in r["issues"] + r["boundaries"]],
             "", "## Observed account totals in wei", "",
             *[f"- {k} {v}" for k, v in r["totals"].items()],
             "", *[f"- {k} {v}" for k, v in r["balances"].items()]]
    for key, label in (("ledger", "Included movements"), ("excluded", "Outside cutoff")):
        lines.extend(["", "## " + label, ""])
        for m in r[key]:
            lines.extend([f'- [{m["id"]}]({m["link"]}) · {m["block"]} / {m["position"]} · {m["relation"]}',
                          f'  - {m["source"]} → {m["target"]} · {m["raw"]} raw {m["asset"]}',
                          '  - Records ' + ", ".join(m["sources"])])
    lines.extend(["", "## Execution costs", ""])
    for f in r["fees"]:
        lines.append(f'- [{f["tx"]}]({f["link"]}) · payer {f["payer"]} · {f["wei"]} wei fee · {f["outerWei"]} outer wei')
    lines.extend(["", "## Withheld transactions", ""])
    for x in r["rejected"]:
        lines.append(f'- [{x["tx"]}]({x["link"]}) · {x["reason"]}')
    lines.extend(["", "## Provenance", "", "Capture SHA-256 " + r["captureSha256"],
                  "", "See capture.json for source parameters and the selected response fields.", ""])
    for k, v in sorted(r["sources"].items()):
        lines.append(f'- {k} · {v.get("url", v.get("provider"))} · {v.get("sha256", "unavailable")}')
    return "\n".join(lines + ["", "## Corrections", "", "Initial private revision. No corrections.", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--live", type=Path, help="public seed manifest")
    group.add_argument("--replay", type=Path, help="saved capture")
    parser.add_argument("--end", action="store_true", help="include the rest of the final block in a saved window")
    parser.add_argument("--out", type=Path, required=True, help="new directory")
    args = parser.parse_args()
    data = json.loads((args.live or args.replay).read_text())
    if args.live:
        validate_seed(data)
    args.out.mkdir(parents=True, exist_ok=False, mode=0o700)
    bundle = collect(data) if args.live else data
    capture = encode(bundle)
    (args.out / "capture.json").write_text(capture)
    report = analyze(bundle, args.end)
    report["captureSha256"] = hashlib.sha256(capture.encode()).hexdigest()
    (args.out / "report.v1.json").write_text(encode(report))
    (args.out / "report.v1.md").write_text(markdown(report))
    (args.out / "ledger.jsonl").write_text("".join(
        json.dumps(m, sort_keys=True) + "\n" for m in report["ledger"]))
    print(encode({k: report[k] for k in ("status", "cutoff", "totals", "issues", "balances")}), end="")
    print("movements", len(report["ledger"]), "excluded", len(report["excluded"]))
    # Held observations are replayable, never an implicit success.
    return 2 if report["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
