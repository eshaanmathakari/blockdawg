"""Multi-incident blind Replay Arena runner (`arena-scorecard/1`).

Pure Python 3.12 stdlib. Scores one or more `(incident_id, window, report_path)`
entries against external `answer-key/1` files held outside the repository
(`--keys-dir`). Enforces the `< 10 minutes` wall-clock budget and NEVER emits
raw answer-key addresses in the public JSON or Markdown scorecard.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any, Mapping, Sequence

try:
    from .real_scorecard import (
        canonical_json,
        score_report,
        sha256_hex,
    )
except ImportError:
    from real_scorecard import (
        canonical_json,
        score_report,
        sha256_hex,
    )

ARENA_SCORECARD_VERSION = "arena-scorecard/1"
MAX_BUDGET_MS = 600_000  # 10 minutes


def _require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def _safe_key_path(keys_dir: Path, key_file: str) -> Path:
    _require(isinstance(key_file, str) and bool(key_file.strip()), "key_file must be non-empty")
    rel = Path(key_file)
    _require(not rel.is_absolute(), f"absolute key_file rejected: {key_file!r}")
    root = keys_dir.resolve()
    resolved = (root / rel).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"key_file escapes keys_dir: {key_file!r}") from exc
    if not resolved.exists() or not resolved.is_file():
        raise FileNotFoundError(f"answer key not found: {key_file!r}")
    return resolved


def _extract_out_of_coverage(report: Mapping[str, Any], card: Mapping[str, Any]) -> list[str]:
    chains = set(str(c) for c in (card.get("outOfCoverageChains") or []))
    for m in ("fifo", "haircut"):
        gap = (report.get("methods", {}).get(m, {}).get("coverageGaps") or {}).get("out_of_coverage_chain") or {}
        for acct in gap.get("accounts") or []:
            if isinstance(acct, Mapping):
                label = acct.get("chain") or acct.get("reason")
                if label:
                    chains.add(str(label))
        for ch in gap.get("chains") or []:
            chains.add(str(ch))
    return sorted(chains)


def _summarize_entry(
    entry: Mapping[str, Any],
    report: Mapping[str, Any],
    card: Mapping[str, Any],
    wall_ms: int,
) -> dict[str, Any]:
    """Build a strictly redacted aggregate row containing ZERO raw answer-key addresses."""
    fifo = card["methods"]["fifo"]
    haircut = card["methods"]["haircut"]
    out_of_cov = _extract_out_of_coverage(report, card)
    return {
        "incidentId": str(entry["incident_id"]),
        "window": str(entry["window"]),
        "chainId": card["chainId"],
        "asset": card["asset"],
        "sliceSha256": card["sliceSha256"],
        "reportSha256": card["reportSha256"],
        "answerKeySha256": card["answerKeySha256"],
        "scorecardSha256": card["scorecardSha256"],
        "fifoCoveragePct": fifo["valueWeightedTerminalCoverage"]["percent"],
        "fifoCoverageFraction": fifo["valueWeightedTerminalCoverage"]["fraction"],
        "haircutCoveragePct": haircut["valueWeightedTerminalCoverage"]["percent"],
        "haircutCoverageFraction": haircut["valueWeightedTerminalCoverage"]["fraction"],
        "fifoConserved": fifo["conserved"],
        "haircutConserved": haircut["conserved"],
        "nonCircularGtRecallPct": fifo["endpointRecall"]["nonCircular"]["percent"],
        "nonCircularGtRecallFraction": fifo["endpointRecall"]["nonCircular"]["fraction"],
        "nonCircularGtCoveragePct": fifo["groundTruthTerminalCoverage"]["nonCircular"]["percent"],
        "clusterRecallPct": fifo["intermediateClusterRecall"]["percent"],
        "clusterRecallFraction": fifo["intermediateClusterRecall"]["fraction"],
        "clusterMatchedCount": len(fifo["intermediateClusterRecall"]["matched"]),
        "clusterTotalCount": int(fifo["intermediateClusterRecall"]["denominator"]),
        "falseAttributionCount": card["falseAttributionCount"],
        "circularLabelsDetected": card["circularity"]["circularLabelsDetected"],
        "fifoUnservedRpcPct": fifo["coverageGaps"]["unserved_by_rpc"]["shareOfPrincipal"]["percent"],
        "haircutUnservedRpcPct": haircut["coverageGaps"]["unserved_by_rpc"]["shareOfPrincipal"]["percent"],
        "firstTerminalBlockDelta": fifo.get("firstTerminalBlockDelta"),
        "outOfCoverageChains": out_of_cov,
        "externalSanityNeedsExplanation": (
            card["externalSanity"]["needsExplanation"] if card.get("externalSanity") else None
        ),
        "auditSampleCount": len(card.get("sampleAuditEdges") or []),
        "wallMs": wall_ms,
    }


def run_arena(
    manifest: Mapping[str, Any],
    keys_dir: Path | str,
    *,
    manifest_dir: Path | None = None,
    budget_ms: int = MAX_BUDGET_MS,
) -> dict[str, Any]:
    """Score all manifest entries against external keys and emit redacted arena-scorecard/1."""
    _require(isinstance(manifest, Mapping), "arena manifest must be a JSON object")
    entries = manifest.get("entries") or manifest.get("cases")
    _require(isinstance(entries, list) and bool(entries), "arena manifest requires non-empty 'entries' list")
    _require(type(budget_ms) is int and budget_ms > 0, "budget_ms must be positive int")

    kdir = Path(keys_dir)
    _require(kdir.exists() and kdir.is_dir(), f"keys_dir does not exist: {kdir}")
    base_dir = manifest_dir.resolve() if manifest_dir is not None else Path.cwd()

    t_start = time.perf_counter_ns()
    rows: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for entry in entries:
        _require(isinstance(entry, Mapping), "manifest entry must be an object")
        inc_id = str(entry.get("incident_id") or "").strip()
        window = str(entry.get("window") or "").strip()
        _require(bool(inc_id) and bool(window), "entry requires non-empty incident_id and window")
        _require((inc_id, window) not in seen_pairs, f"duplicate (incident_id, window): {(inc_id, window)}")
        seen_pairs.add((inc_id, window))

        report_raw = entry.get("report_path")
        _require(isinstance(report_raw, str) and bool(report_raw.strip()), f"missing report_path for {inc_id}/{window}")
        rpath = Path(report_raw)
        if not rpath.is_absolute():
            rpath = (base_dir / rpath).resolve()
        if not rpath.exists() or not rpath.is_file():
            raise FileNotFoundError(f"report not found for {inc_id}/{window}: {report_raw}")

        key_file = entry.get("key_file") or f"{inc_id}.key.json"
        kpath = _safe_key_path(kdir, str(key_file))

        t0 = time.perf_counter_ns()
        report = json.loads(rpath.read_text(encoding="utf-8"))
        key = json.loads(kpath.read_text(encoding="utf-8"))
        card = score_report(report, key)
        elapsed_ms = max(0, (time.perf_counter_ns() - t0) // 1_000_000)
        if type(entry.get("wall_ms")) is int and entry["wall_ms"] >= 0:
            elapsed_ms = entry["wall_ms"]
        rows.append(_summarize_entry(entry, report, card, elapsed_ms))

    total_wall_ms = max(0, (time.perf_counter_ns() - t_start) // 1_000_000)
    rows.sort(key=lambda r: (r["incidentId"], r["window"]))

    total_false_attr = sum(r["falseAttributionCount"] for r in rows)
    any_circular = any(r["circularLabelsDetected"] for r in rows)
    all_conserved = all(r["fifoConserved"] and r["haircutConserved"] for r in rows)
    within_budget = total_wall_ms <= budget_ms

    # Hash deterministic content (excluding wall clock timing so re-runs keep identical pin).
    stable_rows = [{k: v for k, v in r.items() if k != "wallMs"} for r in rows]
    summary_body = {
        "version": ARENA_SCORECARD_VERSION,
        "entryCount": len(rows),
        "totalFalseAttributions": total_false_attr,
        "anyCircularLabels": any_circular,
        "allConserved": all_conserved,
        "budgetMs": budget_ms,
        "entries": stable_rows,
    }
    pin = sha256_hex(canonical_json(summary_body))

    return {
        "version": ARENA_SCORECARD_VERSION,
        "entryCount": len(rows),
        "totalFalseAttributions": total_false_attr,
        "anyCircularLabels": any_circular,
        "allConserved": all_conserved,
        "totalWallMs": total_wall_ms,
        "budgetMs": budget_ms,
        "withinBudget": within_budget,
        "passedIntegrityGates": (total_false_attr == 0 and not any_circular and all_conserved and within_budget),
        "entries": rows,
        "arenaScorecardSha256": pin,
    }


def verify_arena_pin(doc: Mapping[str, Any]) -> bool:
    """Verify the deterministic SHA-256 content pin of an ``arena-scorecard/1`` dict."""
    pin = doc.get("arenaScorecardSha256")
    if not isinstance(pin, str) or doc.get("version") != ARENA_SCORECARD_VERSION:
        return False
    stable_rows = [{k: v for k, v in r.items() if k != "wallMs"} for r in (doc.get("entries") or [])]
    body = {
        "version": doc["version"],
        "entryCount": doc["entryCount"],
        "totalFalseAttributions": doc["totalFalseAttributions"],
        "anyCircularLabels": doc["anyCircularLabels"],
        "allConserved": doc["allConserved"],
        "budgetMs": doc["budgetMs"],
        "entries": stable_rows,
    }
    return sha256_hex(canonical_json(body)) == pin


def render_arena_markdown(doc: Mapping[str, Any]) -> str:
    """Render a clean, address-free Markdown leaderboard table for PR / Step Summary."""
    lines = [
        "# BlockDawg Real-Hack Replay Arena Scorecard",
        "",
        f"- **Version:** `{doc['version']}`",
        f"- **Entries scored:** `{doc['entryCount']}`",
        f"- **Integrity gates passed:** `{doc['passedIntegrityGates']}` "
        f"(false attributions=`{doc['totalFalseAttributions']}`, circular=`{doc['anyCircularLabels']}`, "
        f"all conserved=`{doc['allConserved']}`, within 10m budget=`{doc['withinBudget']}`)",
        f"- **Total wall time:** `{doc['totalWallMs']} ms` (budget `{doc['budgetMs']} ms`)",
        f"- **Arena Scorecard SHA-256:** `{doc['arenaScorecardSha256']}`",
        "",
        "| Incident | Window | FIFO Cov | Haircut Cov | Non-Circ GT Recall | Cluster Recall | False Attr | Circular | Unserved RPC (FIFO) | Out-of-Cov | Wall ms |",
        "|---|---|---:|---:|---:|---:|---:|:---:|---:|---|---:|",
    ]
    for r in doc["entries"]:
        ooc = ",".join(r["outOfCoverageChains"]) if r["outOfCoverageChains"] else "-"
        lines.append(
            f"| `{r['incidentId']}` | `{r['window']}` "
            f"| {r['fifoCoveragePct'] or 'n/a'} | {r['haircutCoveragePct'] or 'n/a'} "
            f"| {r['nonCircularGtRecallPct'] or 'n/a'} | {r['clusterRecallPct'] or 'n/a'} "
            f"| {r['falseAttributionCount']} | {'YES' if r['circularLabelsDetected'] else 'no'} "
            f"| {r['fifoUnservedRpcPct'] or 'n/a'} | {ooc} | {r['wallMs']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--keys-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--budget-ms", type=int, default=MAX_BUDGET_MS)
    args = parser.parse_args(argv)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    doc = run_arena(
        manifest,
        args.keys_dir,
        manifest_dir=args.manifest.resolve().parent,
        budget_ms=args.budget_ms,
    )
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.markdown:
        print(render_arena_markdown(doc), end="")
    else:
        print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if doc["passedIntegrityGates"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
