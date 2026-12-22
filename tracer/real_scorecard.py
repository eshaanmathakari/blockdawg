"""Independent, blind-key real-hack forensic scorecard (`real-hack-scorecard/1`).

Pure Python 3.12 stdlib. Uses exact integer and ``Fraction`` arithmetic for all
value-weighted coverage, recall, and sanity-check metrics — zero binary floats
in accounting or ratio math.

Enforces strict separation between the tracing engine (``dual_accounting.py``)
and the ground-truth answer key (``answer-key/1`` stored outside the repo):
- Verifies canonical SHA-256 pins on both report and answer key.
- Detects circular labels (overlapping ``keySetId`` or exact citation URLs) and
  reports ``overall`` vs ``nonCircular`` coverage and recall separately.
- Flags any unsourced terminal attribution or category contradiction.
- Exports a deterministic seeded sample of up to 30 edges for human audit.
"""
from __future__ import annotations

import argparse
from datetime import date
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import random
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

try:
    from .networks import NETWORKS
except ImportError:
    from networks import NETWORKS

ANSWER_KEY_VERSION = "answer-key/1"
REPORT_VERSION = "dual-trace-report/1"
SCORECARD_VERSION = "real-hack-scorecard/1"
CATEGORIES = frozenset({
    "mixer",
    "exchange",
    "bridge",
    "coinjoin",
    "sanctioned_service",
    "defi_pool",
})
GAP_BUCKETS = (
    "unserved_by_rpc",
    "unknown_service",
    "still_in_wallet",
    "hop_limit",
    "gas_fees",
    "out_of_coverage_chain",
)

_ADDR_RE = re.compile(r"^0x[0-9a-f]{40}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_UINT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_POS_UINT_RE = re.compile(r"^[1-9][0-9]*$")


def canonical_json(obj: Any) -> bytes:
    """Serialize *obj* to deterministic canonical JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    """Return lowercase SHA-256 hex digest of bytes or UTF-8 string."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _norm_addr(value: Any, name: str = "address") -> str:
    _require(isinstance(value, str), f"invalid {name}: expected string")
    low = value.strip().lower()
    _require(bool(_ADDR_RE.fullmatch(low)), f"invalid {name}: {value!r}")
    return low


def _is_https_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s.startswith("https://"):
        return False
    parsed = urlsplit(s)
    return bool(parsed.hostname)


def _norm_url(value: str) -> str:
    """Normalize HTTPS URL for overlap checking (strip fragment & trailing slash)."""
    parsed = urlsplit(value.strip())
    path = parsed.path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    return f"https://{parsed.netloc.lower()}{path}{query}"


def _valid_iso_date(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    s = value.strip()
    try:
        date.fromisoformat(s[:10] if "T" in s else s)
        return True
    except ValueError:
        return False


def _uint(value: Any, name: str = "amount", *, positive: bool = False) -> int:
    _require(not isinstance(value, (bool, float)), f"{name} must never be bool/float")
    if type(value) is int:
        _require(value >= (1 if positive else 0), f"{name} out of range: {value}")
        return value
    _require(isinstance(value, str), f"invalid {name}: {value!r}")
    pat = _POS_UINT_RE if positive else _UINT_RE
    _require(bool(pat.fullmatch(value)), f"invalid {name}: {value!r}")
    return int(value)


def _to_fraction(value: Any, name: str = "fraction") -> Fraction:
    _require(not isinstance(value, (bool, float)), f"{name} must never be bool/float")
    if isinstance(value, Fraction):
        return value
    if type(value) is int:
        return Fraction(value)
    if isinstance(value, str):
        s = value.strip()
        if "/" in s:
            num_s, den_s = s.split("/", 1)
            return Fraction(_uint(num_s.strip(), f"{name}.num"), _uint(den_s.strip(), f"{name}.den", positive=True))
        return Fraction(_uint(s, name))
    raise ValueError(f"invalid {name}: {value!r}")


def _format_pct(frac: Fraction, decimals: int = 4) -> str:
    """Format an exact Fraction as a percentage string with zero binary float math."""
    scale = 10 ** decimals
    scaled = frac * 100 * scale
    # Round half away from zero using exact integer division.
    sign = "-" if scaled < 0 else ""
    abs_scaled = abs(scaled)
    whole_scaled = (abs_scaled.numerator + abs_scaled.denominator // 2) // abs_scaled.denominator
    whole, rem = divmod(whole_scaled, scale)
    return f"{sign}{whole}.{rem:0{decimals}d}%"


def _metric(num: int | Fraction, den: int | Fraction) -> dict[str, Any]:
    num_f = num if isinstance(num, Fraction) else Fraction(num)
    den_f = den if isinstance(den, Fraction) else Fraction(den)
    if den_f == 0:
        return {
            "numerator": str(num_f),
            "denominator": str(den_f),
            "fraction": None,
            "percent": None,
        }
    ratio = num_f / den_f
    return {
        "numerator": str(num_f),
        "denominator": str(den_f),
        "fraction": f"{ratio.numerator}/{ratio.denominator}",
        "percent": _format_pct(ratio),
    }


def _verify_optional_pin(data: Mapping[str, Any], field: str, version: str) -> str:
    pin = data.get(field)
    body = {k: v for k, v in data.items() if k != field}
    computed = sha256_hex(canonical_json(body))
    if pin is not None:
        _require(isinstance(pin, str) and bool(_HASH_RE.fullmatch(pin)), f"invalid {field}")
        _require(data.get("version") == version, f"expected version {version!r}")
        _require(pin == computed, f"{field} mismatch")
    return computed


def validate_answer_key(key: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    """Validate an external ``answer-key/1`` object and return (normalized, sha256)."""
    _require(isinstance(key, Mapping), "answer key must be a JSON object")
    _require(key.get("version") == ANSWER_KEY_VERSION, f"expected {ANSWER_KEY_VERSION}")
    for f in ("incidentId", "keySetId", "frozenAt", "asset"):
        _require(isinstance(key.get(f), str) and bool(key[f].strip()), f"answer key missing {f}")
    chain_id = key.get("chainId")
    _require(type(chain_id) is int and chain_id in NETWORKS, f"unsupported chainId: {chain_id!r}")
    seed_raw = _uint(key.get("seedPrincipalRaw"), "seedPrincipalRaw", positive=True)

    sources = key.get("sources")
    _require(isinstance(sources, list) and bool(sources), "answer key sources required")
    for url in sources:
        _require(_is_https_url(url), f"invalid answer key source URL: {url!r}")

    gt_terms = key.get("groundTruthTerminals")
    _require(isinstance(gt_terms, list), "groundTruthTerminals must be a list")
    seen_terms: set[str] = set()
    norm_terms: list[dict[str, Any]] = []
    for row in gt_terms:
        _require(isinstance(row, Mapping), "groundTruthTerminals entry must be an object")
        addr = _norm_addr(row.get("address"), "ground truth terminal address")
        _require(addr not in seen_terms, f"duplicate ground truth terminal: {addr}")
        seen_terms.add(addr)
        cat = row.get("category")
        _require(cat in CATEGORIES, f"unsupported ground truth category: {cat!r}")
        _require(isinstance(row.get("label"), str) and bool(row["label"].strip()), "terminal label required")
        _require(_is_https_url(row.get("source")), f"terminal missing valid https source: {addr}")
        _require(_valid_iso_date(row.get("date")), f"terminal missing ISO date: {addr}")
        norm_terms.append({
            "address": addr,
            "category": cat,
            "label": row["label"].strip(),
            "source": row["source"].strip(),
            "date": row["date"].strip(),
        })

    norm_inter: list[dict[str, Any]] = []
    seen_inter: set[str] = set()
    for row in key.get("groundTruthIntermediates") or []:
        _require(isinstance(row, Mapping), "groundTruthIntermediates entry must be an object")
        addr = _norm_addr(row.get("address"), "ground truth intermediate address")
        _require(addr not in seen_inter, f"duplicate ground truth intermediate: {addr}")
        seen_inter.add(addr)
        _require(isinstance(row.get("label"), str) and bool(row["label"].strip()), "intermediate label required")
        _require(_is_https_url(row.get("source")), f"intermediate missing valid https source: {addr}")
        _require(_valid_iso_date(row.get("date")), f"intermediate missing ISO date: {addr}")
        norm_inter.append({
            "address": addr,
            "label": row["label"].strip(),
            "source": row["source"].strip(),
            "date": row["date"].strip(),
        })

    sanity = key.get("externalSanityCheck")
    if sanity is not None:
        _require(isinstance(sanity, Mapping), "externalSanityCheck must be an object")
        _require(_is_https_url(sanity.get("url")), "externalSanityCheck url must be https://")
        tol = sanity.get("tolerancePct", 20)
        _require(type(tol) is int and 0 <= tol <= 100, "tolerancePct must be int 0..100")

    digest = _verify_optional_pin(key, "answerKeySha256", ANSWER_KEY_VERSION)
    normalized = {
        "version": ANSWER_KEY_VERSION,
        "incidentId": key["incidentId"].strip(),
        "keySetId": key["keySetId"].strip(),
        "frozenAt": key["frozenAt"].strip(),
        "chainId": chain_id,
        "asset": key["asset"].strip(),
        "seedPrincipalRaw": str(seed_raw),
        "sources": [s.strip() for s in sources],
        "groundTruthTerminals": norm_terms,
        "groundTruthIntermediates": norm_inter,
        "externalSanityCheck": dict(sanity) if sanity is not None else None,
    }
    return normalized, digest


def _validate_report(report: Mapping[str, Any], key: Mapping[str, Any]) -> str:
    _require(isinstance(report, Mapping), "report must be a JSON object")
    _require(report.get("version") == REPORT_VERSION, f"expected {REPORT_VERSION}")
    _require(report.get("chainId") == key["chainId"], "report chainId does not match answer key")
    _require(
        str(report.get("asset", "")).lower() == str(key["asset"]).lower(),
        "report asset does not match answer key",
    )
    report_seed = _uint(report.get("seedPrincipalRaw"), "report.seedPrincipalRaw", positive=True)
    key_seed = _uint(key["seedPrincipalRaw"], "key.seedPrincipalRaw", positive=True)
    _require(report_seed == key_seed, "report seedPrincipalRaw does not match answer key")
    methods = report.get("methods")
    _require(isinstance(methods, Mapping), "report.methods must be an object")
    _require("fifo" in methods and "haircut" in methods, "report.methods must include both fifo and haircut")
    return _verify_optional_pin(report, "reportSha256", REPORT_VERSION)


def _check_circularity(report: Mapping[str, Any], key: Mapping[str, Any]) -> dict[str, Any]:
    report_sets = set(str(x).strip() for x in (report.get("labelSetIds") or []))
    report_sources_raw = [str(x).strip() for x in (report.get("labelSources") or [])]
    key_sources_norm = {_norm_url(u) for u in key["sources"]}
    for t in key["groundTruthTerminals"]:
        key_sources_norm.add(_norm_url(t["source"]))
    for i in key["groundTruthIntermediates"]:
        key_sources_norm.add(_norm_url(i["source"]))

    overlapping_sets = sorted(s for s in report_sets if s == key["keySetId"])
    overlapping_sources = sorted({u for u in report_sources_raw if _is_https_url(u) and _norm_url(u) in key_sources_norm})
    detected = bool(overlapping_sets or overlapping_sources)
    return {
        "circularLabelsDetected": detected,
        "overlappingKeySetIds": overlapping_sets,
        "overlappingSources": overlapping_sources,
        "keySetId": key["keySetId"],
    }


def _score_method(
    method_name: str,
    method_doc: Mapping[str, Any],
    key: Mapping[str, Any],
    key_sources_norm: set[str],
    gt_by_addr: dict[str, dict[str, Any]],
    inter_addrs: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    seed_raw = _uint(key["seedPrincipalRaw"], "seedPrincipalRaw", positive=True)
    terminals = method_doc.get("terminals") or []
    edges = method_doc.get("edges") or []
    raw_gaps = method_doc.get("coverageGaps") or {}

    labeled_total = Fraction(0)
    gt_overall_raw = Fraction(0)
    gt_non_circular_raw = Fraction(0)
    gt_matched_overall: set[str] = set()
    gt_matched_non_circular: set[str] = set()
    false_attributions: list[dict[str, Any]] = []
    circular_terminals: list[str] = []

    for term in terminals:
        addr = _norm_addr(term.get("address"), "terminal.address")
        amt = _to_fraction(term.get("amountRaw", "0"), f"{method_name}.terminal.amountRaw")
        labeled_total += amt
        src = term.get("source")
        dt = term.get("date")
        cat = term.get("category")
        lset = str(term.get("labelSetId") or "").strip()

        if not _is_https_url(src) or not _valid_iso_date(dt):
            false_attributions.append({
                "method": method_name,
                "address": addr,
                "reason": "unsourced_terminal",
                "source": src,
                "date": dt,
            })
            continue

        gt = gt_by_addr.get(addr)
        if gt is not None:
            if cat != gt["category"]:
                false_attributions.append({
                    "method": method_name,
                    "address": addr,
                    "reason": "category_contradiction",
                    "reportedCategory": cat,
                    "expectedCategory": gt["category"],
                })
                continue
            gt_overall_raw += amt
            gt_matched_overall.add(addr)
            is_circ = (lset == key["keySetId"]) or (_norm_url(src) in key_sources_norm)
            if is_circ:
                circular_terminals.append(addr)
            else:
                gt_non_circular_raw += amt
                gt_matched_non_circular.add(addr)

    # Track reached addresses across traced edges + terminals + gap accounts for intermediate cluster recall.
    reached_addrs: set[str] = set()
    for e in edges:
        if e.get("from"):
            reached_addrs.add(str(e["from"]).lower())
        if e.get("to"):
            reached_addrs.add(str(e["to"]).lower())
    for term in terminals:
        if term.get("address"):
            reached_addrs.add(str(term["address"]).lower())
    for bucket_name in GAP_BUCKETS:
        bucket = raw_gaps.get(bucket_name) or {}
        for acct in bucket.get("accounts") or []:
            if isinstance(acct, Mapping) and acct.get("address"):
                reached_addrs.add(str(acct["address"]).lower())

    inter_matched = sorted(inter_addrs & reached_addrs)

    # Coverage gap breakdown using exact integer/Fraction math.
    gaps_out: dict[str, Any] = {}
    gap_sum = Fraction(0)
    for bucket_name in GAP_BUCKETS:
        bucket = raw_gaps.get(bucket_name) or {}
        b_raw = _to_fraction(bucket.get("totalRaw", "0"), f"{method_name}.{bucket_name}.totalRaw")
        gap_sum += b_raw
        gaps_out[bucket_name] = {
            "totalRaw": str(b_raw),
            "shareOfPrincipal": _metric(b_raw, seed_raw),
            "accountCount": len(bucket.get("accounts") or []),
        }

    term_cov = _metric(labeled_total, seed_raw)
    meets_50 = (labeled_total * 2) >= seed_raw
    result = {
        "conserved": bool(method_doc.get("conserved", False)),
        "accountingCheck": (labeled_total + gap_sum) == Fraction(seed_raw),
        "labeledTerminalTotalRaw": str(labeled_total),
        "valueWeightedTerminalCoverage": {**term_cov, "meets50PctMilestone": meets_50},
        "groundTruthTerminalCoverage": {
            "overall": _metric(gt_overall_raw, seed_raw),
            "nonCircular": _metric(gt_non_circular_raw, seed_raw),
        },
        "endpointRecall": {
            "overall": _metric(len(gt_matched_overall), len(gt_by_addr)),
            "nonCircular": _metric(len(gt_matched_non_circular), len(gt_by_addr)),
            "matchedOverall": sorted(gt_matched_overall),
            "matchedNonCircular": sorted(gt_matched_non_circular),
            "circularTerminals": sorted(set(circular_terminals)),
        },
        "intermediateClusterRecall": {
            **_metric(len(inter_matched), len(inter_addrs)),
            "matched": inter_matched,
            "missed": sorted(inter_addrs - set(inter_matched)),
        },
        "coverageGaps": gaps_out,
        "terminalCount": len(terminals),
        "edgeCount": len(edges),
    }
    return result, false_attributions


def _evaluate_sanity(
    report: Mapping[str, Any],
    sanity: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if sanity is None:
        return None
    tol = int(sanity.get("tolerancePct", 20))
    fifo = report["methods"]["fifo"]
    edges = fifo.get("edges") or []
    addrs: set[str] = set()
    for e in edges:
        if e.get("from"):
            addrs.add(str(e["from"]).lower())
        if e.get("to"):
            addrs.add(str(e["to"]).lower())
    for t in fifo.get("terminals") or []:
        if t.get("address"):
            addrs.add(str(t["address"]).lower())

    checks: list[dict[str, Any]] = []
    needs_explanation = False

    def _compare(name: str, observed: int | Fraction, expected_raw: Any) -> None:
        nonlocal needs_explanation
        if expected_raw is None:
            return
        exp = _to_fraction(expected_raw, f"sanity.{name}")
        obs = observed if isinstance(observed, Fraction) else Fraction(observed)
        if exp == 0:
            return
        delta = abs(obs - exp)
        # Check delta / exp > tol / 100 using exact integer cross-multiplication.
        exceeds = (delta * 100) > (exp * tol)
        if exceeds:
            needs_explanation = True
        checks.append({
            "metric": name,
            "observed": str(obs),
            "expected": str(exp),
            "deviationPercent": _format_pct(delta / exp, decimals=2),
            "tolerancePct": tol,
            "withinTolerance": not exceeds,
        })

    _compare("addressCount", len(addrs), sanity.get("addressCount"))
    _compare("transferCount", len(edges), sanity.get("transferCount"))
    if sanity.get("unit") == "wei" and sanity.get("totalOutflowRawOrUsd") is not None:
        outflow = sum(
            (_to_fraction(e.get("raw", "0"), "edge.raw") for e in edges),
            Fraction(0),
        )
        _compare("totalOutflowWei", outflow, sanity.get("totalOutflowRawOrUsd"))

    return {
        "source": sanity.get("source"),
        "url": sanity.get("url"),
        "unit": sanity.get("unit"),
        "referenceTotal": str(sanity.get("totalOutflowRawOrUsd")) if sanity.get("totalOutflowRawOrUsd") is not None else None,
        "tolerancePct": tol,
        "checks": checks,
        "needsExplanation": needs_explanation,
    }


def _sample_audit_edges(edges: Sequence[Mapping[str, Any]], report_sha256: str, limit: int = 30) -> list[dict[str, Any]]:
    if not edges:
        return []
    ordered = sorted(
        (dict(e) for e in edges),
        key=lambda e: (int(e.get("block", 0)), str(e.get("tx", "")), str(e.get("location", ""))),
    )
    if len(ordered) <= limit:
        return ordered
    seed = int(report_sha256[:16], 16)
    rng = random.Random(seed)
    indices = sorted(rng.sample(range(len(ordered)), limit))
    return [ordered[i] for i in indices]


def score_report(
    report: Mapping[str, Any],
    answer_key: Mapping[str, Any],
    *,
    report_path: str = "<report.json>",
    key_path: str = "<key.json>",
) -> dict[str, Any]:
    """Score a ``dual-trace-report/1`` against an external ``answer-key/1``."""
    norm_key, key_sha = validate_answer_key(answer_key)
    report_sha = _validate_report(report, norm_key)

    gt_by_addr = {row["address"]: row for row in norm_key["groundTruthTerminals"]}
    inter_addrs = {row["address"] for row in norm_key["groundTruthIntermediates"]}
    key_sources_norm = {_norm_url(u) for u in norm_key["sources"]}
    for row in gt_by_addr.values():
        key_sources_norm.add(_norm_url(row["source"]))
    for row in norm_key["groundTruthIntermediates"]:
        key_sources_norm.add(_norm_url(row["source"]))

    circularity = _check_circularity(report, norm_key)
    methods_out: dict[str, Any] = {}
    false_attributions: list[dict[str, Any]] = []
    for m in ("fifo", "haircut"):
        m_res, m_fa = _score_method(
            m,
            report["methods"][m],
            norm_key,
            key_sources_norm,
            gt_by_addr,
            inter_addrs,
        )
        methods_out[m] = m_res
        false_attributions.extend(m_fa)

    sanity_out = _evaluate_sanity(report, norm_key["externalSanityCheck"])
    sample_edges = _sample_audit_edges(report["methods"]["fifo"].get("edges") or [], report_sha, limit=30)

    # Compute optional blocks-to-first-labeled-terminal metric when seedBlock is known.
    seed_block = report.get("seedBlock")
    out_of_cov = list(report.get("outOfCoverageChains") or [])
    for m_name, m_res in methods_out.items():
        first_blk_delta: int | None = None
        if type(seed_block) is int and seed_block >= 0:
            term_blocks = [
                int(t["firstBlock"])
                for t in (report["methods"][m_name].get("terminals") or [])
                if t.get("firstBlock") is not None
            ]
            if term_blocks:
                first_blk_delta = max(0, min(term_blocks) - seed_block)
        m_res["firstTerminalBlockDelta"] = first_blk_delta

    body: dict[str, Any] = {
        "version": SCORECARD_VERSION,
        "incidentId": norm_key["incidentId"],
        "keySetId": norm_key["keySetId"],
        "chainId": norm_key["chainId"],
        "asset": norm_key["asset"],
        "seedPrincipalRaw": norm_key["seedPrincipalRaw"],
        "sliceSha256": report.get("sliceSha256"),
        "reportSha256": report_sha,
        "answerKeySha256": key_sha,
        "outOfCoverageChains": out_of_cov,
        "circularity": circularity,
        "falseAttributionCount": len(false_attributions),
        "falseAttributions": false_attributions,
        "methods": methods_out,
        "externalSanity": sanity_out,
        "sampleAuditEdges": sample_edges,
        "sampleAuditRule": "Human audit of up to 30 deterministically sampled edges; target <= 1/30 error.",
    }
    # Hash content-only payload (excluding display-only reproduceCommand paths).
    body["scorecardSha256"] = sha256_hex(canonical_json(body))
    body["reproduceCommand"] = (
        f"python3 -m tracer.real_scorecard score --report {report_path} --key {key_path}"
    )
    return body


def verify_scorecard_pin(scorecard: Mapping[str, Any]) -> bool:
    """Verify canonical SHA-256 pin of a ``real-hack-scorecard/1`` dict."""
    pin = scorecard.get("scorecardSha256")
    if not isinstance(pin, str) or scorecard.get("version") != SCORECARD_VERSION:
        return False
    body = {k: v for k, v in scorecard.items() if k not in ("scorecardSha256", "reproduceCommand")}
    return sha256_hex(canonical_json(body)) == pin


def render_markdown(scorecard: Mapping[str, Any]) -> str:
    """Render a concise, auditable Markdown scorecard summary."""
    lines = [
        f"# Real-Hack Scorecard: {scorecard['incidentId']}",
        "",
        f"- **Version:** `{scorecard['version']}`",
        f"- **Chain / Asset:** `{scorecard['chainId']}` / `{scorecard['asset']}`",
        f"- **Seed Principal (raw):** `{scorecard['seedPrincipalRaw']}`",
        f"- **False attributions:** `{scorecard['falseAttributionCount']}`",
        f"- **Circular labels detected:** `{scorecard['circularity']['circularLabelsDetected']}`",
        f"- **Slice SHA-256:** `{scorecard['sliceSha256']}`",
        f"- **Report SHA-256:** `{scorecard['reportSha256']}`",
        f"- **Answer-Key SHA-256:** `{scorecard['answerKeySha256']}`",
        f"- **Scorecard SHA-256:** `{scorecard['scorecardSha256']}`",
        "",
        "| Method | Terminal Coverage | >=50% | GT Cov (Overall) | GT Cov (Non-Circular) | Endpoint Recall (NC) | OFAC/Cluster Recall | Conserved |",
        "|---|---:|:---:|---:|---:|---:|---:|:---:|",
    ]
    for name in ("fifo", "haircut"):
        m = scorecard["methods"][name]
        tc = m["valueWeightedTerminalCoverage"]
        gt_o = m["groundTruthTerminalCoverage"]["overall"]
        gt_nc = m["groundTruthTerminalCoverage"]["nonCircular"]
        er_nc = m["endpointRecall"]["nonCircular"]
        ir = m["intermediateClusterRecall"]
        lines.append(
            f"| `{name}` | {tc['percent'] or 'n/a'} | {'yes' if tc['meets50PctMilestone'] else 'no'} "
            f"| {gt_o['percent'] or 'n/a'} | {gt_nc['percent'] or 'n/a'} "
            f"| {er_nc['percent'] or 'n/a'} | {ir['percent'] or 'n/a'} | {'yes' if m['conserved'] else 'no'} |"
        )
    if scorecard.get("externalSanity"):
        s = scorecard["externalSanity"]
        lines.extend([
            "",
            f"## External Sanity Check ({s['source']})",
            f"- **Needs explanation (> {s['tolerancePct']}% gap):** `{s['needsExplanation']}`",
        ])
        for chk in s["checks"]:
            lines.append(
                f"- `{chk['metric']}`: observed `{chk['observed']}` vs expected `{chk['expected']}` "
                f"(delta {chk['deviationPercent']}, within={chk['withinTolerance']})"
            )
    lines.extend([
        "",
        f"Sample audit edges exported: **{len(scorecard['sampleAuditEdges'])}**",
        "",
        "```sh",
        scorecard["reproduceCommand"],
        "```",
    ])
    return "\n".join(lines) + "\n"


def build_ronin_ground_truth(
    seed_principal_raw: str | int,
    *,
    frozen_at: str = "2026-12-22T00:00:00Z",
    include_chainhint_sanity: bool = True,
) -> dict[str, Any]:
    """Construct the primary-source-cited Step 1 Ronin Bridge (March 2022) answer key.

    Intermediate cluster addresses are verified directly from OFAC SDN notices:
      - https://ofac.treasury.gov/recent-actions/20220422 (87 FR 25352)
      - https://ofac.treasury.gov/recent-actions/20220506
    Terminal contracts are immutable public Tornado Cash Ethereum protocol contracts.
    """
    principal = str(_uint(seed_principal_raw, "seed_principal_raw", positive=True))
    ofac_apr22 = "https://ofac.treasury.gov/recent-actions/20220422"
    ofac_may06 = "https://ofac.treasury.gov/recent-actions/20220506"
    tc_docs = "https://github.com/tornadocash/docs"

    terminals = [
        ("0xd90e2f925da726b50c4ed8d0fb90ad053324f31b", "mixer", "Tornado Cash: Router", "2022-03-23"),
        ("0x722122df12d4e14e13ac3b6895a86e84145b6967", "mixer", "Tornado Cash: Proxy", "2022-03-23"),
        ("0x905b63fff465b9ffbf41dea908ceb12478ec7601", "mixer", "Tornado Cash: Old Proxy", "2022-03-23"),
        ("0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc", "mixer", "Tornado Cash: 0.1 ETH", "2022-03-23"),
        ("0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936", "mixer", "Tornado Cash: 1 ETH", "2022-03-23"),
        ("0x910cbd523d972eb0a6f4cae4618ad62622b39dbf", "mixer", "Tornado Cash: 10 ETH", "2022-03-23"),
        ("0xa160cdab225685da1d56aa342ad8841c3b53f291", "mixer", "Tornado Cash: 100 ETH", "2022-03-23"),
    ]
    intermediates = [
        ("0x098b716b8aaf21512996dc57eb0615e2383e2f96", "OFAC SDN Lazarus Group (Ronin Exploiter)", ofac_apr22, "2022-04-22"),
        ("0xa0e1c89ef1a489c9c7de96311ed5ce5d32c20e4b", "OFAC SDN Lazarus Group (Apr 22)", ofac_apr22, "2022-04-22"),
        ("0x3cffd56b47b7b41c56258d9c7731abadc360e073", "OFAC SDN Lazarus Group (Apr 22)", ofac_apr22, "2022-04-22"),
        ("0x53b6936513e738f44fb50d2b9476730c0ab3bfc1", "OFAC SDN Lazarus Group (Apr 22)", ofac_apr22, "2022-04-22"),
        ("0x35fb6f6db4fb05e6a4ce86f2c93691425626d4b1", "OFAC SDN Lazarus Group (May 6)", ofac_may06, "2022-05-06"),
        ("0xf7b31119c2682c88d88d455dbb9d5932c65cf1be", "OFAC SDN Lazarus Group (May 6)", ofac_may06, "2022-05-06"),
        ("0x3e37627deaa754090fbfbb8bd226c1ce66d255e9", "OFAC SDN Lazarus Group (May 6)", ofac_may06, "2022-05-06"),
        ("0x08723392ed15743cc38513c4925f5e6be5c17243", "OFAC SDN Lazarus Group (May 6)", ofac_may06, "2022-05-06"),
    ]

    key: dict[str, Any] = {
        "version": ANSWER_KEY_VERSION,
        "incidentId": "ronin-bridge-2022-03-23",
        "keySetId": "ronin-primary-ofac-tc-2022",
        "frozenAt": frozen_at,
        "chainId": 1,
        "asset": "ETH",
        "seedPrincipalRaw": principal,
        "sources": [
            ofac_apr22,
            ofac_may06,
            tc_docs,
            "https://etherscan.io/address/0xd90e2f925da726b50c4ed8d0fb90ad053324f31b",
        ],
        "groundTruthTerminals": [
            {
                "address": addr,
                "category": cat,
                "label": label,
                "source": f"https://etherscan.io/address/{addr}",
                "date": dt,
            }
            for addr, cat, label, dt in terminals
        ],
        "groundTruthIntermediates": [
            {"address": addr, "label": label, "source": src, "date": dt}
            for addr, label, src, dt in intermediates
        ],
        "externalSanityCheck": (
            {
                "source": "ChainHint public Ronin dataset (267 addresses, 796 transfers)",
                "url": "https://github.com/chainhint/ronin-bridge-hack",
                "totalOutflowRawOrUsd": None,
                "unit": "count",
                "addressCount": 267,
                "transferCount": 796,
                "tolerancePct": 20,
            }
            if include_chainhint_sanity
            else None
        ),
    }
    key["answerKeySha256"] = sha256_hex(canonical_json(key))
    return key


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-ronin-key",
        type=Path,
        help="Shorthand: write frozen Step 1 Ronin answer-key/1 JSON to this path.",
    )
    parser.add_argument(
        "--seed-principal-raw",
        help="Exact on-chain integer wei principal for --write-ronin-key.",
    )
    sub = parser.add_subparsers(dest="command")

    p_score = sub.add_parser("score", help="Score a dual-trace-report/1 against an external answer-key/1.")
    p_score.add_argument("--report", type=Path, required=True)
    p_score.add_argument("--key", type=Path, required=True)
    p_score.add_argument("--out", type=Path)
    p_score.add_argument("--markdown", action="store_true")

    p_ronin = sub.add_parser("write-ronin-key", help="Write frozen Step 1 Ronin answer-key/1 JSON.")
    p_ronin.add_argument("--out", type=Path, required=True)
    p_ronin.add_argument("--seed-principal-raw", required=True)

    args = parser.parse_args(argv)

    if args.write_ronin_key is not None or args.command == "write-ronin-key":
        out_path = args.write_ronin_key if args.write_ronin_key is not None else args.out
        if not args.seed_principal_raw:
            parser.error("--seed-principal-raw is required when writing the Ronin key")
        key = build_ronin_ground_truth(args.seed_principal_raw)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(key, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"out": str(out_path), "answerKeySha256": key["answerKeySha256"]}))
        return 0

    if args.command == "score":
        report = json.loads(args.report.read_text(encoding="utf-8"))
        key = json.loads(args.key.read_text(encoding="utf-8"))
        card = score_report(report, key, report_path=str(args.report), key_path=str(args.key))
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(card, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.markdown:
            print(render_markdown(card), end="")
        else:
            print(json.dumps(card, indent=2, sort_keys=True))
        return 0 if card["falseAttributionCount"] == 0 else 2

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
