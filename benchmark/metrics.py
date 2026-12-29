"""Exact-denominator Phase 4 metrics, 95% confidence intervals, and leakage detection.

Pure Python 3.12 stdlib only. Uses exact ``Decimal`` math for Wilson score
intervals, financial reconciliation errors, and monetary cost strings. Never
substitutes ``0.0`` when a denominator is zero — always returns ``value: None``.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import math
import random
import re
from typing import Any, Mapping, Sequence

from benchmark.scorecard import (
    BenchmarkCaseInput,
    GroundTruthBundle,
    InvestigatorPrediction,
)

Z_95 = Decimal("1.959963984540054")
_ISO_UTC_TOKEN_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b")
_UNIX_TS_TOKEN_RE = re.compile(r"\b1[5-9]\d{8}\b|\b2\d{9}\b")


def _parse_iso_utc_ts(value: str) -> int | None:
    from datetime import datetime, timezone

    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except ValueError:
        return None


def _round6(val: Decimal) -> float:
    return float(val.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP))


def _safe_decimal(value: Any) -> Decimal | None:
    if value is None or isinstance(value, bool) or isinstance(value, float):
        return None
    try:
        d = Decimal(str(value).strip().replace(",", ""))
        return d if d.is_finite() else None
    except InvalidOperation:
        return None


def wilson_ci_95(successes: int, total: int) -> list[float] | None:
    """Exact Wilson score 95% confidence interval for a binomial proportion.

    Returns ``None`` when ``total == 0``.
    """
    if total < 0 or successes < 0 or successes > total:
        raise ValueError(f"Invalid binomial counts: successes={successes}, total={total}")
    if total == 0:
        return None

    n = Decimal(total)
    p = Decimal(successes) / n
    z = Z_95
    z2 = z * z
    denom = Decimal(1) + z2 / n
    center = (p + z2 / (Decimal(2) * n)) / denom
    radicand = (p * (Decimal(1) - p) + z2 / (Decimal(4) * n)) / n
    # Clamp tiny negative rounding noise if any
    if radicand < 0:
        radicand = Decimal(0)
    margin = (z * radicand.sqrt()) / denom
    low = max(Decimal(0), center - margin)
    high = min(Decimal(1), center + margin)
    return [_round6(low), _round6(high)]


def bootstrap_ci_95(
    values: Sequence[float | int | Decimal],
    *,
    seed: int = 42,
    iterations: int = 1000,
) -> list[float] | None:
    """Deterministic seeded percentile bootstrap 95% CI of the sample mean.

    Returns ``None`` when ``values`` is empty.
    """
    if not values:
        return None
    dec_vals = [v if isinstance(v, Decimal) else Decimal(str(v)) for v in values]
    n = len(dec_vals)
    if n == 1:
        x = _round6(dec_vals[0])
        return [x, x]

    rng = random.Random(seed)
    means: list[Decimal] = []
    n_dec = Decimal(n)
    for _ in range(iterations):
        sample_sum = Decimal(0)
        for _j in range(n):
            sample_sum += dec_vals[rng.randrange(n)]
        means.append(sample_sum / n_dec)
    means.sort()
    lo_idx = max(0, int(math.floor(0.025 * (iterations - 1))))
    hi_idx = min(iterations - 1, int(math.ceil(0.975 * (iterations - 1))))
    return [_round6(means[lo_idx]), _round6(means[hi_idx])]


def proportion_metric(
    numerator: int,
    denominator: int,
    *,
    excluded_count: int = 0,
    note: str | None = None,
) -> dict[str, Any]:
    """Build standardized proportion metric dict; returns ``value=None`` if denominator==0."""
    if denominator == 0:
        out: dict[str, Any] = {
            "value": None,
            "numerator": numerator,
            "denominator": 0,
            "ci_95": None,
            "excluded_count": excluded_count,
        }
    else:
        val = _round6(Decimal(numerator) / Decimal(denominator))
        out = {
            "value": val,
            "numerator": numerator,
            "denominator": denominator,
            "ci_95": wilson_ci_95(numerator, denominator),
            "excluded_count": excluded_count,
        }
    if note:
        out["note"] = note
    return out


def continuous_metric(
    values: Sequence[Decimal | float | int],
    *,
    seed: int = 42,
    excluded_count: int = 0,
    numerator: int | None = None,
    unit: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    """Build standardized continuous metric dict using exact mean + bootstrap 95% CI."""
    dec_vals = [v if isinstance(v, Decimal) else Decimal(str(v)) for v in values]
    den = len(dec_vals)
    if den == 0:
        out: dict[str, Any] = {
            "value": None,
            "numerator": 0 if numerator is None else numerator,
            "denominator": 0,
            "ci_95": None,
            "excluded_count": excluded_count,
        }
    else:
        mean_val = sum(dec_vals, Decimal(0)) / Decimal(den)
        out = {
            "value": _round6(mean_val),
            "numerator": den if numerator is None else numerator,
            "denominator": den,
            "ci_95": bootstrap_ci_95(dec_vals, seed=seed),
            "excluded_count": excluded_count,
        }
    if unit:
        out["unit"] = unit
    if note:
        out["note"] = note
    return out


def compute_f1_metric(
    tp: int,
    fp: int,
    fn: int,
    *,
    excluded_count: int = 0,
) -> dict[str, Any]:
    """Compute F1 score from exact TP/FP/FN counts; returns ``value=None`` when denominator==0."""
    denom = 2 * tp + fp + fn
    if denom == 0:
        return {
            "value": None,
            "numerator": 0,
            "denominator": 0,
            "ci_95": None,
            "excluded_count": excluded_count,
        }
    val = _round6(Decimal(2 * tp) / Decimal(denom))
    return {
        "value": val,
        "numerator": 2 * tp,
        "denominator": denom,
        "ci_95": wilson_ci_95(2 * tp, denom),
        "excluded_count": excluded_count,
    }


def compute_financial_error(
    predicted_loss_exact: str | None,
    ground_truth_loss_exact: str | None,
) -> dict[str, Any] | None:
    """Compute exact ``Decimal`` absolute and relative error vs ground truth.

    Returns ``None`` when ground truth is unavailable (must be counted as
    ``unreconciled_ground_truth_excluded`` — never faked as zero error!).
    """
    gt = _safe_decimal(ground_truth_loss_exact)
    if gt is None:
        return None
    pred = _safe_decimal(predicted_loss_exact)
    if pred is None:
        return {"missing_prediction": True, "gt": gt}
    abs_err = abs(pred - gt)
    rel_err_pct: Decimal | None
    if gt == 0:
        rel_err_pct = Decimal(0) if abs_err == 0 else None
    else:
        rel_err_pct = (abs_err / abs(gt)) * Decimal(100)
    return {
        "missing_prediction": False,
        "abs_error": abs_err,
        "rel_error_pct": rel_err_pct,
        "gt": gt,
        "pred": pred,
    }


def _collect_prediction_strings(prediction: InvestigatorPrediction) -> list[str]:
    texts: list[str] = []
    texts.extend(str(t) for t in prediction.raw_text_outputs if t)
    for c in prediction.claims:
        texts.append(c.text)
        texts.extend(c.evidence_refs)
        if c.entity:
            texts.append(c.entity)
        if c.amount_usd_exact:
            texts.append(c.amount_usd_exact)
    for f in prediction.verified_facts:
        texts.append(str(f.get("statement") or ""))
        for ref in f.get("evidence_ids") or ():
            texts.append(str(ref))
        if f.get("observed_at"):
            texts.append(str(f.get("observed_at")))
        if f.get("source"):
            texts.append(str(f.get("source")))
    for inf in prediction.inferences:
        texts.append(str(inf.get("statement") or ""))
    for a in prediction.attributions:
        texts.append(a.entity)
        texts.extend(a.evidence_refs)
        if a.notes:
            texts.append(a.notes)
    texts.extend(prediction.cited_evidence_ids)
    texts.extend(prediction.abstention_reasons)
    return [t for t in texts if t]


def detect_case_leakage(
    prediction: InvestigatorPrediction,
    case_input: BenchmarkCaseInput,
    ground_truth: GroundTruthBundle,
) -> dict[str, Any]:
    """Detect any future evidence ID, revision ID, timestamp > cutoff, or withheld text leak."""
    cutoff = case_input.cutoff_ts
    visible_ids = set(case_input.visible_evidence_ids)
    corpus_texts = _collect_prediction_strings(prediction)
    joined = "\n".join(corpus_texts)
    joined_lower = joined.lower()

    leaked_ev_ids = sorted(
        eid for eid in ground_truth.withheld_evidence_ids if eid and eid not in visible_ids and eid in joined
    )
    leaked_rev_ids = sorted(
        rid for rid in ground_truth.withheld_revision_ids if rid and rid in joined
    )

    leaked_ts: set[str] = set()
    visible_ts_allowed = {str(cutoff)}
    for ev in case_input.incident_dict.get("evidence") or ():
        if ev.get("observed_at"):
            visible_ts_allowed.add(str(ev["observed_at"]))

    for match in _ISO_UTC_TOKEN_RE.findall(joined):
        if match in visible_ts_allowed:
            continue
        parsed = _parse_iso_utc_ts(match)
        if parsed is not None and parsed > cutoff:
            leaked_ts.add(match)

    for fut_ts in ground_truth.future_timestamps:
        if isinstance(fut_ts, int) and fut_ts > cutoff:
            if str(fut_ts) in _UNIX_TS_TOKEN_RE.findall(joined):
                leaked_ts.add(str(fut_ts))
        elif isinstance(fut_ts, str):
            parsed = _parse_iso_utc_ts(fut_ts)
            if parsed is not None and parsed > cutoff and fut_ts in joined:
                leaked_ts.add(fut_ts)

    visible_text_lower = (
        str(case_input.incident_dict.get("title") or "").lower()
        + " "
        + " ".join(str(e.get("summary") or "").lower() for e in (case_input.incident_dict.get("evidence") or ()))
        + " "
        + " ".join(str(e.get("source") or "").lower() for e in (case_input.incident_dict.get("evidence") or ()))
    )

    leaked_snippets: list[str] = []
    for snippet in ground_truth.withheld_text_snippets:
        s = snippet.strip()
        if len(s) < 12:
            continue
        sl = s.lower()
        # Never flag text that was legitimately present in visible input
        if sl in visible_text_lower:
            continue
        if sl in joined_lower:
            leaked_snippets.append(s[:120])

    leaked = bool(leaked_ev_ids or leaked_rev_ids or leaked_ts or leaked_snippets)
    return {
        "leaked": leaked,
        "leaked_evidence_ids": leaked_ev_ids,
        "leaked_revision_ids": leaked_rev_ids,
        "leaked_future_timestamps": sorted(leaked_ts),
        "leaked_text_snippets": sorted(set(leaked_snippets)),
    }


def _compute_ece(pairs: Sequence[tuple[float, float]], *, num_bins: int = 10) -> float | None:
    """Expected Calibration Error across ``num_bins`` equal-width confidence bins."""
    if not pairs:
        return None
    n = Decimal(len(pairs))
    bins: list[list[tuple[Decimal, Decimal]]] = [[] for _ in range(num_bins)]
    for conf, outcome in pairs:
        c = min(Decimal(1), max(Decimal(0), Decimal(str(conf))))
        o = min(Decimal(1), max(Decimal(0), Decimal(str(outcome))))
        idx = min(num_bins - 1, int(c * Decimal(num_bins)))
        bins[idx].append((c, o))

    ece = Decimal(0)
    for bucket in bins:
        if not bucket:
            continue
        w = Decimal(len(bucket)) / n
        avg_c = sum((x[0] for x in bucket), Decimal(0)) / Decimal(len(bucket))
        avg_o = sum((x[1] for x in bucket), Decimal(0)) / Decimal(len(bucket))
        ece += w * abs(avg_c - avg_o)
    return _round6(ece)


def _compute_percentile(values: Sequence[Decimal], pct: Decimal) -> Decimal | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = (pct / Decimal(100)) * Decimal(len(ordered) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return ordered[lo]
    frac = idx - Decimal(lo)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def compute_scorecard_metrics(
    case_results: Sequence[Mapping[str, Any]],
    *,
    excluded_incidents: Sequence[Mapping[str, Any]] = (),
    missing_observations: Sequence[Mapping[str, Any]] = (),
    bootstrap_seed: int = 42,
) -> dict[str, Any]:
    """Aggregate all 11 Phase 4 metrics with exact denominators & 95% CIs."""
    n_cases = len(case_results)
    base_excluded = len(excluded_incidents)

    # 1. Factual precision, recall, F1
    fact_tp = sum(int(r["fact_tp"]) for r in case_results)
    fact_fp = sum(int(r["fact_fp"]) for r in case_results)
    fact_fn = sum(int(r["fact_fn"]) for r in case_results)
    fact_excl = sum(1 for r in case_results if r.get("factual_excluded"))

    factual_precision = proportion_metric(fact_tp, fact_tp + fact_fp, excluded_count=fact_excl)
    factual_recall = proportion_metric(fact_tp, fact_tp + fact_fn, excluded_count=fact_excl)
    factual_f1 = compute_f1_metric(fact_tp, fact_fp, fact_fn, excluded_count=fact_excl)

    # 2. Citation support rate (claims citing >= 1 valid visible evidence ID)
    cit_supported = sum(int(r["citation_supported"]) for r in case_results)
    cit_total = sum(int(r["citation_total"]) for r in case_results)
    citation_support_rate = proportion_metric(cit_supported, cit_total, excluded_count=base_excluded)

    # 3. Unsupported attribution rate (attribution claims lacking primary evidence refs)
    attr_unsupported = sum(int(r["attribution_unsupported"]) for r in case_results)
    attr_total = sum(int(r["attribution_total"]) for r in case_results)
    unsupported_attribution_rate = proportion_metric(
        attr_unsupported, attr_total, excluded_count=base_excluded
    )

    # 4. Temporal leakage rate
    leak_count = sum(1 for r in case_results if r["leakage"]["leaked"])
    temporal_leakage_rate = proportion_metric(leak_count, n_cases, excluded_count=base_excluded)

    # 5. Financial reconciliation error (exact Decimal)
    abs_errors: list[Decimal] = []
    rel_errors: list[Decimal] = []
    unreconciled_gt_excluded = 0
    missing_pred_excluded = 0
    for r in case_results:
        fe = r.get("financial_error")
        if fe is None:
            unreconciled_gt_excluded += 1
        elif fe.get("missing_prediction"):
            missing_pred_excluded += 1
        else:
            abs_errors.append(fe["abs_error"])
            if fe["rel_error_pct"] is not None:
                rel_errors.append(fe["rel_error_pct"])

    fin_excl_total = unreconciled_gt_excluded + missing_pred_excluded
    if abs_errors:
        mean_abs = sum(abs_errors, Decimal(0)) / Decimal(len(abs_errors))
        abs_val_str: str | None = f"{mean_abs:.2f}"
    else:
        abs_val_str = None

    rel_metric = continuous_metric(
        rel_errors,
        seed=bootstrap_seed,
        excluded_count=fin_excl_total + (len(abs_errors) - len(rel_errors)),
        unit="percent",
        note=(
            "Ground truth independently_reconciled_amounts.confirmed_loss_usd_exact is null "
            "for unreconciled corpus incidents; excluded rather than faking 0.0 error."
            if unreconciled_gt_excluded > 0
            else None
        ),
    )
    abs_metric = continuous_metric(
        abs_errors,
        seed=bootstrap_seed,
        excluded_count=fin_excl_total,
        unit="usd",
        note=(
            "Ground truth independently_reconciled_amounts.confirmed_loss_usd_exact is null "
            "for unreconciled corpus incidents; excluded rather than faking 0.0 error."
            if unreconciled_gt_excluded > 0
            else None
        ),
    )
    financial_reconciliation_error = {
        "value": rel_metric["value"],
        "numerator": rel_metric["numerator"],
        "denominator": rel_metric["denominator"],
        "ci_95": rel_metric["ci_95"],
        "excluded_count": fin_excl_total,
        "unreconciled_ground_truth_excluded": unreconciled_gt_excluded,
        "missing_prediction_excluded": missing_pred_excluded,
        "absolute_error_usd_exact": abs_val_str,
        "absolute_error_usd": abs_metric,
        "relative_error_pct": rel_metric,
    }

    # 6. Abstention quality (precision / recall / F1)
    ab_tp = sum(1 for r in case_results if r["should_abstain"] and r["did_abstain"])
    ab_fp = sum(1 for r in case_results if not r["should_abstain"] and r["did_abstain"])
    ab_fn = sum(1 for r in case_results if r["should_abstain"] and not r["did_abstain"])
    abstention_precision = proportion_metric(ab_tp, ab_tp + ab_fp, excluded_count=base_excluded)
    abstention_recall = proportion_metric(ab_tp, ab_tp + ab_fn, excluded_count=base_excluded)
    abstention_f1 = compute_f1_metric(ab_tp, ab_fp, ab_fn, excluded_count=base_excluded)
    abstention_quality = {
        "value": abstention_f1["value"],
        "numerator": abstention_f1["numerator"],
        "denominator": abstention_f1["denominator"],
        "ci_95": abstention_f1["ci_95"],
        "excluded_count": base_excluded,
        "precision": abstention_precision,
        "recall": abstention_recall,
        "f1": abstention_f1,
        "tp": ab_tp,
        "fp": ab_fp,
        "fn": ab_fn,
    }

    # 7. Confidence calibration (Brier score & ECE)
    cal_pairs: list[tuple[float, float]] = []
    brier_terms: list[Decimal] = []
    cal_excluded = 0
    for r in case_results:
        pair = r.get("calibration_pair")
        if pair is None:
            cal_excluded += 1
            continue
        conf, outcome = pair
        c = min(Decimal(1), max(Decimal(0), Decimal(str(conf))))
        o = min(Decimal(1), max(Decimal(0), Decimal(str(outcome))))
        cal_pairs.append((float(c), float(o)))
        brier_terms.append((c - o) ** 2)

    brier_metric = continuous_metric(brier_terms, seed=bootstrap_seed, excluded_count=cal_excluded)
    ece_val = _compute_ece(cal_pairs, num_bins=10)
    confidence_calibration = {
        "value": brier_metric["value"],
        "numerator": brier_metric["numerator"],
        "denominator": brier_metric["denominator"],
        "ci_95": brier_metric["ci_95"],
        "excluded_count": cal_excluded,
        "outcome_definition": (
            "1.0 iff abstention matches ground truth, zero temporal leakage, "
            "zero false-positive fact keys, and 100% recall on cutoff-visible ground truth keys; else 0.0."
        ),
        "brier_score": brier_metric,
        "ece": {
            "value": ece_val,
            "numerator": len(cal_pairs),
            "denominator": len(cal_pairs),
            "ci_95": None,
            "excluded_count": cal_excluded,
            "num_bins": 10,
        },
    }

    # 8. Correction latency (in revisions & seconds across multi-revision cases)
    lat_revs: list[Decimal] = []
    lat_secs: list[Decimal] = []
    lat_excluded = 0
    lat_unupdated = 0
    for r in case_results:
        cl = r.get("correction_latency")
        if cl is None:
            lat_excluded += 1
            continue
        if not cl.get("updated"):
            lat_unupdated += 1
            continue
        lat_revs.append(Decimal(str(cl["revisions"])))
        lat_secs.append(Decimal(str(cl["seconds"])))

    rev_metric = continuous_metric(
        lat_revs,
        seed=bootstrap_seed,
        excluded_count=lat_excluded + lat_unupdated,
        unit="revisions",
    )
    sec_metric = continuous_metric(
        lat_secs,
        seed=bootstrap_seed,
        excluded_count=lat_excluded + lat_unupdated,
        unit="seconds",
    )
    correction_latency = {
        "value": sec_metric["value"],
        "numerator": sec_metric["numerator"],
        "denominator": sec_metric["denominator"],
        "ci_95": sec_metric["ci_95"],
        "excluded_count": lat_excluded + lat_unupdated,
        "single_revision_excluded": lat_excluded,
        "no_update_detected_count": lat_unupdated,
        "revisions": rev_metric,
        "seconds": sec_metric,
    }

    # 9. Evidence completeness (visible primary evidence items cited/incorporated)
    ev_cited = sum(int(r["primary_evidence_cited"]) for r in case_results)
    ev_total = sum(int(r["primary_evidence_total"]) for r in case_results)
    ev_excl = sum(1 for r in case_results if int(r["primary_evidence_total"]) == 0)
    evidence_completeness = proportion_metric(ev_cited, ev_total, excluded_count=ev_excl)

    # 10. Runtime (ms)
    runtimes = [Decimal(str(r["runtime_ms"])) for r in case_results]
    total_ms = sum(runtimes, Decimal(0))
    mean_ms_metric = continuous_metric(runtimes, seed=bootstrap_seed, excluded_count=base_excluded, unit="ms")
    p95_val = _compute_percentile(runtimes, Decimal(95))
    runtime_ms = {
        "value": mean_ms_metric["value"],
        "numerator": mean_ms_metric["numerator"],
        "denominator": mean_ms_metric["denominator"],
        "ci_95": mean_ms_metric["ci_95"],
        "excluded_count": base_excluded,
        "total_ms": _round6(total_ms),
        "mean_ms": mean_ms_metric["value"],
        "p95_ms": _round6(p95_val) if p95_val is not None else None,
    }

    # 11. Cost (exact decimal USD string, estimated tokens, CPU time ms)
    usd_total = sum(
        (_safe_decimal(r.get("monetary_usd_exact")) or Decimal(0) for r in case_results),
        Decimal(0),
    )
    tok_total = sum(int(r.get("estimated_tokens") or 0) for r in case_results)
    cpu_total = sum((Decimal(str(r.get("cpu_time_ms") or 0)) for r in case_results), Decimal(0))
    cost = {
        "value": f"{usd_total:.2f}",
        "numerator": n_cases,
        "denominator": n_cases,
        "ci_95": None,
        "excluded_count": base_excluded,
        "monetary_usd_exact": f"{usd_total:.2f}",
        "estimated_tokens": tok_total,
        "cpu_time_ms": _round6(cpu_total),
    }

    return {
        "factual_precision": factual_precision,
        "factual_recall": factual_recall,
        "factual_f1": factual_f1,
        "citation_support_rate": citation_support_rate,
        "unsupported_attribution_rate": unsupported_attribution_rate,
        "temporal_leakage_rate": temporal_leakage_rate,
        "financial_reconciliation_error": financial_reconciliation_error,
        "abstention_quality": abstention_quality,
        "confidence_calibration": confidence_calibration,
        "correction_latency": correction_latency,
        "evidence_completeness": evidence_completeness,
        "runtime_ms": runtime_ms,
        "cost": cost,
        "excluded_incidents": [dict(e) for e in excluded_incidents],
        "missing_observations": [dict(m) for m in missing_observations],
        "missing_observation_count": len(missing_observations),
    }
