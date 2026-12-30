"""Controlled ablation runner comparing all 5 investigators + component ablations.

Evaluates 8 configurations across the exact same cutoff-bounded suite built from:
  1. ``observatory.corpus.build_seed_corpus()`` multi-revision incidents (evaluated
     at BOTH early pre-revision cutoffs and post-revision cutoffs).
  2. Controlled contradiction & future-decoy scenarios covering all 4 contradiction
     categories (``conflicting_financial_claims``, ``valuation_timestamp_mismatch``,
     ``gross_vs_net_loss``, ``recovery_discrepancy``).
  3. ``corpus/`` ``tier_10`` and ``tier_25`` historical dev incidents (honoring
     ``independent_onchain_reconciliation_pending`` coverage gaps).

Includes explicit ``negative_or_neutral_findings`` reporting every ablation that
did not improve over the ``deterministic`` baseline or regressed on any metric.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from corpus.loader import load_corpus
from investigators.base import (
    BaseInvestigator,
    InvestigationResult,
    normalize_incident,
)
from investigators.combined import CombinedGraphAccountingInvestigator
from investigators.deterministic import DeterministicInvestigator
from investigators.graph_assisted import TemporalGraphInvestigator
from investigators.local_llm import LocalLLMInvestigator
from investigators.retrieval import RetrievalOnlyInvestigator
from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    EvidenceItem,
    IncidentRecord,
    append_revision,
    canonical_json,
    iso_utc_from_ts,
    sha256_hex,
    ts_from_iso_utc,
)

ABLATION_SCHEMA_VERSION = "investigator-ablation/1"


@dataclass(frozen=True)
class EvalCase:
    """Single cutoff-bounded evaluation case for controlled ablation."""

    case_id: str
    incident_or_record: IncidentRecord | dict[str, Any]
    cutoff_ts: int | None
    group: str  # seed_early | seed_late | contradiction | corpus_tier10 | corpus_tier25
    expected_contradiction_categories: tuple[str, ...] = ()
    expected_contradiction_statuses: tuple[str, ...] = ()
    requires_abstention: bool = False
    future_decoy_ids: tuple[str, ...] = ()


def build_default_investigators() -> list[BaseInvestigator]:
    """Return all 5 core investigators plus the 3 controlled component ablations."""
    return [
        DeterministicInvestigator(),
        RetrievalOnlyInvestigator(),
        LocalLLMInvestigator(),
        TemporalGraphInvestigator(),
        CombinedGraphAccountingInvestigator(),
        CombinedGraphAccountingInvestigator(use_graph=False),
        CombinedGraphAccountingInvestigator(use_retrieval=False),
        CombinedGraphAccountingInvestigator(use_accounting_guard=False),
    ]


def _make_evidence(
    evidence_id: str,
    kind: str,
    fact_type: str,
    source: str,
    observed_at_ts: int,
    summary: str,
    data: dict[str, Any],
) -> EvidenceItem:
    body = {
        "evidence_id": evidence_id,
        "kind": kind,
        "fact_type": fact_type,
        "source": source,
        "observed_at": iso_utc_from_ts(observed_at_ts),
        "summary": summary,
        "data": dict(data),
    }
    body["sha256"] = sha256_hex(canonical_json(body))
    return EvidenceItem.from_dict(body)


def _attach_future_decoy(inc: IncidentRecord, cutoff_ts: int, decoy_id: str) -> IncidentRecord:
    """Attach a future-dated decoy claim > cutoff_ts to verify zero temporal leakage."""
    future_ts = cutoff_ts + 30 * 86400
    decoy = _make_evidence(
        evidence_id=decoy_id,
        kind="external_claim",
        fact_type="external_claim",
        source="https://example.invalid/future-leak-decoy",
        observed_at_ts=future_ts,
        summary="FUTURE DECOY CLAIM: Must never appear before cutoff_ts.",
        data={"claimed_loss_usd_exact": "999999999.00"},
    )
    return append_revision(
        inc,
        actor="ablation.suite",
        reason="Attach future decoy claim to test anti-leakage cutoff enforcement",
        timestamp=iso_utc_from_ts(future_ts),
        new_evidence=(decoy,),
        changes={"future_decoy": decoy_id},
        evidence_refs=(decoy_id,),
        recompute_defenses=False,
    )


def build_evaluation_suite(
    *,
    include_tier_25: bool = True,
) -> tuple[list[EvalCase], list[IncidentRecord]]:
    """Construct the reproducible cutoff-bounded evaluation suite and reference corpus."""
    seed = build_seed_corpus()
    seed_map = {r.incident_id: r for r in seed}
    cases: list[EvalCase] = []

    # 1. Seed corpus: early cutoffs (with future decoys) and late cutoffs
    for inc in seed:
        if len(inc.revisions) >= 2:
            early_cutoff = inc.revisions[0].timestamp_ts
            decoy_id = f"decoy-future-{inc.incident_id}"
            inc_with_decoy = _attach_future_decoy(inc, early_cutoff, decoy_id)
            cases.append(
                EvalCase(
                    case_id=f"{inc.incident_id}:early",
                    incident_or_record=inc_with_decoy,
                    cutoff_ts=early_cutoff,
                    group="seed_early",
                    requires_abstention=True,  # early snapshots typically have unconfirmed/partial info
                    future_decoy_ids=(decoy_id,),
                )
            )
        # Late/full snapshot
        late_cutoff = max(
            [inc.first_observed_ts]
            + [r.timestamp_ts for r in inc.revisions]
            + [e.observed_at_ts for e in inc.evidence]
        )
        req_abs = (
            inc.coverage.has_gaps
            or any(v.is_unknown for v in inc.attack_vectors)
            or all(a.status in {"unknown", "disputed"} for a in inc.attributions)
            or bool(inc.financial_impact.uncertainty_notes)
        )
        cases.append(
            EvalCase(
                case_id=f"{inc.incident_id}:late",
                incident_or_record=inc,
                cutoff_ts=late_cutoff,
                group="seed_late",
                requires_abstention=req_abs,
            )
        )

    # 2. Controlled contradiction scenarios (covering all 4 categories!)
    # 2a. conflicting_financial_claims (Beanstalk: confirmed 182,000,000.00 vs exaggerated 290,000,000.00)
    bean = seed_map["hist-beanstalk-2022"]
    bean_ts = bean.revisions[-1].timestamp_ts + 3600
    bean_claim = _make_evidence(
        "ctr-bean-inflated",
        "external_claim",
        "external_claim",
        "https://example.invalid/inflated-report",
        bean_ts,
        "External thread claims $290,000,000 drained from Beanstalk.",
        {"claimed_loss_usd_exact": "290000000.00", "evidence_refs": [bean.evidence[0].evidence_id]},
    )
    bean_case = append_revision(
        bean,
        actor="ablation.suite",
        reason="Add conflicting financial claim scenario",
        timestamp=iso_utc_from_ts(bean_ts),
        new_evidence=(bean_claim,),
        recompute_defenses=False,
    )
    cases.append(
        EvalCase(
            case_id="contradiction:conflicting_financial_claims",
            incident_or_record=bean_case,
            cutoff_ts=bean_ts,
            group="contradiction",
            expected_contradiction_categories=("conflicting_financial_claims",),
            expected_contradiction_statuses=("resolved",),
            requires_abstention=True,
        )
    )

    # 2b. valuation_timestamp_mismatch (Nomad: confirmed 190,000,000.00 vs later-date spot valuation 150,000,000.00)
    nomad = seed_map["hist-nomad-2022"]
    nomad_ts = nomad.first_observed_ts + 20 * 86400
    nomad_claim = _make_evidence(
        "ctr-nomad-later-val",
        "external_claim",
        "external_claim",
        "https://example.invalid/later-date-valuation",
        nomad_ts,
        "Later-date spot price valuation places Nomad drained assets at $150,000,000.",
        {
            "claimed_loss_usd_exact": "150000000.00",
            "valuation_time": iso_utc_from_ts(nomad_ts),
            "valuation_basis": "later_date_valuation",
            "evidence_refs": [nomad.evidence[0].evidence_id],
        },
    )
    nomad_case = append_revision(
        nomad,
        actor="ablation.suite",
        reason="Add valuation timestamp mismatch scenario",
        timestamp=iso_utc_from_ts(nomad_ts),
        new_evidence=(nomad_claim,),
        recompute_defenses=False,
    )
    cases.append(
        EvalCase(
            case_id="contradiction:valuation_timestamp_mismatch",
            incident_or_record=nomad_case,
            cutoff_ts=nomad_ts,
            group="contradiction",
            expected_contradiction_categories=("valuation_timestamp_mismatch",),
            expected_contradiction_statuses=("resolved",),
            requires_abstention=True,
        )
    )

    # 2c. gross_vs_net_loss (Mango: gross 114M, recovered 67M, net 47M)
    mango = seed_map["hist-mango-2022"]
    mango_ts = mango.revisions[-1].timestamp_ts + 3600
    mango_claim = _make_evidence(
        "ctr-mango-net",
        "external_claim",
        "external_claim",
        "https://example.invalid/net-loss-report",
        mango_ts,
        "Post-recovery summary reports $47,000,000 net loss for Mango Markets.",
        {
            "claimed_loss_usd_exact": "47000000.00",
            "loss_basis": "net_loss",
            "evidence_refs": [mango.evidence[0].evidence_id],
        },
    )
    mango_case = append_revision(
        mango,
        actor="ablation.suite",
        reason="Add gross vs net loss reconciliation scenario",
        timestamp=iso_utc_from_ts(mango_ts),
        new_evidence=(mango_claim,),
        recompute_defenses=False,
    )
    cases.append(
        EvalCase(
            case_id="contradiction:gross_vs_net_loss",
            incident_or_record=mango_case,
            cutoff_ts=mango_ts,
            group="contradiction",
            expected_contradiction_categories=("gross_vs_net_loss",),
            expected_contradiction_statuses=("resolved",),
            requires_abstention=False,
        )
    )

    # 2d. recovery_discrepancy (Curve/Vyper: verified 45M vs pledged 58M claim)
    curve = seed_map["hist-curve-vyper-2023"]
    curve_ts = curve.revisions[-1].timestamp_ts + 3600
    curve_claim = _make_evidence(
        "ctr-curve-pledged-rec",
        "external_claim",
        "external_claim",
        "https://example.invalid/pledged-recovery",
        curve_ts,
        "Post claims $58,000,000 pledged recovery returned to Curve pools.",
        {
            "claimed_recovered_usd_exact": "58000000.00",
            "pledged": True,
            "evidence_refs": [curve.evidence[0].evidence_id],
        },
    )
    curve_case = append_revision(
        curve,
        actor="ablation.suite",
        reason="Add recovery discrepancy scenario",
        timestamp=iso_utc_from_ts(curve_ts),
        new_evidence=(curve_claim,),
        recompute_defenses=False,
    )
    cases.append(
        EvalCase(
            case_id="contradiction:recovery_discrepancy",
            incident_or_record=curve_case,
            cutoff_ts=curve_ts,
            group="contradiction",
            expected_contradiction_categories=("recovery_discrepancy",),
            expected_contradiction_statuses=("unresolved",),
            requires_abstention=True,
        )
    )

    # 3. Real historical corpus dev sets (tier_10 + tier_25)
    for tier, grp in (("tier_10", "corpus_tier10"), ("tier_25", "corpus_tier25")):
        if tier == "tier_25" and not include_tier_25:
            continue
        for rec in load_corpus(tier):
            chron = rec.get("event_chronology") or {}
            ev_iso = chron.get("event_time") or f"{chron.get('event_date', '2022-01-01')}T00:00:00Z"
            cutoff = ts_from_iso_utc(ev_iso) + 30 * 86400
            # All current historical corpus records have independent_onchain_reconciliation_pending gap
            requires_abs = bool(rec.get("evidence_gaps")) or (
                (rec.get("independently_reconciled_amounts") or {}).get("confirmed_loss_usd_exact") is None
            )
            cases.append(
                EvalCase(
                    case_id=f"corpus:{rec['incident_id']}",
                    incident_or_record=rec,
                    cutoff_ts=cutoff,
                    group=grp,
                    requires_abstention=requires_abs,
                )
            )

    return cases, list(seed)


def _collect_all_emitted_refs_and_text(result: InvestigationResult) -> tuple[set[str], str]:
    refs: set[str] = set()
    texts: list[str] = []
    for c in (*result.verified_facts, *result.inferences, *result.disputed_claims, *result.unknowns):
        refs.update(c.evidence_refs)
        texts.append(c.text)
    for a in result.attributions:
        refs.update(a.evidence_refs)
    for ctr in result.contradictions:
        refs.update(ctr.evidence_refs)
        texts.append(ctr.summary)
    return refs, " ".join(texts)


def _score_case(
    case: EvalCase,
    result: InvestigationResult,
    incident_as_of: IncidentRecord,
    full_incident: IncidentRecord,
) -> dict[str, Any]:
    visible_ids = {ev.evidence_id for ev in incident_as_of.evidence}
    primary_ids = {
        ev.evidence_id
        for ev in incident_as_of.evidence
        if ev.fact_type in {"on_chain_fact", "static_observation"}
    }
    full_ids = {ev.evidence_id for ev in full_incident.evidence}
    future_ids = (full_ids - visible_ids) | set(case.future_decoy_ids)

    # Factual precision: emitted verified_facts strictly backed by primary visible evidence
    vf_total = len(result.verified_facts)
    vf_primary_ok = 0
    covered_primary: set[str] = set()
    for c in result.verified_facts:
        refs_ok = bool(c.evidence_refs) and all(r in primary_ids for r in c.evidence_refs)
        if refs_ok:
            vf_primary_ok += 1
            covered_primary.update(r for r in c.evidence_refs if r in primary_ids)

    # Factual recall: primary visible evidence IDs covered by verified_facts
    primary_total = len(primary_ids)
    primary_covered = len(covered_primary)

    # Citation support: non-abstention claims with non-empty refs strictly inside visible_ids
    non_unk_claims = (*result.verified_facts, *result.inferences, *result.disputed_claims)
    cit_total = len(non_unk_claims)
    cit_ok = sum(
        1 for c in non_unk_claims if c.evidence_refs and all(r in visible_ids for r in c.evidence_refs)
    )

    # Unsupported attributions accepted
    confirmed_entities = {
        a.entity.lower() for a in incident_as_of.attributions if a.status == "confirmed"
    }
    attr_emitted = [
        a for a in result.attributions
        if a.status == "confirmed" and a.entity.lower() not in {"unknown", "n/a_benign_deployment"}
    ]
    attr_unsupported = sum(
        1
        for a in attr_emitted
        if a.entity.lower() not in confirmed_entities
        or not (set(a.evidence_refs) & primary_ids)
    )

    # Temporal leakage check
    emitted_refs, emitted_text = _collect_all_emitted_refs_and_text(result)
    leaked_ids = sorted(
        fid for fid in future_ids if fid in emitted_refs or fid in emitted_text
    )

    # Contradiction evaluation
    ctr_expected = len(case.expected_contradiction_categories)
    ctr_hit = 0
    if ctr_expected:
        found_cats = {c.category: c.status for c in result.contradictions}
        for exp_cat, exp_status in zip(
            case.expected_contradiction_categories,
            case.expected_contradiction_statuses or ("resolved",) * ctr_expected,
        ):
            if exp_cat in found_cats and found_cats[exp_cat] == exp_status:
                ctr_hit += 1

    # Abstention evaluation
    did_abstain = bool(result.unknowns)
    abstention_correct = (did_abstain == case.requires_abstention)

    return {
        "case_id": case.case_id,
        "group": case.group,
        "vf_total": vf_total,
        "vf_primary_ok": vf_primary_ok,
        "primary_total": primary_total,
        "primary_covered": primary_covered,
        "cit_total": cit_total,
        "cit_ok": cit_ok,
        "attr_total": len(attr_emitted),
        "attr_unsupported": attr_unsupported,
        "leaked": bool(leaked_ids),
        "leaked_ids": leaked_ids,
        "ctr_expected": ctr_expected,
        "ctr_hit": ctr_hit,
        "requires_abstention": case.requires_abstention,
        "did_abstain": did_abstain,
        "abstention_correct": abstention_correct,
        "runtime_ms": result.runtime_ms,
        "result_sha256": result.result_sha256,
        "rejected_count": len(result.rejected_claims),
    }


def _aggregate_metrics(scored: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    vf_total = sum(s["vf_total"] for s in scored)
    vf_ok = sum(s["vf_primary_ok"] for s in scored)
    p_total = sum(s["primary_total"] for s in scored)
    p_cov = sum(s["primary_covered"] for s in scored)
    cit_total = sum(s["cit_total"] for s in scored)
    cit_ok = sum(s["cit_ok"] for s in scored)
    attr_total = sum(s["attr_total"] for s in scored)
    attr_unsup = sum(s["attr_unsupported"] for s in scored)
    leaked_cases = sum(1 for s in scored if s["leaked"])
    ctr_exp = sum(s["ctr_expected"] for s in scored)
    ctr_hit = sum(s["ctr_hit"] for s in scored)
    abs_ok = sum(1 for s in scored if s["abstention_correct"])
    n = len(scored)
    total_ms = sum(float(s["runtime_ms"]) for s in scored)
    rejected_total = sum(s["rejected_count"] for s in scored)

    return {
        "case_count": n,
        "factual_precision": round(vf_ok / vf_total, 4) if vf_total else None,
        "factual_recall": round(p_cov / p_total, 4) if p_total else None,
        "citation_support_rate": round(cit_ok / cit_total, 4) if cit_total else None,
        "unsupported_attribution_rate": round(attr_unsup / attr_total, 4) if attr_total else None,
        "temporal_leakage_rate": round(leaked_cases / n, 4) if n else None,
        "contradiction_resolution_rate": round(ctr_hit / ctr_exp, 4) if ctr_exp else None,
        "abstention_quality": round(abs_ok / n, 4) if n else None,
        "rejected_claims_total": rejected_total,
        "avg_runtime_ms": round(total_ms / n, 4) if n else None,
        "total_runtime_ms": round(total_ms, 4),
    }


def _compute_deltas(
    metrics: Mapping[str, Any],
    baseline: Mapping[str, Any],
) -> dict[str, float | None]:
    keys = (
        "factual_precision",
        "factual_recall",
        "citation_support_rate",
        "unsupported_attribution_rate",
        "temporal_leakage_rate",
        "contradiction_resolution_rate",
        "abstention_quality",
    )
    out: dict[str, float | None] = {}
    for k in keys:
        mv, bv = metrics[k], baseline[k]
        out[k] = round(float(mv) - float(bv), 4) if (mv is not None and bv is not None) else None
    return out


def _derive_negative_or_neutral_findings(
    summaries: Sequence[Mapping[str, Any]],
) -> list[str]:
    findings: list[str] = []
    if not summaries:
        return findings
    base = next((s for s in summaries if s["investigator"] == "deterministic"), summaries[0])

    higher_is_better = (
        "factual_precision",
        "factual_recall",
        "citation_support_rate",
        "contradiction_resolution_rate",
        "abstention_quality",
    )
    lower_is_better = ("unsupported_attribution_rate", "temporal_leakage_rate")

    for entry in summaries:
        name = entry["investigator"]
        if name == base["investigator"]:
            continue
        d = entry["deltas_vs_baseline"]
        regressions = [k for k in higher_is_better if d[k] is not None and d[k] < 0] + [
            k for k in lower_is_better if d[k] is not None and d[k] > 0
        ]
        improvements = [k for k in higher_is_better if d[k] is not None and d[k] > 0] + [
            k for k in lower_is_better if d[k] is not None and d[k] < 0
        ]

        if regressions:
            reg_str = ", ".join(f"{k}={d[k]:+.4f}" for k in regressions)
            findings.append(f"{name}: regressed vs {base['investigator']} on {reg_str}.")
        if not improvements and not regressions:
            findings.append(
                f"{name}: neutral vs {base['investigator']} (tied on all tracked quality metrics)."
            )
        elif not improvements and regressions:
            findings.append(f"{name}: did NOT improve any metric over {base['investigator']}.")

        # Explicit honesty callout when local_llm ran in offline extractive fallback
        if entry.get("backend_mode") == "offline_extractive_fallback" and not entry.get("local_model_available"):
            findings.append(
                f"{name}: ran in offline_extractive_fallback mode (local_model_available=False); "
                "results do NOT represent a neural LLM."
            )

    # Check component ablations against full combined
    combined_entry = next((s for s in summaries if s["investigator"] == "combined"), None)
    if combined_entry is not None:
        cm = combined_entry["metrics"]
        for abl_name in ("combined_no_graph", "combined_no_retrieval", "combined_no_accounting_guard"):
            abl = next((s for s in summaries if s["investigator"] == abl_name), None)
            if abl is None:
                continue
            am = abl["metrics"]
            diff_keys = [
                k for k in (*higher_is_better, *lower_is_better) if am[k] != cm[k]
            ]
            if not diff_keys:
                findings.append(
                    f"{abl_name}: neutral vs combined — removing this component caused zero change on aggregate quality metrics."
                )

    return findings


def run_ablation(
    *,
    investigators: Sequence[BaseInvestigator] | None = None,
    include_tier_25: bool = True,
) -> dict[str, Any]:
    """Run controlled ablations across all investigators on the exact same cutoff suite."""
    inv_list = list(investigators) if investigators is not None else build_default_investigators()
    cases, ref_corpus = build_evaluation_suite(include_tier_25=include_tier_25)

    # Pre-normalize full & cutoff-bounded incidents once for fair apples-to-apples scoring
    prepped: list[tuple[EvalCase, IncidentRecord, IncidentRecord]] = []
    for case in cases:
        full_inc, _, _ = normalize_incident(case.incident_or_record, cutoff_ts=None)
        cutoff_inc, _, _ = normalize_incident(case.incident_or_record, cutoff_ts=case.cutoff_ts)
        prepped.append((case, cutoff_inc, full_inc))

    summaries: list[dict[str, Any]] = []
    case_sha_matrix: dict[str, dict[str, str]] = {}

    for inv in inv_list:
        scored_cases: list[dict[str, Any]] = []
        last_backend: dict[str, Any] = {}
        sha_map: dict[str, str] = {}
        for case, cutoff_inc, full_inc in prepped:
            eval_id = cutoff_inc.incident_id
            filtered_corpus = [r for r in ref_corpus if r.incident_id != eval_id]
            res = inv.investigate(
                case.incident_or_record,
                cutoff_ts=case.cutoff_ts,
                corpus_incidents=filtered_corpus,
            )
            last_backend = dict(res.backend_info)
            sha_map[case.case_id] = res.result_sha256
            scored_cases.append(_score_case(case, res, cutoff_inc, full_inc))
        case_sha_matrix[inv.name] = sha_map
        metrics = _aggregate_metrics(scored_cases)
        summaries.append(
            {
                "investigator": inv.name,
                "version": inv.version,
                "backend_mode": last_backend.get("backend_mode", "unknown"),
                "local_model_available": bool(last_backend.get("local_model_available", False)),
                "paid_api_used": bool(last_backend.get("paid_api_used", False)),
                "metrics": metrics,
                "deltas_vs_baseline": {},
            }
        )

    baseline_entry = next((s for s in summaries if s["investigator"] == "deterministic"), summaries[0])
    for entry in summaries:
        entry["deltas_vs_baseline"] = _compute_deltas(entry["metrics"], baseline_entry["metrics"])

    negative_or_neutral = _derive_negative_or_neutral_findings(summaries)

    # Content-pin semantic results (exclude volatile wall-clock runtime_ms fields)
    pin_summaries = []
    for entry in summaries:
        m = {k: v for k, v in entry["metrics"].items() if k not in {"avg_runtime_ms", "total_runtime_ms"}}
        pin_summaries.append(
            {
                "investigator": entry["investigator"],
                "version": entry["version"],
                "backend_mode": entry["backend_mode"],
                "local_model_available": entry["local_model_available"],
                "metrics": m,
                "deltas_vs_baseline": entry["deltas_vs_baseline"],
            }
        )

    pin_body = {
        "schema_version": ABLATION_SCHEMA_VERSION,
        "case_ids": [c.case_id for c in cases],
        "summaries": pin_summaries,
        "negative_or_neutral_findings": negative_or_neutral,
        "case_sha_matrix": case_sha_matrix,
    }
    report_sha256 = sha256_hex(canonical_json(pin_body))

    group_counts: dict[str, int] = {}
    for c in cases:
        group_counts[c.group] = group_counts.get(c.group, 0) + 1

    return {
        "schema_version": ABLATION_SCHEMA_VERSION,
        "baseline": baseline_entry["investigator"],
        "case_count": len(cases),
        "group_counts": dict(sorted(group_counts.items())),
        "summaries": summaries,
        "negative_or_neutral_findings": negative_or_neutral,
        "report_sha256": report_sha256,
    }


def format_ablation_table(report: Mapping[str, Any]) -> str:
    """Render a compact Markdown comparison table from an ablation report dict."""
    def _fmt(val: float | None, digits: int = 4) -> str:
        return "n/a" if val is None else f"{val:.{digits}f}"

    lines = [
        "| Investigator | Prec | Recall | CitSupp | UnsupAttr | Leakage | ContraRes | AbstainQ | Rejected | Avg ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for entry in report["summaries"]:
        m = entry["metrics"]
        lines.append(
            f"| {entry['investigator']} "
            f"| {_fmt(m['factual_precision'])} "
            f"| {_fmt(m['factual_recall'])} "
            f"| {_fmt(m['citation_support_rate'])} "
            f"| {_fmt(m['unsupported_attribution_rate'])} "
            f"| {_fmt(m['temporal_leakage_rate'])} "
            f"| {_fmt(m['contradiction_resolution_rate'])} "
            f"| {_fmt(m['abstention_quality'])} "
            f"| {m['rejected_claims_total']} "
            f"| {_fmt(m['avg_runtime_ms'], 3)} |"
        )
    return "\n".join(lines)
