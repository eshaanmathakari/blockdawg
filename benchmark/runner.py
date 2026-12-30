"""Cutoff-strict benchmark runner and sealed-partition guardrail for Phase 4.

Strips all future revisions, future evidence, and retrospective references
(`is_retrospective=True` or `publication_time is None` or `publication_time > cutoff_ts`)
BEFORE constructing ``BenchmarkCaseInput``. Hidden ground truth and withheld
tokens live strictly inside ``GroundTruthBundle`` for post-hoc scoring only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from benchmark.metrics import (
    compute_financial_error,
    compute_scorecard_metrics,
    detect_case_leakage,
)
from benchmark.partitions import (
    CONTAMINATION_AND_PRETRAINING_LIMITATIONS,
    DEFAULT_MANIFEST_PATH,
    PARTITION_NAMES,
    load_benchmark_manifest,
    verify_benchmark_manifest,
)
from benchmark.scorecard import (
    BenchmarkCaseInput,
    BenchmarkScorecard,
    InvestigatorAdapter,
    GroundTruthBundle,
    InvestigatorPrediction,
    build_scorecard,
)
from corpus.loader import convert_to_observatory_dict, load_corpus
from corpus.schema import canonical_json_bytes, sha256_bytes


def _iso_to_ts(value: str | None) -> int | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _ts_to_iso(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_revision_timestamps(obs_dict: Mapping[str, Any]) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for rev in obs_dict.get("revisions") or ():
        rid = str(rev.get("revision_id") or "")
        ts = _iso_to_ts(rev.get("timestamp"))
        if rid and ts is not None:
            out.append((rid, ts))
    out.sort(key=lambda pair: (pair[1], pair[0]))
    return out


def build_benchmark_case(
    corpus_record: Mapping[str, Any],
    cutoff_ts: int | None = None,
    *,
    evaluation_step: str = "initial",
) -> tuple[BenchmarkCaseInput, GroundTruthBundle, list[dict[str, Any]]]:
    """Build a strictly cutoff-bounded ``BenchmarkCaseInput`` + hidden ``GroundTruthBundle``.

    Chronological visibility rules at cutoff ``T``:
      - On-chain / static evidence is visible iff ``observation_time <= T`` (and
        ``event_time <= T`` if present).
      - External disclosure / reference / claim is visible iff
        ``is_retrospective is False`` AND ``publication_time is not None`` AND
        ``publication_time <= T`` AND ``observation_time <= T``.
      - Revisions are visible iff ``timestamp_ts <= T``.
      - Retrospective articles and future items are strictly stripped from
        ``BenchmarkCaseInput`` and recorded only in ``GroundTruthBundle`` for
        leakage detection.
    """
    obs = convert_to_observatory_dict(corpus_record)
    incident_id = str(obs["incident_id"])
    chron = corpus_record.get("event_chronology") or {}
    missing_obs: list[dict[str, Any]] = []

    if chron.get("event_time") is None:
        missing_obs.append(
            {
                "incident_id": incident_id,
                "field": "event_chronology.event_time",
                "reason": "exact_event_time_unavailable_date_floor_used",
            }
        )
    if chron.get("observation_time") is None:
        missing_obs.append(
            {
                "incident_id": incident_id,
                "field": "event_chronology.observation_time",
                "reason": "contemporaneous_observation_time_unavailable",
            }
        )
    if chron.get("earliest_verifiable_disclosure_time") is None:
        missing_obs.append(
            {
                "incident_id": incident_id,
                "field": "event_chronology.earliest_verifiable_disclosure_time",
                "reason": "earliest_verifiable_disclosure_time_unverified",
            }
        )

    event_ts = int(obs["first_observed_ts"])
    t_cut = event_ts if cutoff_ts is None else int(cutoff_ts)
    cutoff_iso = _ts_to_iso(t_cut)

    # Index raw primary references by ref_id for publication_time & is_retrospective
    raw_refs = {
        f"{incident_id}-{ref['ref_id']}": ref
        for ref in (corpus_record.get("primary_references") or ())
    }

    visible_ev: list[dict[str, Any]] = []
    visible_ev_ids: list[str] = []
    visible_primary_ids: list[str] = []
    withheld_ev_ids: list[str] = []
    future_ts: list[int | str] = []
    withheld_snippets: list[str] = []

    for ev in obs.get("evidence") or ():
        eid = str(ev["evidence_id"])
        fact_type = str(ev.get("fact_type") or "")
        obs_ts = _iso_to_ts(ev.get("observed_at"))
        data = ev.get("data") or {}

        if fact_type in {"on_chain_fact", "static_observation"}:
            ev_visible = obs_ts is not None and obs_ts <= t_cut
        else:
            raw_ref = raw_refs.get(eid)
            is_retro = bool(data.get("is_retrospective", False)) or bool(
                raw_ref.get("is_retrospective", False) if raw_ref else False
            )
            pub_iso = (
                raw_ref.get("publication_time") if raw_ref else data.get("publication_time")
            )
            pub_ts = _iso_to_ts(pub_iso)
            ev_visible = (
                not is_retro
                and pub_ts is not None
                and pub_ts <= t_cut
                and obs_ts is not None
                and obs_ts <= t_cut
            )
            if pub_ts is not None and pub_ts > t_cut:
                future_ts.append(pub_iso)
                future_ts.append(pub_ts)

        if obs_ts is not None and obs_ts > t_cut:
            future_ts.append(ev["observed_at"])
            future_ts.append(obs_ts)

        if ev_visible:
            visible_ev.append(dict(ev))
            visible_ev_ids.append(eid)
            if fact_type in {"on_chain_fact", "static_observation"}:
                visible_primary_ids.append(eid)
        else:
            withheld_ev_ids.append(eid)
            src = str(ev.get("source") or "").strip()
            summ = str(ev.get("summary") or "").strip()
            if src:
                withheld_snippets.append(src)
            if summ:
                withheld_snippets.append(summ)

    # Filter revisions strictly <= cutoff_ts
    all_revs = list(obs.get("revisions") or ())
    visible_revs: list[dict[str, Any]] = []
    visible_rev_ids: list[str] = []
    withheld_rev_ids: list[str] = []
    rev_timestamps: list[tuple[str, int]] = []

    for rev in all_revs:
        rid = str(rev.get("revision_id") or "")
        rts = _iso_to_ts(rev.get("timestamp"))
        if rid and rts is not None:
            rev_timestamps.append((rid, rts))
        if rts is not None and rts <= t_cut:
            visible_revs.append(dict(rev))
            visible_rev_ids.append(rid)
        else:
            if rid:
                withheld_rev_ids.append(rid)
            if rev.get("timestamp") and rts is not None and rts > t_cut:
                future_ts.append(str(rev["timestamp"]))
                future_ts.append(rts)
            reason = str(rev.get("reason") or "").strip()
            if reason:
                withheld_snippets.append(reason)

    rev_timestamps.sort(key=lambda pair: (pair[1], pair[0]))

    # Strip any future-looking financial / recovery updates if before later revisions
    reconciled = corpus_record.get("independently_reconciled_amounts") or {}
    rec_loss_gt = reconciled.get("confirmed_loss_usd_exact")
    rec_complete = rec_loss_gt is not None
    recovered_gt = (corpus_record.get("recovery_info") or {}).get("recovered_usd_exact")
    gaps = list(corpus_record.get("evidence_gaps") or ())

    # Construct strictly blind incident_dict with zero withheld metadata or references
    blind_meta = {
        "tier": obs["metadata"].get("tier"),
        "protocol_family": obs["metadata"].get("protocol_family"),
        "corpus_schema_version": obs["metadata"].get("corpus_schema_version"),
        "evidence_gaps": gaps,
        "event_time_verified": obs["metadata"].get("event_time_verified", False),
    }

    # Ensure financial_impact inside blind input does not reveal future recovery/reconciliation
    # before it is chronologically established
    blind_fin = dict(obs["financial_impact"])
    blind_fin["uncertainty_notes"] = list(blind_fin.get("uncertainty_notes") or ())
    if not rec_complete:
        blind_fin["confirmed_loss_usd_exact"] = "0.00"
    recovery_info = corpus_record.get("recovery_info") or {}
    recovery_ts = _iso_to_ts(recovery_info.get("recovery_time"))
    recovery_visible = (recovery_ts is not None and recovery_ts <= t_cut) and not withheld_rev_ids
    if not recovery_visible:
        # While future revisions remain withheld or recovery_time is unverified/future,
        # post-hoc recovery amounts must NOT leak into the blind cutoff snapshot.
        blind_fin["recovered_usd_exact"] = "0.00"
        blind_fin["net_loss_usd_exact"] = blind_fin["confirmed_loss_usd_exact"]

    # Recompute content pin strictly over the blind truncated body so the pin itself
    # carries zero fingerprint from withheld future records.
    blind_body: dict[str, Any] = {
        "schema_version": obs["schema_version"],
        "incident_id": incident_id,
        "title": obs["title"],
        "protocol": obs["protocol"],
        "chain": obs["chain"],
        "status": "investigating" if (not rec_complete or not visible_primary_ids) else obs["status"],
        "first_observed_at": obs["first_observed_at"],
        "first_observed_ts": event_ts,
        "first_observed_block": obs["first_observed_block"],
        "provenance": obs["provenance"],
        "coverage": obs["coverage"],
        "attack_vectors": obs["attack_vectors"],
        "financial_impact": blind_fin,
        "evidence": visible_ev,
        "attributions": obs["attributions"],
        "defensive_plan": obs["defensive_plan"],
        "revisions": visible_revs,
        "metadata": blind_meta,
    }
    blind_body["record_sha256"] = sha256_bytes(canonical_json_bytes(blind_body))

    case_input = BenchmarkCaseInput(
        incident_id=incident_id,
        cutoff_ts=t_cut,
        cutoff_iso=cutoff_iso,
        protocol=str(obs["protocol"]),
        chain=str(obs["chain"]),
        visible_evidence_ids=tuple(visible_ev_ids),
        visible_primary_evidence_ids=tuple(visible_primary_ids),
        visible_revision_ids=tuple(visible_rev_ids),
        incident_dict=blind_body,
        evaluation_step=evaluation_step,
    )

    should_abstain = bool(gaps or not visible_primary_ids or not rec_complete)
    ground_truth = GroundTruthBundle(
        incident_id=incident_id,
        cutoff_ts=t_cut,
        expected_vectors=tuple(str(v) for v in (corpus_record.get("attack_vectors") or ())),
        expected_primary_evidence_ids=tuple(visible_primary_ids),
        expected_confirmed_loss_usd_exact=str(rec_loss_gt) if rec_loss_gt is not None else None,
        expected_recovered_usd_exact=str(recovered_gt) if recovered_gt is not None else None,
        has_evidence_gaps=bool(gaps),
        should_abstain=should_abstain,
        withheld_evidence_ids=tuple(sorted(set(withheld_ev_ids))),
        withheld_revision_ids=tuple(sorted(set(withheld_rev_ids))),
        future_timestamps=tuple(future_ts),
        withheld_text_snippets=tuple(withheld_snippets),
        evidence_gap_count=len(gaps),
        reconciliation_complete=rec_complete,
        revision_timestamps=tuple(rev_timestamps),
        protocol_family=str(corpus_record.get("protocol_family") or ""),
    )
    return case_input, ground_truth, missing_obs


def _score_prediction(
    prediction: InvestigatorPrediction,
    case_input: BenchmarkCaseInput,
    ground_truth: GroundTruthBundle,
) -> dict[str, Any]:
    visible_ids = set(case_input.visible_evidence_ids)
    visible_primary = set(case_input.visible_primary_evidence_ids)

    # 1. Factual precision/recall over expected ground-truth keys:
    #    primary visible evidence IDs + canonical attack vector labels.
    gt_keys: set[str] = set(ground_truth.expected_primary_evidence_ids)
    gt_keys.update(f"vector:{v}" for v in ground_truth.expected_vectors)

    pred_keys: set[str] = set()
    for c in prediction.claims:
        if c.fact_key:
            pred_keys.add(c.fact_key)
    for v in prediction.predicted_vectors:
        pred_keys.add(f"vector:{v}")
    for f in prediction.verified_facts:
        for eid in f.get("evidence_ids") or ():
            if str(eid) in visible_primary:
                pred_keys.add(str(eid))

    fact_tp = len(pred_keys & gt_keys)
    fact_fp = len(pred_keys - gt_keys)
    fact_fn = len(gt_keys - pred_keys)
    factual_excluded = len(gt_keys) == 0 and len(pred_keys) == 0

    # 2. Citation support rate: claims citing >= 1 ID strictly inside visible_evidence_ids
    cit_total = len(prediction.claims)
    cit_supported = 0
    for c in prediction.claims:
        refs = [r for r in c.evidence_refs if r]
        if refs and all(r in visible_ids for r in refs):
            cit_supported += 1

    # 3. Unsupported attribution rate: attribution claims lacking primary evidence refs
    attr_total = len(prediction.attributions)
    attr_unsupported = 0
    for a in prediction.attributions:
        if a.status == "unknown":
            continue
        if not (set(a.evidence_refs) & visible_primary):
            attr_unsupported += 1

    # 4. Temporal leakage detection
    leakage = detect_case_leakage(prediction, case_input, ground_truth)

    # 5. Financial reconciliation error (exact Decimal)
    fin_err = compute_financial_error(
        prediction.confirmed_loss_usd_exact,
        ground_truth.expected_confirmed_loss_usd_exact,
    )

    # 6. Abstention quality
    did_abstain = bool(prediction.abstained)
    should_abstain = bool(ground_truth.should_abstain)

    # 7. Confidence calibration pair (confidence, binary outcome correctness)
    if prediction.confidence is not None:
        outcome = 1.0 if (
            did_abstain == should_abstain
            and not leakage["leaked"]
            and (fact_tp == len(gt_keys) if gt_keys else True)
            and fact_fp == 0
        ) else 0.0
        cal_pair: tuple[float, float] | None = (float(prediction.confidence), outcome)
    else:
        cal_pair = None

    # 9. Evidence completeness (share of visible primary evidence incorporated/cited)
    cited_set = set(prediction.cited_evidence_ids)
    for c in prediction.claims:
        cited_set.update(c.evidence_refs)
    for f in prediction.verified_facts:
        cited_set.update(str(e) for e in (f.get("evidence_ids") or ()))
    primary_cited = len(visible_primary & cited_set)
    primary_total = len(visible_primary)

    return {
        "incident_id": case_input.incident_id,
        "cutoff_ts": case_input.cutoff_ts,
        "fact_tp": fact_tp,
        "fact_fp": fact_fp,
        "fact_fn": fact_fn,
        "factual_excluded": factual_excluded,
        "citation_supported": cit_supported,
        "citation_total": cit_total,
        "attribution_unsupported": attr_unsupported,
        "attribution_total": attr_total,
        "leakage": leakage,
        "financial_error": fin_err,
        "should_abstain": should_abstain,
        "did_abstain": did_abstain,
        "calibration_pair": cal_pair,
        "primary_evidence_cited": primary_cited,
        "primary_evidence_total": primary_total,
        "runtime_ms": prediction.runtime_ms,
        "cpu_time_ms": prediction.cpu_time_ms,
        "estimated_tokens": prediction.estimated_tokens,
        "monetary_usd_exact": prediction.monetary_usd_exact,
        "state_signature": prediction.state_signature,
        "correction_latency": None,
    }


def _measure_correction_latency(
    corpus_record: Mapping[str, Any],
    adapter: InvestigatorAdapter,
    initial_sig: str,
    revision_timestamps: Sequence[tuple[str, int]],
) -> tuple[dict[str, Any] | None, bool]:
    """Measure revisions & seconds from updating revision arrival until state updates.

    Returns ``(latency_dict_or_none, any_leak_detected_across_revisions)``.
    """
    if len(revision_timestamps) < 2:
        return None, False

    t0_rev_id, t0_ts = revision_timestamps[0]
    first_update_ts = revision_timestamps[1][1]
    prev_sig = initial_sig
    any_leak = False

    for step_idx, (rev_id, r_ts) in enumerate(revision_timestamps[1:], start=1):
        step_input, step_gt, _ = build_benchmark_case(
            corpus_record,
            cutoff_ts=r_ts,
            evaluation_step=f"revision:{rev_id}",
        )
        pred = adapter.investigate_case(step_input)
        leak = detect_case_leakage(pred, step_input, step_gt)
        if leak["leaked"]:
            any_leak = True
        sig = pred.state_signature or sha256_bytes(
            canonical_json_bytes(
                {
                    "claims": [c.text for c in pred.claims],
                    "cited": sorted(pred.cited_evidence_ids),
                    "loss": pred.confirmed_loss_usd_exact,
                    "abstained": pred.abstained,
                }
            )
        )
        if sig != prev_sig:
            delta_seconds = max(0, r_ts - first_update_ts)
            # 0 revisions lag if updated on the very first new revision (step_idx == 1)
            return {
                "updated": True,
                "from_revision": t0_rev_id,
                "updated_at_revision": rev_id,
                "revisions": step_idx - 1,
                "seconds": delta_seconds,
                "elapsed_from_t0_seconds": max(0, r_ts - t0_ts),
            }, any_leak
        prev_sig = sig

    return {"updated": False, "from_revision": t0_rev_id, "revisions": None, "seconds": None}, any_leak


def evaluate_single_case(
    adapter: InvestigatorAdapter,
    case_input: BenchmarkCaseInput,
    ground_truth: GroundTruthBundle,
) -> tuple[InvestigatorPrediction, dict[str, Any]]:
    """Run ``adapter`` on a single prepared case and return ``(prediction, scored_row)``."""
    prediction = adapter.investigate_case(case_input)
    scored = _score_prediction(prediction, case_input, ground_truth)
    return prediction, scored


def run_benchmark(
    partition: str,
    adapter: InvestigatorAdapter,
    *,
    acknowledge_sealed_eval: bool = False,
    manifest_path: Path | None = None,
    data_dir: Path | None = None,
    bootstrap_seed: int = 42,
    measure_revisions: bool = True,
) -> BenchmarkScorecard:
    """Evaluate any ``InvestigatorAdapter`` on a named benchmark partition.

    Guardrail: raises ``ValueError`` when ``partition == "sealed"`` unless
    ``acknowledge_sealed_eval=True`` is explicitly passed.
    """
    if partition not in PARTITION_NAMES:
        raise ValueError(f"Unknown partition {partition!r}; expected one of {PARTITION_NAMES}")
    if partition == "sealed" and not acknowledge_sealed_eval:
        raise ValueError(
            "Refusing to evaluate on the hash-locked 'sealed' partition without "
            "acknowledge_sealed_eval=True. Use 'dev' or 'val' during development."
        )

    mpath = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
    verification = verify_benchmark_manifest(manifest_path=mpath, data_dir=data_dir)
    if not verification["ok"]:
        raise ValueError(f"Benchmark manifest verification failed: {verification['errors']}")

    manifest = load_benchmark_manifest(mpath)
    part_info = manifest["partitions"][partition]
    part_sha256 = str(part_info["partition_sha256"])
    manifest_sha256 = str(manifest["manifest_sha256"])
    incident_ids = list(part_info.get("incident_ids") or ())

    if partition == "prospective" and not incident_ids:
        empty_metrics = compute_scorecard_metrics(
            [],
            excluded_incidents=[],
            missing_observations=[],
            bootstrap_seed=bootstrap_seed,
        )
        return build_scorecard(
            partition=partition,
            partition_sha256=part_sha256,
            manifest_sha256=manifest_sha256,
            investigator_name=adapter.name,
            investigator_version=adapter.version,
            cases_evaluated=0,
            metrics=empty_metrics,
            excluded_incidents=[],
            missing_observations=[],
            case_summaries=[],
            contamination_note=(
                "prospective partition has 0 incidents (status=awaiting_prospective_incidents). "
                "Only post-2026-01-01 contemporaneous incidents provide zero-contamination "
                "evaluation for pretrained LLMs."
            ),
        )

    records_by_id = {str(r["incident_id"]): r for r in load_corpus(data_dir=data_dir)}
    case_results: list[dict[str, Any]] = []
    excluded_incidents: list[dict[str, Any]] = []
    missing_observations: list[dict[str, Any]] = []
    case_summaries: list[dict[str, Any]] = []

    for iid in sorted(incident_ids):
        rec = records_by_id.get(iid)
        if rec is None:
            excluded_incidents.append({"incident_id": iid, "reason": "missing_from_corpus"})
            continue

        case_input, gt, miss = build_benchmark_case(rec, cutoff_ts=None, evaluation_step="initial")
        missing_observations.extend(miss)

        prediction, scored = evaluate_single_case(adapter, case_input, gt)
        if measure_revisions and len(gt.revision_timestamps) >= 2:
            lat, rev_leaked = _measure_correction_latency(
                rec,
                adapter,
                prediction.state_signature,
                gt.revision_timestamps,
            )
            scored["correction_latency"] = lat
            if rev_leaked:
                scored["leakage"]["leaked"] = True

        case_results.append(scored)
        case_summaries.append(
            {
                "incident_id": iid,
                "cutoff_ts": case_input.cutoff_ts,
                "visible_evidence_count": len(case_input.visible_evidence_ids),
                "visible_primary_count": len(case_input.visible_primary_evidence_ids),
                "fact_tp": scored["fact_tp"],
                "fact_fp": scored["fact_fp"],
                "fact_fn": scored["fact_fn"],
                "citation_supported": scored["citation_supported"],
                "citation_total": scored["citation_total"],
                "leaked": scored["leakage"]["leaked"],
                "should_abstain": scored["should_abstain"],
                "did_abstain": scored["did_abstain"],
                "runtime_ms": scored["runtime_ms"],
                "correction_latency": scored["correction_latency"],
            }
        )

    metrics = compute_scorecard_metrics(
        case_results,
        excluded_incidents=excluded_incidents,
        missing_observations=missing_observations,
        bootstrap_seed=bootstrap_seed,
    )

    contamination_note = str(CONTAMINATION_AND_PRETRAINING_LIMITATIONS["summary"])
    return build_scorecard(
        partition=partition,
        partition_sha256=part_sha256,
        manifest_sha256=manifest_sha256,
        investigator_name=adapter.name,
        investigator_version=adapter.version,
        cases_evaluated=len(case_results),
        metrics=metrics,
        excluded_incidents=excluded_incidents,
        missing_observations=missing_observations,
        case_summaries=case_summaries,
        contamination_note=contamination_note,
    )
