"""Multi-modality Disagreement Engine for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Treats disagreement between complementary intelligence systems (Statistical,
Graph, Temporal, LLM, Deterministic) as a first-class signal rather than
silently averaging away strong dissent.
"""

from __future__ import annotations

import math
from typing import Mapping

from intelligence.contracts import (
    DisagreementReport,
    MODALITY_NAMES,
    PairwiseDissent,
    SubsystemVerdict,
    VerificationReport,
    validate_unit_float,
)

_HIGH_LABELS: frozenset[str] = frozenset({"anomalous", "critical", "contradicted"})
_LOW_LABELS: frozenset[str] = frozenset({"normal", "benign_regime_shift"})
_LOG2_3: float = math.log2(3.0)


def _soft_distribution(verdict: SubsystemVerdict) -> tuple[float, float, float]:
    """Map a ``SubsystemVerdict`` to soft probabilities ``(benign, anomalous, abstain)``."""
    certainty = max(0.0, min(1.0, 1.0 - verdict.epistemic_uncertainty))
    if verdict.label == "abstain":
        return (0.0, 0.0, 1.0)
    if verdict.label in _HIGH_LABELS:
        anom = certainty
        return (0.0, anom, max(0.0, 1.0 - anom))
    if verdict.label in _LOW_LABELS:
        ben = certainty
        return (ben, 0.0, max(0.0, 1.0 - ben))
    # "watch": split probability mass according to risk_score
    anom = verdict.risk_score * certainty
    ben = (1.0 - verdict.risk_score) * certainty
    return (ben, anom, max(0.0, 1.0 - anom - ben))


def _entropy_3(probs: tuple[float, float, float]) -> float:
    h = 0.0
    for p in probs:
        if p > 1e-12:
            h -= p * math.log2(p)
    return max(0.0, h)


def _modality_polarity(label: str) -> int:
    if label in _HIGH_LABELS:
        return 1
    if label in _LOW_LABELS:
        return -1
    return 0


class DisagreementEngine:
    """Computes formal disagreement metrics, hard-veto conflicts, and escalation routes."""

    def __init__(
        self,
        *,
        conflict_escalation_threshold: float = 0.30,
        jsd_escalation_threshold: float = 0.25,
        pairwise_delta_threshold: float = 0.25,
        high_uncertainty_threshold: float = 0.65,
        alert_risk_threshold: float = 0.60,
        benign_max_risk_threshold: float = 0.35,
    ) -> None:
        self.conflict_escalation_threshold = validate_unit_float(conflict_escalation_threshold)
        self.jsd_escalation_threshold = validate_unit_float(jsd_escalation_threshold)
        self.pairwise_delta_threshold = validate_unit_float(pairwise_delta_threshold)
        self.high_uncertainty_threshold = validate_unit_float(high_uncertainty_threshold)
        self.alert_risk_threshold = validate_unit_float(alert_risk_threshold)
        self.benign_max_risk_threshold = validate_unit_float(benign_max_risk_threshold)

    def _compute_jsd(self, active_verdicts: list[SubsystemVerdict]) -> float:
        """Normalized Jensen-Shannon divergence in ``[0.0, 1.0]`` across active modalities."""
        if len(active_verdicts) < 2:
            return 0.0
        dists = [_soft_distribution(v) for v in active_verdicts]
        n = float(len(dists))
        mean_dist = (
            sum(d[0] for d in dists) / n,
            sum(d[1] for d in dists) / n,
            sum(d[2] for d in dists) / n,
        )
        mean_h = sum(_entropy_3(d) for d in dists) / n
        jsd = max(0.0, _entropy_3(mean_dist) - mean_h) / _LOG2_3
        return validate_unit_float(min(1.0, jsd), "modality_jsd")

    def _detect_hard_vetoes(self, verdicts: Mapping[str, SubsystemVerdict]) -> list[str]:
        vetoes: list[str] = []
        det = verdicts.get("deterministic")
        llm = verdicts.get("llm")
        stat = verdicts.get("statistical")
        graph = verdicts.get("graph")
        temp = verdicts.get("temporal")

        if det is not None and det.label == "contradicted":
            vetoes.append("contradicted_evidence_present")

        if det is not None and llm is not None and det.label != "abstain" and llm.label != "abstain":
            p_det = _modality_polarity(det.label)
            p_llm = _modality_polarity(llm.label)
            if (p_det != 0 and p_llm != 0 and p_det != p_llm) or abs(det.risk_score - llm.risk_score) >= 0.45:
                vetoes.append("deterministic_vs_llm_conflict")

        if det is not None and det.label in {"critical", "anomalous"}:
            for mod, sv in sorted(verdicts.items()):
                if mod == "deterministic":
                    continue
                if sv.label in _LOW_LABELS and sv.confidence >= 0.50:
                    vetoes.append("deterministic_invariant_violation_overridden")
                    break

        if (
            stat is not None
            and stat.label in {"anomalous", "critical"}
            and graph is not None
            and graph.label in _LOW_LABELS
            and graph.confidence >= 0.50
            and temp is not None
            and temp.label in _LOW_LABELS
            and temp.confidence >= 0.50
        ):
            vetoes.append("isolated_statistical_anomaly_vs_normal_graph_temporal")

        if (
            graph is not None
            and graph.label in {"anomalous", "critical"}
            and stat is not None
            and stat.label == "normal"
            and stat.confidence >= 0.50
        ):
            vetoes.append("novel_graph_motif_vs_normal_statistical")

        return vetoes

    def analyze(self, verdicts: Mapping[str, SubsystemVerdict]) -> DisagreementReport:
        """Compute disagreement score, JSD, hard vetoes, dissents, and escalation route."""
        if not verdicts:
            return DisagreementReport(
                conflict_score=0.0,
                modality_jsd=0.0,
                mean_epistemic_uncertainty=1.0,
                hard_veto_conflicts=(),
                pairwise_dissents=(),
                escalation_route="abstain_request_evidence",
                summary_reasons=("No subsystem verdicts provided.",),
            )

        ordered_keys = [m for m in MODALITY_NAMES if m in verdicts] + [
            m for m in sorted(verdicts) if m not in MODALITY_NAMES
        ]
        all_verdicts = [verdicts[k] for k in ordered_keys]
        mean_ep = validate_unit_float(
            sum(v.epistemic_uncertainty for v in all_verdicts) / float(len(all_verdicts))
        )

        # Pairwise confidence- & certainty-weighted conflict across non-abstaining modalities
        active_keys = [k for k in ordered_keys if verdicts[k].label != "abstain"]
        active_verdicts = [verdicts[k] for k in active_keys]

        weights = {
            k: max(0.0, verdicts[k].confidence * (1.0 - verdicts[k].epistemic_uncertainty))
            for k in active_keys
        }

        num = 0.0
        den = 0.0
        dissents: list[PairwiseDissent] = []

        for i in range(len(active_keys)):
            ka = active_keys[i]
            va = verdicts[ka]
            wa = weights[ka]
            pa = _modality_polarity(va.label)
            for j in range(i + 1, len(active_keys)):
                kb = active_keys[j]
                vb = verdicts[kb]
                wb = weights[kb]
                pb = _modality_polarity(vb.label)

                delta = abs(va.risk_score - vb.risk_score)
                ww = wa * wb
                wc = ww * delta
                num += wc
                den += ww

                opp_polarity = pa != 0 and pb != 0 and pa != pb
                if delta >= self.pairwise_delta_threshold or opp_polarity:
                    if opp_polarity:
                        reason_code = "verdict_polarity_conflict"
                    else:
                        reason_code = "score_divergence"
                    shared_or_union_refs = tuple(
                        sorted(set(va.evidence_refs) | set(vb.evidence_refs))
                    )
                    dissents.append(
                        PairwiseDissent(
                            modality_a=ka,
                            modality_b=kb,
                            score_delta=min(1.0, delta),
                            weighted_conflict=min(1.0, wc),
                            reason_code=reason_code,
                            conflicting_evidence_refs=shared_or_union_refs,
                        )
                    )

        conflict_score = validate_unit_float(min(1.0, num / den)) if den > 1e-12 else 0.0
        modality_jsd = self._compute_jsd(active_verdicts)
        hard_vetoes = self._detect_hard_vetoes(verdicts)

        abstain_count = sum(1 for v in all_verdicts if v.label == "abstain")
        majority_abstain = abstain_count >= math.ceil(len(all_verdicts) / 2.0)

        # Certainty-weighted aggregate risk across active modalities
        w_sum = sum(weights.values())
        weighted_risk = (
            sum(weights[k] * verdicts[k].risk_score for k in active_keys) / w_sum
            if w_sum > 1e-12
            else 0.0
        )

        # Deterministic escalation routing — NEVER silently average away strong dissent!
        reasons: list[str] = []
        det = verdicts.get("deterministic")
        det_critical = det is not None and det.label == "critical"
        if hard_vetoes:
            route = "escalate_deep_investigation_and_human_review"
            reasons.append(f"Hard-veto conflict(s): {', '.join(hard_vetoes)}.")
        elif conflict_score >= self.conflict_escalation_threshold or modality_jsd >= self.jsd_escalation_threshold:
            route = "escalate_deep_investigation_and_human_review"
            reasons.append(
                f"High cross-modality disagreement (conflict={conflict_score:.2f}, jsd={modality_jsd:.2f})."
            )
        elif det_critical:
            # Confirmed deterministic critical violation MUST NEVER be silenced into abstain!
            route = "verified_alert_candidate"
            reasons.append("Deterministic critical violation cannot be silenced by abstentions.")
        else:
            stat = verdicts.get("statistical")
            graph = verdicts.get("graph")
            temp = verdicts.get("temporal")
            det_clean = det is None or det.label not in _HIGH_LABELS
            gt_low = all(
                sv is None or sv.risk_score < self.alert_risk_threshold for sv in (graph, temp)
            )
            if stat is not None and stat.label == "benign_regime_shift" and det_clean and gt_low:
                route = "benign_regime_shift"
                reasons.append("Cohort-wide benign regime shift with no structural or deterministic violation.")
            elif majority_abstain or mean_ep >= self.high_uncertainty_threshold:
                route = "abstain_request_evidence"
                reasons.append(
                    f"Insufficient certainty (abstain={abstain_count}/{len(all_verdicts)}, mean_ep={mean_ep:.2f})."
                )
            elif weighted_risk >= self.alert_risk_threshold or (
                det is not None and det.label in {"critical", "anomalous"}
            ):
                route = "verified_alert_candidate"
                reasons.append(f"Low-conflict high-risk consensus (weighted_risk={weighted_risk:.2f}).")
            else:
                route = "consensus_normal"
                reasons.append(f"Low-conflict normal consensus (weighted_risk={weighted_risk:.2f}).")

        if dissents and route == "escalate_deep_investigation_and_human_review":
            reasons.append(f"{len(dissents)} dissenting modality pair(s) recorded.")

        return DisagreementReport(
            conflict_score=conflict_score,
            modality_jsd=modality_jsd,
            mean_epistemic_uncertainty=mean_ep,
            hard_veto_conflicts=tuple(hard_vetoes),
            pairwise_dissents=tuple(dissents),
            escalation_route=route,
            summary_reasons=tuple(reasons),
        )

    def synthesize_overall(
        self,
        verdicts: Mapping[str, SubsystemVerdict],
        disagreement: DisagreementReport,
        verification: VerificationReport | None = None,
    ) -> tuple[float, str, float]:
        """Return ``(overall_risk_score, overall_label, overall_epistemic_uncertainty)``."""
        verification_failed = verification is not None and not verification.passed
        if not verdicts:
            if verification_failed:
                return 0.70, "contradicted", 1.0
            return 0.0, "abstain", 1.0

        det = verdicts.get("deterministic")
        det_critical = det is not None and det.label == "critical"
        active = [v for v in verdicts.values() if v.label != "abstain"]
        if not active:
            if verification_failed:
                return 0.70, "contradicted", disagreement.mean_epistemic_uncertainty
            return 0.0, "abstain", disagreement.mean_epistemic_uncertainty

        # Epistemic asymmetry: absence of a deterministic conservation violation is NOT
        # proof of behavioral benignness (whereas deterministic critical/contradicted IS
        # authoritative). When behavioral modalities signal anomaly outside a benign
        # regime shift, down-weight deterministic's benign vote so it cannot silence
        # genuine multi-modal behavioral anomalies.
        det_normal = det is not None and det.label == "normal"
        behavioral = [
            v for v in active if v.modality in {"statistical", "graph", "temporal", "llm"}
        ]
        behavioral_signals_anomaly = False
        if det_normal and disagreement.escalation_route != "benign_regime_shift" and behavioral:
            sorted_beh_risks = sorted((v.risk_score for v in behavioral), reverse=True)
            top2_mean = sum(sorted_beh_risks[:2]) / float(min(2, len(sorted_beh_risks)))
            elevated_count = sum(
                1 for v in behavioral if v.risk_score >= 0.45 or v.label in {"anomalous", "critical"}
            )
            behavioral_signals_anomaly = top2_mean >= 0.50 or elevated_count >= 2

        weights: list[float] = []
        for v in active:
            w = max(1e-6, v.confidence * (1.0 - v.epistemic_uncertainty))
            if v.modality == "deterministic" and behavioral_signals_anomaly:
                w = max(1e-6, w * 0.20)
            weights.append(w)
        w_sum = sum(weights)
        weighted_risk = sum(w * v.risk_score for w, v in zip(weights, active)) / w_sum

        # Preserve deterministic violations & verification failures (never wash out!)
        if det_critical and det is not None:
            weighted_risk = max(weighted_risk, det.risk_score)
        if verification_failed:
            weighted_risk = max(weighted_risk, 0.70)

        risk_score = validate_unit_float(min(1.0, weighted_risk), "overall_risk_score")
        ep = disagreement.mean_epistemic_uncertainty

        route = disagreement.escalation_route
        if det_critical:
            label = "critical"
        elif verification_failed and route in {"abstain_request_evidence", "consensus_normal", "benign_regime_shift"}:
            label = "contradicted"
        elif route == "abstain_request_evidence":
            label = "abstain"
        elif route == "benign_regime_shift":
            label = "benign_regime_shift"
        elif "contradicted_evidence_present" in disagreement.hard_veto_conflicts:
            label = "contradicted"
        elif route == "escalate_deep_investigation_and_human_review":
            if risk_score >= 0.70:
                label = "anomalous"
            else:
                label = "watch"
        elif route == "verified_alert_candidate":
            label = "critical" if risk_score >= 0.80 else "anomalous"
        else:
            label = "normal" if risk_score <= self.benign_max_risk_threshold else "watch"

        return risk_score, label, ep
