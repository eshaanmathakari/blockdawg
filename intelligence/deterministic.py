"""Deterministic Intelligence subsystem for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).
Conforms to ``IntelligenceSubsystem`` (``modality = "deterministic"``).

Enforces:
  - ADR-001: Exact ``int`` / ``Decimal`` / ``Fraction`` arithmetic only
    (zero binary ``float`` / ``bool`` for financial invariants).
  - Exact conservation checks (expected vs observed balance, inflow/outflow/fee,
    flash-loan atomic repayment, gross - recovered == net, share-price ratio jump).
  - Exact contradiction detection across conflicting claimed amounts.
  - Strict temporal causality checks (no future timestamps ``> as_of_ts`` and
    monotonic sequence ordering).
  - Evidence integrity verification (embedded SHA-256 checks + abstention when
    no primary evidence or exact amounts are present).
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import hashlib
import re
from typing import Any, Mapping

from intelligence.contracts import (
    ClaimRecord,
    SignalObservation,
    SubsystemVerdict,
    validate_exact_decimal_str,
)

DETERMINISTIC_INTEL_VERSION = "0.5.0"

_EMBEDDED_SHA256_RE = re.compile(r"^sha256:([0-9a-fA-F]{64}):(.*)$", re.DOTALL)


def _to_exact_decimal(value: Any, name: str) -> Decimal:
    """Parse exact Decimal rejecting float/bool/non-finite per ADR-001."""
    norm = validate_exact_decimal_str(value, name)
    return Decimal(norm)


def _to_exact_decimal_opt(amounts: Mapping[str, Any], *keys: str) -> tuple[str | None, Decimal | None]:
    for k in keys:
        if k in amounts:
            return k, _to_exact_decimal(amounts[k], k)
    return None, None


def _parse_ts_opt(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str) and value.strip():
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
    return None


def _fmt_dec(val: Decimal) -> str:
    return format(val, "f")


class DeterministicIntelligence:
    """Exact arithmetic, conservation, causality, and evidence-integrity verifier."""

    modality = "deterministic"
    version = DETERMINISTIC_INTEL_VERSION

    def __init__(
        self,
        *,
        max_share_ratio_jump: Fraction = Fraction(1, 5),
        contradiction_tolerance_pct: Decimal = Decimal("5"),
        require_monotonic_timestamps: bool = True,
    ) -> None:
        self.max_share_ratio_jump = max_share_ratio_jump
        self.contradiction_tolerance_pct = contradiction_tolerance_pct
        self.require_monotonic_timestamps = bool(require_monotonic_timestamps)

    def _check_financial_invariants(
        self,
        observation: SignalObservation,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[str], list[ClaimRecord]]:
        """Run exact Decimal/Fraction invariant and contradiction checks."""
        amounts = observation.exact_amounts
        checks: dict[str, Any] = {}
        contradictions: list[dict[str, Any]] = []
        violations: list[str] = []
        claims: list[ClaimRecord] = []

        # Defensive ADR-001 check even if caller bypassed dataclass __post_init__
        for k, v in amounts.items():
            if isinstance(v, (bool, float)):
                raise ValueError(f"ADR-001 violation: exact_amounts[{k!r}] cannot be {type(v).__name__}")

        # 1. Balance conservation: expected_balance - observed_balance == net_delta (default 0)
        k_exp, exp_bal = _to_exact_decimal_opt(amounts, "expected_balance", "expected_balance_wei")
        k_obs, obs_bal = _to_exact_decimal_opt(amounts, "observed_balance", "observed_balance_wei")
        if exp_bal is not None and obs_bal is not None:
            _, delta_val = _to_exact_decimal_opt(amounts, "net_delta", "expected_delta", "authorized_delta")
            expected_diff = delta_val if delta_val is not None else Decimal("0")
            actual_diff = exp_bal - obs_bal
            ok = actual_diff == expected_diff
            checks["balance_conservation"] = {
                "passed": ok,
                "expected_key": k_exp,
                "observed_key": k_obs,
                "actual_diff_exact": _fmt_dec(actual_diff),
                "expected_diff_exact": _fmt_dec(expected_diff),
            }
            if not ok:
                violations.append(
                    f"Balance conservation violation: {k_exp} - {k_obs} = {_fmt_dec(actual_diff)} != {_fmt_dec(expected_diff)}."
                )
                claims.append(
                    ClaimRecord(
                        claim_id="det-inv-balance",
                        statement=f"Exact balance conservation failed by {_fmt_dec(actual_diff - expected_diff)}.",
                        source_modality=self.modality,
                        evidence_refs=observation.envelope_ids,
                        claimed_timestamp=observation.observation_time,
                        financial_fields={"discrepancy_exact": _fmt_dec(actual_diff - expected_diff)},
                    )
                )

        # 2. Flow conservation: inflow_total == outflow_total + fee_total + remaining_balance
        _, inflow = _to_exact_decimal_opt(amounts, "inflow_total", "seed_principal")
        _, outflow = _to_exact_decimal_opt(amounts, "outflow_total", "terminal_total")
        _, remaining = _to_exact_decimal_opt(amounts, "remaining_balance", "coverage_gaps_total")
        _, fees = _to_exact_decimal_opt(amounts, "fee_total", "gas_fee_total")
        if inflow is not None and (outflow is not None or remaining is not None):
            rhs = (outflow or Decimal("0")) + (remaining or Decimal("0")) + (fees or Decimal("0"))
            ok = inflow == rhs
            checks["flow_conservation"] = {
                "passed": ok,
                "inflow_exact": _fmt_dec(inflow),
                "rhs_exact": _fmt_dec(rhs),
                "delta_exact": _fmt_dec(inflow - rhs),
            }
            if not ok:
                violations.append(f"Flow conservation violation: inflow {_fmt_dec(inflow)} != rhs {_fmt_dec(rhs)}.")

        # 3. Atomic / flash-loan repayment invariant: repaid >= borrowed (and non-negative principals!)
        k_bor, borrowed = _to_exact_decimal_opt(
            amounts,
            "borrowed",
            "borrowed_base_units",
            "loan_borrowed",
            "flash_borrowed",
            "borrowed_wei",
        )
        k_rep, repaid = _to_exact_decimal_opt(
            amounts,
            "repaid",
            "repaid_base_units",
            "loan_repaid",
            "flash_repaid",
            "repaid_wei",
        )
        if borrowed is not None and repaid is not None:
            if borrowed < 0 or repaid < 0:
                checks["atomic_repayment"] = {
                    "passed": False,
                    "borrowed_key": k_bor,
                    "repaid_key": k_rep,
                    "borrowed_exact": _fmt_dec(borrowed),
                    "repaid_exact": _fmt_dec(repaid),
                    "reason": "negative_loan_principal",
                }
                violations.append(
                    f"Atomic repayment violation: negative loan principal ({k_bor}={_fmt_dec(borrowed)}, {k_rep}={_fmt_dec(repaid)})."
                )
            else:
                deficit = borrowed - repaid
                ok = repaid >= borrowed
                checks["atomic_repayment"] = {
                    "passed": ok,
                    "borrowed_key": k_bor,
                    "repaid_key": k_rep,
                    "borrowed_exact": _fmt_dec(borrowed),
                    "repaid_exact": _fmt_dec(repaid),
                    "deficit_exact": _fmt_dec(deficit if deficit > 0 else Decimal("0")),
                }
                if not ok:
                    violations.append(
                        f"Atomic repayment violation: repaid {_fmt_dec(repaid)} < borrowed {_fmt_dec(borrowed)} (deficit {_fmt_dec(deficit)})."
                    )
                    claims.append(
                        ClaimRecord(
                            claim_id="det-inv-repay",
                            statement=f"Atomic loan repayment shortfall of {_fmt_dec(deficit)}.",
                            source_modality=self.modality,
                            evidence_refs=observation.envelope_ids,
                            claimed_timestamp=observation.observation_time,
                            financial_fields={"repayment_deficit_exact": _fmt_dec(deficit)},
                        )
                    )

        # 3b. Base-unit flow conservation: gross_outflow_base_units - inflow_repaid_base_units == reported_delta_base_units
        _, gross_out = _to_exact_decimal_opt(amounts, "gross_outflow_base_units")
        _, inflow_rep = _to_exact_decimal_opt(amounts, "inflow_repaid_base_units")
        _, rep_delta = _to_exact_decimal_opt(amounts, "reported_delta_base_units")
        if gross_out is not None and inflow_rep is not None and rep_delta is not None:
            actual_delta = gross_out - inflow_rep
            ok = actual_delta == rep_delta
            checks["base_unit_flow_conservation"] = {
                "passed": ok,
                "gross_outflow_exact": _fmt_dec(gross_out),
                "inflow_repaid_exact": _fmt_dec(inflow_rep),
                "actual_delta_exact": _fmt_dec(actual_delta),
                "reported_delta_exact": _fmt_dec(rep_delta),
                "mismatch_exact": _fmt_dec(actual_delta - rep_delta),
            }
            if not ok:
                contradictions.append(
                    {
                        "category": "conflicting_financial_claims",
                        "key_a": "gross_outflow_base_units - inflow_repaid_base_units",
                        "key_b": "reported_delta_base_units",
                        "value_a_exact": _fmt_dec(actual_delta),
                        "value_b_exact": _fmt_dec(rep_delta),
                        "delta_exact": _fmt_dec(actual_delta - rep_delta),
                    }
                )
                claims.append(
                    ClaimRecord(
                        claim_id="det-inv-base-delta",
                        statement=(
                            f"Base-unit flow mismatch: gross_outflow - inflow_repaid ({_fmt_dec(actual_delta)}) "
                            f"!= reported_delta ({_fmt_dec(rep_delta)})."
                        ),
                        source_modality=self.modality,
                        evidence_refs=observation.envelope_ids,
                        claimed_timestamp=observation.observation_time,
                        financial_fields={"delta_mismatch_exact": _fmt_dec(actual_delta - rep_delta)},
                    )
                )

        # 4. Gross - recovered == net reconciliation
        _, gross = _to_exact_decimal_opt(amounts, "gross_loss_usd_exact", "confirmed_loss_usd_exact")
        _, rec = _to_exact_decimal_opt(amounts, "recovered_usd_exact")
        _, net = _to_exact_decimal_opt(amounts, "net_loss_usd_exact")
        if gross is not None and rec is not None and net is not None:
            expected_net = gross - rec
            ok = expected_net == net
            checks["gross_recovered_net"] = {
                "passed": ok,
                "gross_exact": _fmt_dec(gross),
                "recovered_exact": _fmt_dec(rec),
                "net_exact": _fmt_dec(net),
                "expected_net_exact": _fmt_dec(expected_net),
            }
            if not ok:
                violations.append(
                    f"Loss accounting mismatch: gross({_fmt_dec(gross)}) - recovered({_fmt_dec(rec)}) != net({_fmt_dec(net)})."
                )
                contradictions.append(
                    {
                        "category": "gross_vs_net_loss",
                        "summary": f"gross - recovered ({_fmt_dec(expected_net)}) != net ({_fmt_dec(net)})",
                        "delta_exact": _fmt_dec(expected_net - net),
                    }
                )

        # 5. Share-ratio / exchange-rate invariant via exact Fraction
        _, pre_assets = _to_exact_decimal_opt(amounts, "pre_assets", "pre_total_assets")
        _, pre_shares = _to_exact_decimal_opt(amounts, "pre_shares", "pre_total_shares")
        _, post_assets = _to_exact_decimal_opt(amounts, "post_assets", "post_total_assets")
        _, post_shares = _to_exact_decimal_opt(amounts, "post_shares", "post_total_shares")
        if (
            pre_assets is not None
            and pre_shares is not None
            and post_assets is not None
            and post_shares is not None
        ):
            if pre_shares <= 0 or post_shares <= 0 or pre_assets <= 0:
                checks["share_ratio_invariant"] = {
                    "passed": False,
                    "reason": "non_positive_denominator_or_pre_assets",
                }
                violations.append("Share-ratio invariant violated: zero or negative shares/pre-assets.")
            else:
                pre_ratio = Fraction(pre_assets) / Fraction(pre_shares)
                post_ratio = Fraction(post_assets) / Fraction(post_shares)
                rel_jump = abs(post_ratio - pre_ratio) / pre_ratio
                ok = rel_jump <= self.max_share_ratio_jump
                checks["share_ratio_invariant"] = {
                    "passed": ok,
                    "pre_ratio": f"{pre_ratio.numerator}/{pre_ratio.denominator}",
                    "post_ratio": f"{post_ratio.numerator}/{post_ratio.denominator}",
                    "relative_jump_fraction": f"{rel_jump.numerator}/{rel_jump.denominator}",
                    "threshold_fraction": f"{self.max_share_ratio_jump.numerator}/{self.max_share_ratio_jump.denominator}",
                }
                if not ok:
                    violations.append(
                        f"Share-price ratio jumped by {float(rel_jump):.4f} (> {float(self.max_share_ratio_jump):.4f})."
                    )

        # 6. Conflicting claimed amounts (contradiction detection)
        conflict_pairs = (
            ("reported_loss_usd_exact", "confirmed_loss_usd_exact", "conflicting_financial_claims"),
            ("reported_gross_usd_exact", "confirmed_loss_usd_exact", "conflicting_financial_claims"),
            ("claim_a_usd_exact", "claim_b_usd_exact", "conflicting_financial_claims"),
            ("expected_loss_usd_exact", "observed_loss_usd_exact", "conflicting_financial_claims"),
            ("claimed_recovered_usd_exact", "verified_recovered_usd_exact", "recovery_discrepancy"),
        )
        for ka, kb, cat in conflict_pairs:
            if ka in amounts and kb in amounts:
                va = _to_exact_decimal(amounts[ka], ka)
                vb = _to_exact_decimal(amounts[kb], kb)
                diff = abs(va - vb)
                denom = max(abs(va), abs(vb), Decimal("0"))
                if denom == 0:
                    pct = Decimal("0")
                else:
                    pct = (diff * Decimal("100")) / denom
                if pct > self.contradiction_tolerance_pct:
                    contradictions.append(
                        {
                            "category": cat,
                            "key_a": ka,
                            "key_b": kb,
                            "value_a_exact": _fmt_dec(va),
                            "value_b_exact": _fmt_dec(vb),
                            "delta_exact": _fmt_dec(diff),
                            "pct_diff_exact": _fmt_dec(pct.quantize(Decimal("0.01"))),
                        }
                    )

        return checks, contradictions, violations, claims

    def _check_temporal_causality(
        self,
        observation: SignalObservation,
        as_of_ts: int,
    ) -> tuple[dict[str, Any], list[str]]:
        violations: list[str] = []
        future_seq_count = 0
        non_monotonic_count = 0
        future_edge_count = 0
        invalid_edge_window_count = 0

        if observation.event_time is not None and observation.event_time > as_of_ts:
            violations.append(f"event_time ({observation.event_time}) > as_of_ts ({as_of_ts}).")
        if observation.observation_time > as_of_ts:
            violations.append(f"observation_time ({observation.observation_time}) > as_of_ts ({as_of_ts}).")
        if observation.publication_time is not None and observation.publication_time > as_of_ts:
            violations.append(f"publication_time ({observation.publication_time}) > as_of_ts ({as_of_ts}).")

        prev_ts: int | None = None
        for ts in observation.sequence_timestamps:
            if ts > as_of_ts:
                future_seq_count += 1
            if self.require_monotonic_timestamps and prev_ts is not None and ts < prev_ts:
                non_monotonic_count += 1
            prev_ts = ts

        for edge in observation.graph_edges:
            for k in ("timestamp", "observed_at", "valid_from", "event_time"):
                et = _parse_ts_opt(edge.get(k))
                if et is not None and et > as_of_ts:
                    future_edge_count += 1
                    break
            vf = _parse_ts_opt(edge.get("valid_from"))
            vt = _parse_ts_opt(edge.get("valid_to"))
            if vf is not None and vt is not None and vt < vf:
                invalid_edge_window_count += 1

        if future_seq_count > 0:
            violations.append(f"{future_seq_count} sequence timestamp(s) exceed as_of_ts={as_of_ts}.")
        if non_monotonic_count > 0:
            violations.append(f"{non_monotonic_count} non-monotonic sequence timestamp transition(s) detected.")
        if future_edge_count > 0:
            violations.append(f"{future_edge_count} graph edge(s) exceed as_of_ts={as_of_ts}.")
        if invalid_edge_window_count > 0:
            violations.append(f"{invalid_edge_window_count} graph edge(s) have valid_to < valid_from.")

        ok = not violations
        return (
            {
                "passed": ok,
                "future_sequence_timestamps": future_seq_count,
                "non_monotonic_transitions": non_monotonic_count,
                "future_graph_edges": future_edge_count,
                "invalid_edge_windows": invalid_edge_window_count,
            },
            violations,
        )

    def _check_evidence_integrity(
        self,
        observation: SignalObservation,
    ) -> tuple[dict[str, Any], list[str]]:
        checked = 0
        failed = 0
        violations: list[str] = []
        for idx, text in enumerate(observation.raw_evidence_texts):
            m = _EMBEDDED_SHA256_RE.match(text or "")
            if not m:
                continue
            expected_hex, body = m.group(1).lower(), m.group(2)
            actual_hex = hashlib.sha256(body.encode("utf-8")).hexdigest()
            checked += 1
            if actual_hex != expected_hex:
                failed += 1
                violations.append(f"raw_evidence_texts[{idx}] SHA-256 mismatch.")
        return (
            {
                "passed": failed == 0,
                "hashes_checked": checked,
                "hashes_failed": failed,
                "has_envelope_ids": bool(observation.envelope_ids),
                "has_exact_amounts": bool(observation.exact_amounts),
            },
            violations,
        )

    def evaluate(
        self,
        observation: SignalObservation,
        *,
        as_of_ts: int,
    ) -> tuple[SubsystemVerdict, dict[str, Any], tuple[ClaimRecord, ...], tuple[dict[str, Any], ...]]:
        """Run full deterministic checks and return verdict, invariant dict, claims, contradictions."""
        cutoff = int(as_of_ts)
        fin_checks, contradictions, fin_violations, claims = self._check_financial_invariants(observation)
        causality_check, causal_violations = self._check_temporal_causality(observation, cutoff)
        ev_check, ev_violations = self._check_evidence_integrity(observation)

        invariant_checks: dict[str, Any] = dict(fin_checks)
        invariant_checks["temporal_causality"] = causality_check
        invariant_checks["evidence_integrity"] = ev_check

        all_violations = [*fin_violations, *causal_violations, *ev_violations]
        has_primary = bool(observation.envelope_ids or observation.exact_amounts)
        has_numeric_invariants = bool(fin_checks)

        tags: list[str] = []
        if ev_violations:
            tags.append("evidence_integrity_failure")
        if fin_violations:
            tags.append("financial_invariant_violation")
        if causal_violations:
            tags.append("temporal_causality_violation")
        if contradictions:
            tags.append("contradictory_exact_amounts")

        if ev_violations or fin_violations:
            label = "critical"
            risk_score = 0.95
            confidence = 0.98
            epistemic = 0.05
            aleatoric = 0.0
        elif causal_violations:
            label = "contradicted"
            risk_score = 0.75
            confidence = 0.95
            epistemic = 0.1
            aleatoric = 0.0
        elif contradictions:
            label = "contradicted"
            risk_score = 0.65
            confidence = 0.9
            epistemic = 0.15
            aleatoric = 0.05
        elif not has_primary:
            label = "abstain"
            risk_score = 0.0
            confidence = 0.2
            epistemic = 0.9
            aleatoric = 0.1
            tags.append("insufficient_primary_evidence")
        else:
            label = "normal"
            risk_score = 0.05
            confidence = 0.92 if has_numeric_invariants else 0.75
            epistemic = 0.08 if has_numeric_invariants else 0.25
            aleatoric = 0.0

        reasons = tuple(all_violations) if all_violations else (
            tuple(f"Contradiction ({c['category']}): delta={c['delta_exact']}" for c in contradictions)
            if contradictions
            else (
                ("No primary evidence IDs or exact financial amounts available; abstaining.",)
                if label == "abstain"
                else ("All deterministic invariants, causality checks, and integrity checks passed.",)
            )
        )

        verdict = SubsystemVerdict(
            modality=self.modality,
            risk_score=risk_score,
            confidence=confidence,
            epistemic_uncertainty=epistemic,
            aleatoric_uncertainty=aleatoric,
            label=label,
            hypothesis_tags=tuple(tags),
            evidence_refs=observation.envelope_ids,
            reasons=reasons,
            metrics={
                "invariants_checked": len(invariant_checks),
                "invariants_failed": sum(
                    1 for v in invariant_checks.values() if isinstance(v, Mapping) and v.get("passed") is False
                ),
                "contradiction_count": len(contradictions),
                "violation_count": len(all_violations),
            },
            backend_provenance={
                "tier": "deterministic",
                "backend_mode": "exact_decimal_fraction",
                "is_neural_llm": False,
                "paid_api_used": False,
                "exact_math_only": True,
            },
            version=self.version,
        )
        return verdict, invariant_checks, tuple(claims), tuple(contradictions)

    def assess(self, observation: SignalObservation, *, as_of_ts: int) -> SubsystemVerdict:
        """Evaluate *observation* strictly at or before *as_of_ts*."""
        verdict, _, _, _ = self.evaluate(observation, as_of_ts=as_of_ts)
        return verdict
