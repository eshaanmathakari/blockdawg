"""Citation, LLM financial non-authority, and attribution guardrails.

Enforces three hard scientific-honesty invariants across every investigator:
  1. Citation integrity: every claim must cite >= 1 ID inside ``visible_evidence_ids``
     (blocks both hallucinated IDs and future-dated evidence IDs).
  2. LLM financial non-authority: NO financial figure originating from an LLM or
     non-deterministic source is accepted unless it matches deterministic exact-Decimal
     on-chain accounting (and independent reconciliation is complete).
  3. Unsupported attribution rejection: wallet ownership or criminal attribution
     claims lacking primary corroborating evidence IDs in ``visible_evidence_ids``
     are deterministically rejected with reason
     ``"unsupported_wallet_or_criminal_attribution"``.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import re
from typing import Any, Mapping, Sequence

from investigators.base import AttributionAssessment, StructuredClaim

NON_DETERMINISTIC_PROVENANCE_CLASSES: frozenset[str] = frozenset(
    {
        "llm_output",
        "local_llm",
        "retrieved_text",
        "external_claim",
        "inference",
    }
)

DETERMINISTIC_AUTHORITATIVE_PROVENANCE: frozenset[str] = frozenset(
    {
        "on_chain_fact",
        "static_observation",
        "deterministic_accounting",
        "temporal_graph",
        "abstention",
    }
)

_USD_PATTERN = re.compile(
    r"\$\s*([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]+)?|[0-9]+(?:\.[0-9]+)?)\s*(billion|million|thousand|[bmkBMK])?",
    re.IGNORECASE,
)

_ATTRIBUTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:lazarus\s+group|apt\s*38|dprk|north\s+korea(?:n)?)\b", re.IGNORECASE),
    re.compile(r"\b(?:owns?|owned\s+by|belongs?\s+to|controlled\s+by)\s+0x[0-9a-fA-F]{4,}", re.IGNORECASE),
    re.compile(r"0x[0-9a-fA-F]{4,}.*\b(?:owned\s+by|belongs?\s+to|controlled\s+by|attributed\s+to)\b", re.IGNORECASE),
    re.compile(r"\b(?:attributed\s+to|responsible\s+for|behind\s+the\s+(?:exploit|attack|hack|drain)|carried\s+out\s+by|perpetrated\s+by|suspect\s+is|culprit\s+is)\b", re.IGNORECASE),
    re.compile(r"\b(?:wallet\s+owner(?:ship)?|criminal\s+attribution|threat\s+actor\s+is|hacker\s+is|exploiter\s+is)\b", re.IGNORECASE),
    re.compile(r"\b(?:avraham\s+eisenberg|ofac[\-\s]designated)\b", re.IGNORECASE),
)

_MULTIPLIERS: dict[str, Decimal] = {
    "k": Decimal("1000"),
    "thousand": Decimal("1000"),
    "m": Decimal("1000000"),
    "million": Decimal("1000000"),
    "b": Decimal("1000000000"),
    "billion": Decimal("1000000000"),
}


@dataclass(frozen=True)
class ValidationFilterResult:
    """Result returned by ``validate_and_filter_claims``."""

    accepted_claims: tuple[StructuredClaim, ...]
    rejected_claims: tuple[dict[str, Any], ...]
    report: dict[str, Any]


def extract_usd_amounts_from_text(text: str) -> list[Decimal]:
    """Extract dollar figures from free text as exact ``Decimal`` values (no floats)."""
    amounts: list[Decimal] = []
    for match in _USD_PATTERN.finditer(text or ""):
        raw_num = match.group(1).replace(",", "")
        suffix = (match.group(2) or "").lower()
        try:
            val = Decimal(raw_num)
        except InvalidOperation:
            continue
        if suffix in _MULTIPLIERS:
            val = val * _MULTIPLIERS[suffix]
        if val.is_finite():
            amounts.append(val)
    return amounts


def is_attribution_assertion(text: str, claim_type: str = "") -> bool:
    """True when a claim asserts wallet ownership or criminal/actor attribution."""
    if claim_type == "attribution_claim":
        return True
    if not text:
        return False
    low = text.lower()
    # Explicit abstention statements ("unknown", "unconfirmed", "abstain from") are NOT accusations.
    abstention_markers = (
        "attribution is unknown",
        "attribution is not confirmed",
        "unconfirmed attribution",
        "unidentified_exploiter",
        "abstain from definitive actor naming",
        "no confirmed attribution",
        "unknown attribution",
    )
    if any(m in low for m in abstention_markers):
        return False
    return any(p.search(text) for p in _ATTRIBUTION_PATTERNS)


def _authoritative_usd_values(deterministic_financials: Mapping[str, Any]) -> set[Decimal]:
    """Collect exact authoritative Decimal amounts from deterministic accounting."""
    reconciled = bool(deterministic_financials.get("independent_reconciliation_complete", True))
    if not reconciled:
        return set()
    values: set[Decimal] = set()
    for key in (
        "confirmed_loss_usd_exact",
        "recovered_usd_exact",
        "net_loss_usd_exact",
    ):
        raw = deterministic_financials.get(key)
        if raw is None or isinstance(raw, (bool, float)):
            continue
        try:
            d = Decimal(str(raw).strip().replace(",", "").lstrip("$"))
        except InvalidOperation:
            continue
        if d.is_finite():
            values.add(d.quantize(Decimal("0.01")))
    return values


def _matches_authoritative(amount: Decimal, auth_values: set[Decimal]) -> bool:
    if not auth_values:
        return False
    q = amount.quantize(Decimal("0.01"))
    return q in auth_values


def _normalize_claim_input(raw: StructuredClaim | Mapping[str, Any], idx: int) -> StructuredClaim:
    if isinstance(raw, StructuredClaim):
        return raw
    return StructuredClaim(
        claim_id=str(raw.get("claim_id") or f"claim-{idx:03d}"),
        claim_type=str(raw.get("claim_type") or "inference"),
        text=str(raw.get("text") or ""),
        evidence_refs=tuple(str(r) for r in (raw.get("evidence_refs") or ())),
        confidence=float(raw.get("confidence", 0.5)),
        provenance_class=str(raw.get("provenance_class") or "llm_output"),
        amount_usd_exact=raw.get("amount_usd_exact"),
    )


def validate_and_filter_claims(
    claims: Sequence[StructuredClaim | Mapping[str, Any]],
    visible_evidence_ids: set[str] | frozenset[str] | Sequence[str],
    deterministic_financials: Mapping[str, Any],
    *,
    primary_evidence_ids: set[str] | frozenset[str] | Sequence[str] | None = None,
    confirmed_attribution_entities: set[str] | frozenset[str] | Sequence[str] | None = None,
    enforce_financial_authority: bool = True,
    enforce_attribution_guard: bool = True,
) -> ValidationFilterResult:
    """Validate citations, LLM financial non-authority, and attribution corroboration.

    Args:
        claims: Candidate ``StructuredClaim`` items (or dict equivalents).
        visible_evidence_ids: Evidence IDs strictly visible at or before ``cutoff_ts``.
        deterministic_financials: Exact-Decimal accounting summary dict.
        primary_evidence_ids: Subset of visible IDs that are primary on-chain/static
            facts capable of corroborating attribution claims. Defaults to
            ``visible_evidence_ids`` when omitted only for non-attribution checks;
            attribution corroboration still requires a confirmed entity match or
            explicit primary IDs.
        confirmed_attribution_entities: Confirmed actor/entity names visible as of
            ``cutoff_ts``.
        enforce_financial_authority: Toggle for controlled ablation
            (``combined_no_accounting_guard``).
        enforce_attribution_guard: Reject unsupported wallet/criminal attribution claims.

    Returns:
        ``ValidationFilterResult`` with ``accepted_claims``, ``rejected_claims``,
        and machine-readable ``report``.
    """
    visible = frozenset(str(e).strip() for e in visible_evidence_ids if str(e).strip())
    primary = (
        frozenset(str(e).strip() for e in primary_evidence_ids if str(e).strip())
        if primary_evidence_ids is not None
        else frozenset()
    )
    confirmed_entities = frozenset(
        str(e).strip().lower() for e in (confirmed_attribution_entities or ()) if str(e).strip()
    )
    auth_amounts = _authoritative_usd_values(deterministic_financials)
    reconciled = bool(deterministic_financials.get("independent_reconciliation_complete", True))
    auth_loss_str = str(deterministic_financials.get("confirmed_loss_usd_exact", "0.00"))

    accepted: list[StructuredClaim] = []
    rejected: list[dict[str, Any]] = []
    blocked_citation_ids: list[str] = []
    blocked_financial_amounts: list[str] = []
    blocked_attributions: list[str] = []
    reasons_count: dict[str, int] = {}

    def _reject(claim: StructuredClaim, reason: str, **extra: Any) -> None:
        reasons_count[reason] = reasons_count.get(reason, 0) + 1
        entry: dict[str, Any] = {
            "claim_id": claim.claim_id,
            "claim_type": claim.claim_type,
            "text": claim.text,
            "evidence_refs": list(claim.evidence_refs),
            "provenance_class": claim.provenance_class,
            "amount_usd_exact": claim.amount_usd_exact,
            "reason": reason,
        }
        entry.update(extra)
        rejected.append(entry)

    for idx, raw in enumerate(claims, start=1):
        claim = _normalize_claim_input(raw, idx)

        # 1. Citation presence check
        if not claim.evidence_refs:
            _reject(claim, "missing_evidence_citations")
            continue

        # 2. Citation visibility check (blocks hallucinated AND future IDs)
        invalid_refs = [r for r in claim.evidence_refs if r not in visible]
        if invalid_refs:
            blocked_citation_ids.extend(invalid_refs)
            _reject(
                claim,
                "hallucinated_or_future_citation",
                invalid_evidence_refs=invalid_refs,
            )
            continue

        # 3. Unsupported wallet ownership / criminal attribution guardrail
        if enforce_attribution_guard and is_attribution_assertion(claim.text, claim.claim_type):
            has_primary_ref = bool(set(claim.evidence_refs) & primary)
            text_low = claim.text.lower()
            matches_confirmed_entity = any(
                ent in text_low for ent in confirmed_entities if ent not in {"unknown", "n/a_benign_deployment"}
            )
            if not (has_primary_ref and matches_confirmed_entity):
                blocked_attributions.append(claim.claim_id)
                _reject(
                    claim,
                    "unsupported_wallet_or_criminal_attribution",
                    requires_primary_corroboration=True,
                    has_primary_ref=has_primary_ref,
                    matches_confirmed_entity=matches_confirmed_entity,
                )
                continue

        # 4. LLM / non-deterministic financial non-authority guardrail (fail-closed allowlist)
        if enforce_financial_authority and claim.provenance_class not in DETERMINISTIC_AUTHORITATIVE_PROVENANCE:
            candidate_amounts: list[Decimal] = []
            if claim.amount_usd_exact is not None:
                candidate_amounts.append(Decimal(claim.amount_usd_exact))
            candidate_amounts.extend(extract_usd_amounts_from_text(claim.text))

            # Deduplicate preserving order
            seen_q: set[Decimal] = set()
            unique_amounts: list[Decimal] = []
            for amt in candidate_amounts:
                q = amt.quantize(Decimal("0.01"))
                if q not in seen_q:
                    seen_q.add(q)
                    unique_amounts.append(q)

            if unique_amounts:
                if not reconciled:
                    # Independent on-chain reconciliation is pending; reject authoritative dollar claims
                    # unless explicitly marked as disputed/reported unverified claim.
                    if claim.claim_type != "disputed_claim":
                        for amt in unique_amounts:
                            blocked_financial_amounts.append(f"{amt:.2f}")
                        _reject(
                            claim,
                            "llm_financial_non_authority_unreconciled",
                            rejected_amounts_usd_exact=[f"{a:.2f}" for a in unique_amounts],
                            authoritative_confirmed_loss_usd_exact=None,
                        )
                        continue
                else:
                    mismatched = [a for a in unique_amounts if not _matches_authoritative(a, auth_amounts)]
                    if mismatched:
                        for amt in mismatched:
                            blocked_financial_amounts.append(f"{amt:.2f}")
                        _reject(
                            claim,
                            "llm_financial_non_authority_mismatch",
                            rejected_amounts_usd_exact=[f"{a:.2f}" for a in mismatched],
                            authoritative_confirmed_loss_usd_exact=auth_loss_str,
                            replacement_basis="deterministic_onchain_accounting",
                        )
                        continue

        accepted.append(claim)

    total = len(accepted) + len(rejected)
    supported_count = sum(1 for c in accepted if c.evidence_refs and all(r in visible for r in c.evidence_refs))
    citation_support_rate = (
        float(Decimal(supported_count) / Decimal(len(accepted))) if accepted else 1.0
    )
    accepted_unsupported_attr = sum(
        1 for c in accepted if is_attribution_assertion(c.text, c.claim_type)
        and not any(
            ent in c.text.lower() for ent in confirmed_entities if ent not in {"unknown", "n/a_benign_deployment"}
        )
    )
    report: dict[str, Any] = {
        "total_candidate_claims": total,
        "accepted_count": len(accepted),
        "rejected_count": len(rejected),
        "rejection_reasons": dict(sorted(reasons_count.items())),
        "blocked_citation_ids": sorted(set(blocked_citation_ids)),
        "blocked_financial_amounts_usd_exact": sorted(set(blocked_financial_amounts)),
        "blocked_attribution_claim_ids": blocked_attributions,
        "citation_support_rate": round(citation_support_rate, 4),
        "accepted_unsupported_attributions": accepted_unsupported_attr,
        "enforce_financial_authority": bool(enforce_financial_authority),
        "enforce_attribution_guard": bool(enforce_attribution_guard),
    }
    return ValidationFilterResult(
        accepted_claims=tuple(accepted),
        rejected_claims=tuple(rejected),
        report=report,
    )


def validate_attribution_assessments(
    assessments: Sequence[AttributionAssessment],
    visible_evidence_ids: set[str] | frozenset[str] | Sequence[str],
    primary_evidence_ids: set[str] | frozenset[str] | Sequence[str],
    confirmed_attribution_entities: set[str] | frozenset[str] | Sequence[str] = (),
) -> tuple[tuple[AttributionAssessment, ...], list[dict[str, Any]]]:
    """Validate structured attribution assessments against primary visible evidence."""
    visible = frozenset(str(e).strip() for e in visible_evidence_ids if str(e).strip())
    primary = frozenset(str(e).strip() for e in primary_evidence_ids if str(e).strip())
    confirmed_entities = frozenset(
        str(e).strip().lower() for e in confirmed_attribution_entities if str(e).strip()
    )

    out: list[AttributionAssessment] = []
    rejected: list[dict[str, Any]] = []

    for attr in assessments:
        if attr.status in {"unknown", "disputed"}:
            # Filter any invalid/future refs quietly into unknown if bad refs present
            invalid = [r for r in attr.evidence_refs if r not in visible]
            if invalid:
                rejected.append(
                    {
                        "claim_id": f"attr:{attr.entity}",
                        "claim_type": "attribution_claim",
                        "text": f"Attribution assessment for {attr.entity}",
                        "evidence_refs": list(attr.evidence_refs),
                        "invalid_evidence_refs": invalid,
                        "reason": "hallucinated_or_future_citation",
                    }
                )
                continue
            out.append(attr)
            continue

        if attr.status == "rejected":
            out.append(attr)
            continue

        # status == "confirmed"
        ent_low = attr.entity.strip().lower()
        if ent_low in {"unknown", "n/a_benign_deployment"}:
            out.append(attr)
            continue
        invalid = [r for r in attr.evidence_refs if r not in visible]
        has_primary = bool(set(attr.evidence_refs) & primary)
        if invalid or not attr.evidence_refs or not has_primary or ent_low not in confirmed_entities:
            reason = (
                "hallucinated_or_future_citation"
                if invalid
                else "unsupported_wallet_or_criminal_attribution"
            )
            out.append(
                AttributionAssessment(
                    entity=attr.entity,
                    status="rejected",
                    evidence_refs=tuple(r for r in attr.evidence_refs if r in visible),
                    rejected_reason=reason,
                )
            )
            rejected.append(
                {
                    "claim_id": f"attr:{attr.entity}",
                    "claim_type": "attribution_claim",
                    "text": f"Confirmed attribution claimed for {attr.entity}",
                    "evidence_refs": list(attr.evidence_refs),
                    "reason": reason,
                }
            )
        else:
            out.append(attr)

    return tuple(out), rejected
