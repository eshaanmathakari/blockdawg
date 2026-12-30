"""Independent deterministic reasoning verifier for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Independently verifies ``ClaimRecord``s and ``SubsystemVerdict``s emitted by
Statistical, Graph, Temporal, and LLM subsystems against raw
``SignalObservation``, optional ``EvidenceEnvelope`` registries, and optional
``ResearchDocument`` collections.

Hard fail-closed verification checks:
  1. Evidence & envelope integrity (existence, ``content_sha256``,
     ``envelope_sha256``, ``superseded_reorg``, 3-clock visibility ``<= as_of_ts``).
  2. Financial non-authority (ADR-001 / ``investigators/validator.py`` parity):
     rejects ``financial_fields`` or embedded USD amounts from non-deterministic
     modalities (``statistical``, ``graph``, ``temporal``, ``llm``) and rejects
     any ``float``/``bool`` monetary value.
  3. Unsupported attribution guard: rejects ``attributes_actor=True`` (or
     accusatory attribution prose) lacking verifiable primary on-chain or
     independently verified disclosure attribution evidence.
  4. Causal & temporal consistency: verifies ``causal_predecessor_refs`` resolve
     to timestamps ``<= claimed_timestamp`` and ``<= as_of_ts``.
  5. Circular reasoning & self-citation rejection: builds directed claim-support
     graph, runs 3-color DFS cycle detection, and rejects any claim in a cycle,
     self-citing, or lacking termination in >=1 verified primary evidence leaf.
  6. Exact mathematical conservation cross-checks using ``Decimal`` / ``Fraction``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import re
from typing import Any, Mapping, Sequence

from intelligence.contracts import (
    ClaimRecord,
    ResearchDocument,
    SignalObservation,
    SubsystemVerdict,
    VerificationReport,
    sha256_canonical,
)
from investigators.validator import (
    _ATTRIBUTION_PATTERNS,
    extract_usd_amounts_from_text,
)

DETERMINISTIC_CLAIM_MODALITIES: frozenset[str] = frozenset({"deterministic"})

PRIMARY_ENVELOPE_SOURCE_TYPES: frozenset[str] = frozenset(
    {
        "rpc_block_observation",
        "rpc_deployment_observation",
        "rpc_receipt_trace",
        "static_analysis",
        "dual_accounting_report",
    }
)

DISCLOSURE_SOURCE_TYPES: frozenset[str] = frozenset(
    {
        "public_disclosure",
        "external_claim",
        "disclosure",
        "postmortem",
        "post_mortem",
        "news_report",
        "primary_reference",
        "audit_report",
        "blog_post",
        "social_post",
        "announcement",
    }
)

ENVELOPE_SCHEMA_VERSION = "evidence-envelope/1"

_CURRENCY_UNITS = (
    r"(?:usd|dollars?|usdc|usdt|dai|usde|frax|eth|weth|btc|wbtc|bnb|sol|matic|arb|op|avax)"
)
_SCALE_UNITS = r"(?:billion|million|thousand|trillion|[bmkBMK])"

_MONETARY_PROSE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # e.g. "5,000,000 USD", "12.5 million dollars", "5M USD", "100,000 USDC", "50 ETH"
    re.compile(
        rf"\b[0-9]{{1,3}}(?:,[0-9]{{3}})*(?:\.[0-9]+)?\s*(?:{_SCALE_UNITS}\s*)?{_CURRENCY_UNITS}\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b[0-9]+(?:\.[0-9]+)?\s*(?:{_SCALE_UNITS}\s*)?{_CURRENCY_UNITS}\b",
        re.IGNORECASE,
    ),
    # e.g. "USD 500k", "USD 5,000,000", "USDC 10000", "US$ 250", "ETH 50"
    re.compile(
        rf"\b(?:us\$|{_CURRENCY_UNITS})\s*[0-9]{{1,3}}(?:,[0-9]{{3}})*(?:\.[0-9]+)?\s*(?:{_SCALE_UNITS})?\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b(?:us\$|{_CURRENCY_UNITS})\s*[0-9]+(?:\.[0-9]+)?\s*(?:{_SCALE_UNITS})?\b",
        re.IGNORECASE,
    ),
)

_EXTRA_ATTRIBUTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Case-insensitive actor/threat-group or passive accusation phrasing
    re.compile(
        r"\b(?:lazarus|apt\s*38|dprk|north\s+korea(?:n)?|sandworm|ta\d{3,4}|unc\d{3,4})\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:stole|stolen\s+by|drained\s+by|hacked\s+by|exploited\s+by|laundered\s+by|masterminded\s+by|operated\s+by|perpetrator\s+is|culprit\s+is)\b",
        re.IGNORECASE,
    ),
    # Case-sensitive named-entity accusation (e.g. "Alice Smith stole...", "Acme Corp drained...")
    re.compile(
        r"\b[A-Z][a-z]+(?:\s+[A-Z][a-z]+)+\s+(?:stole|drained|hacked|exploited|orchestrated|executed|laundered|diverted|compromised)\b",
    ),
)


def _extract_monetary_prose_mentions(text: str) -> list[str]:
    """Detect explicit USD/crypto monetary amounts in prose (never masked by phrasing)."""
    if not text:
        return []
    hits: list[str] = []
    seen: set[str] = set()
    for pat in _MONETARY_PROSE_PATTERNS:
        for m in pat.finditer(text):
            token = m.group(0).strip()
            low = token.lower()
            if low not in seen:
                seen.add(low)
                hits.append(token)
    return hits


def _is_attribution_accusation(statement: str, attributes_actor: bool = False) -> bool:
    """Detect actor attribution accusations independent of abstention disclaimers.

    Unlike ``investigators.validator.is_attribution_assertion``, appending
    ``"(note: unknown attribution)"`` to an explicit accusation NEVER suppresses
    detection.
    """
    if attributes_actor:
        return True
    if not statement:
        return False
    for pat in _ATTRIBUTION_PATTERNS:
        if pat.search(statement):
            return True
    for pat in _EXTRA_ATTRIBUTION_PATTERNS:
        if pat.search(statement):
            return True
    return False


def _parse_ts_opt(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.lstrip("-").isdigit():
            return int(text)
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


def _exact_dec_opt(value: Any) -> tuple[Decimal | None, str | None]:
    """Parse exact Decimal rejecting bool/float. Returns ``(decimal, error_reason)``."""
    if value is None:
        return None, None
    if isinstance(value, bool):
        return None, "bool_forbidden_for_financial_value"
    if isinstance(value, float):
        return None, "float_forbidden_for_financial_value"
    if isinstance(value, int):
        return Decimal(value), None
    if isinstance(value, Decimal):
        if not value.is_finite():
            return None, "non_finite_decimal"
        return value, None
    if isinstance(value, str):
        cleaned = value.strip().replace(",", "").lstrip("$")
        if not cleaned:
            return None, None
        try:
            d = Decimal(cleaned)
        except InvalidOperation:
            return None, f"invalid_decimal_string:{value!r}"
        if not d.is_finite():
            return None, "non_finite_decimal"
        return d, None
    return None, f"unsupported_financial_type:{type(value).__name__}"


def _envelope_to_dict(env: Any) -> dict[str, Any]:
    if hasattr(env, "to_dict") and callable(env.to_dict):
        return dict(env.to_dict())
    if isinstance(env, Mapping):
        return dict(env)
    raise TypeError(f"Expected EvidenceEnvelope or Mapping, got {type(env).__name__}")


def _verify_envelope_dict_hashes(data: Mapping[str, Any]) -> tuple[bool, str]:
    """Verify canonical ``content_sha256`` and ``envelope_sha256`` without mutating."""
    if "schema_version" in data and data.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
        return False, f"unexpected_envelope_schema:{data.get('schema_version')}"
    payload = data.get("payload")
    if not isinstance(payload, Mapping):
        return False, "missing_envelope_payload"
    content_pin = data.get("content_sha256")
    if not isinstance(content_pin, str) or len(content_pin) != 64:
        return False, "invalid_content_sha256_format"
    if sha256_canonical(dict(payload)) != content_pin:
        return False, "content_sha256_mismatch"
    env_pin = data.get("envelope_sha256")
    if not isinstance(env_pin, str) or len(env_pin) != 64:
        return False, "invalid_envelope_sha256_format"
    body = {k: v for k, v in data.items() if k != "envelope_sha256"}
    if sha256_canonical(body) != env_pin:
        return False, "envelope_sha256_mismatch"
    return True, "ok"


def _find_cycle_nodes(graph: Mapping[str, tuple[str, ...]]) -> tuple[set[str], list[list[str]]]:
    """3-color DFS cycle detection (WHITE=0, GRAY=1, BLACK=2) returning all nodes in cycles."""
    color: dict[str, int] = {node: 0 for node in graph}
    stack: list[str] = []
    stack_pos: dict[str, int] = {}
    cycle_nodes: set[str] = set()
    cycles: list[list[str]] = []

    def dfs(u: str) -> None:
        color[u] = 1  # GRAY
        stack_pos[u] = len(stack)
        stack.append(u)
        for v in graph.get(u, ()):
            if v not in color:
                continue
            state = color[v]
            if state == 1:
                idx = stack_pos[v]
                cyc = stack[idx:] + [v]
                cycles.append(cyc)
                cycle_nodes.update(stack[idx:])
            elif state == 0:
                dfs(v)
        stack.pop()
        stack_pos.pop(u, None)
        color[u] = 2  # BLACK

    for node in sorted(graph.keys()):
        if color[node] == 0:
            dfs(node)
    return cycle_nodes, cycles


def _normalize_envelopes(
    envelopes: Sequence[Any] | Mapping[str, Any] | None,
) -> dict[str, dict[str, Any]]:
    if not envelopes:
        return {}
    out: dict[str, dict[str, Any]] = {}
    if isinstance(envelopes, Mapping):
        for k, v in envelopes.items():
            ed = _envelope_to_dict(v)
            eid = str(ed.get("evidence_id") or k)
            out[eid] = ed
    else:
        for item in envelopes:
            ed = _envelope_to_dict(item)
            eid = str(ed["evidence_id"])
            out[eid] = ed
    return out


def _normalize_research_docs(
    docs: Sequence[ResearchDocument] | Mapping[str, ResearchDocument] | None,
) -> dict[str, ResearchDocument]:
    if not docs:
        return {}
    if isinstance(docs, Mapping):
        return {str(k): v for k, v in docs.items()}
    return {d.doc_id: d for d in docs}


class IndependentReasoningVerifier:
    """Fail-closed independent deterministic verifier for multi-modality claims & verdicts."""

    def __init__(
        self,
        *,
        enforce_financial_authority: bool = True,
        enforce_attribution_guard: bool = True,
        strict_temporal_gating: bool = True,
        amount_tolerance_decimal: str = "0.01",
    ) -> None:
        self.enforce_financial_authority = bool(enforce_financial_authority)
        self.enforce_attribution_guard = bool(enforce_attribution_guard)
        self.strict_temporal_gating = bool(strict_temporal_gating)
        tol, err = _exact_dec_opt(amount_tolerance_decimal)
        if err is not None or tol is None or tol < 0:
            raise ValueError(f"Invalid amount_tolerance_decimal: {amount_tolerance_decimal!r}")
        self.amount_tolerance = tol

    def _check_evidence_ref(
        self,
        eid: str,
        *,
        observation: SignalObservation,
        as_of_ts: int,
        env_map: Mapping[str, dict[str, Any]],
        doc_map: Mapping[str, ResearchDocument],
        explicit_primary_ids: set[str],
        explicit_attribution_ids: set[str],
    ) -> dict[str, Any]:
        """Validate a single evidence ID. Returns status dict with reason & classification."""
        # 1. Envelope registry match (strongest verification path)
        if eid in env_map:
            ed = env_map[eid]
            hash_ok, hash_detail = _verify_envelope_dict_hashes(ed)
            if not hash_ok:
                return {
                    "ok": False,
                    "reason": "envelope_hash_mismatch",
                    "detail": hash_detail,
                    "is_primary": False,
                    "is_attribution_primary": False,
                    "timestamp": None,
                }
            if str(ed.get("verification_status") or "") == "superseded_reorg":
                return {
                    "ok": False,
                    "reason": "superseded_evidence_ref",
                    "detail": "verification_status=superseded_reorg",
                    "is_primary": False,
                    "is_attribution_primary": False,
                    "timestamp": None,
                }
            obs_t = _parse_ts_opt(ed.get("observation_time"))
            event_t = _parse_ts_opt(ed.get("event_time"))
            pub_t = _parse_ts_opt(ed.get("publication_time"))
            src_type = str(ed.get("source_type") or "").strip().lower()
            ver_status = str(ed.get("verification_status") or "").strip().lower()
            payload = ed.get("payload") if isinstance(ed.get("payload"), Mapping) else {}

            if obs_t is None or obs_t > as_of_ts:
                return {
                    "ok": False,
                    "reason": "temporal_leakage",
                    "detail": f"observation_time={obs_t} > as_of_ts={as_of_ts}",
                    "is_primary": False,
                    "is_attribution_primary": False,
                    "timestamp": obs_t,
                }
            if event_t is not None and event_t > as_of_ts:
                return {
                    "ok": False,
                    "reason": "temporal_leakage",
                    "detail": f"event_time={event_t} > as_of_ts={as_of_ts}",
                    "is_primary": False,
                    "is_attribution_primary": False,
                    "timestamp": event_t,
                }
            if pub_t is not None and pub_t > as_of_ts:
                return {
                    "ok": False,
                    "reason": "temporal_leakage",
                    "detail": f"publication_time={pub_t} > as_of_ts={as_of_ts}",
                    "is_primary": False,
                    "is_attribution_primary": False,
                    "timestamp": pub_t,
                }
            if self.strict_temporal_gating and src_type in DISCLOSURE_SOURCE_TYPES:
                if payload.get("is_retrospective") is True:
                    return {
                        "ok": False,
                        "reason": "temporal_leakage",
                        "detail": "retrospective_disclosure_withheld",
                        "is_primary": False,
                        "is_attribution_primary": False,
                        "timestamp": pub_t,
                    }
                if pub_t is None:
                    return {
                        "ok": False,
                        "reason": "temporal_leakage",
                        "detail": "disclosure_missing_publication_time",
                        "is_primary": False,
                        "is_attribution_primary": False,
                        "timestamp": None,
                    }

            is_primary = (
                src_type in PRIMARY_ENVELOPE_SOURCE_TYPES
                or ver_status == "independently_verified"
                or eid in explicit_primary_ids
            )
            is_attr_primary = (
                eid in explicit_attribution_ids
                or (
                    ver_status == "independently_verified"
                    and (
                        src_type in PRIMARY_ENVELOPE_SOURCE_TYPES
                        or src_type == "public_disclosure"
                    )
                )
            )
            ref_ts = event_t if event_t is not None else (pub_t if pub_t is not None else obs_t)
            return {
                "ok": True,
                "reason": "ok",
                "detail": "envelope_verified",
                "is_primary": is_primary,
                "is_attribution_primary": is_attr_primary,
                "timestamp": ref_ts,
            }

        # 2. ResearchDocument match
        if eid in doc_map:
            doc = doc_map[eid]
            if not doc.is_visible_at(as_of_ts):
                return {
                    "ok": False,
                    "reason": "temporal_leakage",
                    "detail": f"research_doc_not_visible:publication_time={doc.publication_time}",
                    "is_primary": False,
                    "is_attribution_primary": False,
                    "timestamp": doc.publication_time,
                }
            src_type = str(doc.source_type or "").strip().lower()
            is_primary = (src_type in PRIMARY_ENVELOPE_SOURCE_TYPES) or (eid in explicit_primary_ids)
            return {
                "ok": True,
                "reason": "ok",
                "detail": "research_doc_verified",
                "is_primary": is_primary,
                "is_attribution_primary": eid in explicit_attribution_ids,
                "timestamp": doc.publication_time,
            }

        # 3. Observation-attached envelope ID fallback (when caller did not supply envelope objects)
        if eid in observation.envelope_ids:
            if not observation.is_visible_at(as_of_ts):
                return {
                    "ok": False,
                    "reason": "temporal_leakage",
                    "detail": f"observation_not_visible_at_as_of_ts={as_of_ts}",
                    "is_primary": False,
                    "is_attribution_primary": False,
                    "timestamp": observation.observation_time,
                }
            ref_ts = observation.event_time if observation.event_time is not None else observation.observation_time
            is_primary = (not env_map) or (eid in explicit_primary_ids)
            return {
                "ok": True,
                "reason": "ok",
                "detail": "observation_envelope_ref",
                "is_primary": is_primary,
                "is_attribution_primary": eid in explicit_attribution_ids,
                "timestamp": ref_ts,
            }

        # 4. Unknown / missing evidence ID
        return {
            "ok": False,
            "reason": "missing_evidence_ref",
            "detail": f"evidence_id_not_found:{eid}",
            "is_primary": False,
            "is_attribution_primary": False,
            "timestamp": None,
        }

    def _check_conservation(
        self,
        observation: SignalObservation,
        claims: Sequence[ClaimRecord],
    ) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
        """Run exact Decimal/Fraction mathematical conservation cross-checks."""
        checks: dict[str, Any] = {}
        contradictions: list[dict[str, Any]] = []
        accounting_ok = True

        parsed: dict[str, Decimal] = {}
        invalid_amount_keys: list[str] = []
        for k, v in sorted(observation.exact_amounts.items()):
            d, err = _exact_dec_opt(v)
            if err is not None:
                invalid_amount_keys.append(f"{k}:{err}")
                accounting_ok = False
                contradictions.append(
                    {
                        "category": "invalid_financial_type",
                        "key": k,
                        "detail": err,
                    }
                )
            elif d is not None:
                parsed[k] = d

        checks["exact_amounts_type_ok"] = not invalid_amount_keys
        if invalid_amount_keys:
            checks["invalid_amount_keys"] = invalid_amount_keys

        # Check 1: gross / confirmed_loss - recovered == net_loss
        gross_key = next(
            (k for k in ("confirmed_loss_usd_exact", "gross_loss_usd_exact", "gross_amount_usd_exact") if k in parsed),
            None,
        )
        rec_key = next((k for k in ("recovered_usd_exact", "verified_recovered_usd_exact") if k in parsed), None)
        net_key = next((k for k in ("net_loss_usd_exact", "net_amount_usd_exact") if k in parsed), None)
        if gross_key is not None and rec_key is not None and net_key is not None:
            expected_net = parsed[gross_key] - parsed[rec_key]
            actual_net = parsed[net_key]
            delta = actual_net - expected_net
            ok = abs(delta) <= self.amount_tolerance
            checks["gross_minus_recovered_equals_net"] = {
                "ok": ok,
                "gross": format(parsed[gross_key], "f"),
                "recovered": format(parsed[rec_key], "f"),
                "expected_net": format(expected_net, "f"),
                "actual_net": format(actual_net, "f"),
                "delta": format(delta, "f"),
            }
            if not ok:
                accounting_ok = False
                contradictions.append(
                    {
                        "category": "conservation_mismatch",
                        "check": "gross_minus_recovered_equals_net",
                        "expected": format(expected_net, "f"),
                        "actual": format(actual_net, "f"),
                        "delta": format(delta, "f"),
                    }
                )

        # Check 2: Flash-loan / atomic borrow-vs-repay check (records shortfall without rejecting valid claims)
        borrow_key = next(
            (k for k in ("borrowed_amount_raw", "flash_borrowed_raw", "borrowed_raw") if k in parsed),
            None,
        )
        repay_key = next(
            (k for k in ("repaid_amount_raw", "flash_repaid_raw", "repaid_raw") if k in parsed),
            None,
        )
        fee_key = next((k for k in ("flash_fee_raw", "borrow_fee_raw", "fee_raw") if k in parsed), None)
        if borrow_key is not None and repay_key is not None:
            borrowed = parsed[borrow_key]
            repaid = parsed[repay_key]
            fee = parsed[fee_key] if fee_key is not None else Decimal("0")
            required = borrowed + fee
            delta = repaid - required
            ratio_str = (
                str(Fraction(int(repaid), int(required)))
                if required > 0 and repaid == int(repaid) and required == int(required)
                else format(repaid / required, "f") if required > 0 else "0"
            )
            checks["atomic_repayment_conservation"] = {
                "status": "balanced" if delta >= 0 else "shortfall",
                "borrowed": format(borrowed, "f"),
                "fee": format(fee, "f"),
                "repaid": format(repaid, "f"),
                "delta": format(delta, "f"),
                "repayment_ratio_exact": ratio_str,
            }

        # Check 3: outflow == sum of component_* if both present
        comp_keys = sorted(k for k in parsed if k.startswith("component_outflow_"))
        total_out_key = next((k for k in ("total_outflow_raw", "total_outflow_usd_exact") if k in parsed), None)
        if comp_keys and total_out_key is not None:
            comp_sum = sum((parsed[k] for k in comp_keys), Decimal("0"))
            total_out = parsed[total_out_key]
            delta = total_out - comp_sum
            ok = abs(delta) <= self.amount_tolerance
            checks["outflow_component_sum"] = {
                "ok": ok,
                "components_sum": format(comp_sum, "f"),
                "total": format(total_out, "f"),
                "delta": format(delta, "f"),
            }
            if not ok:
                accounting_ok = False
                contradictions.append(
                    {
                        "category": "conservation_mismatch",
                        "check": "outflow_component_sum",
                        "expected": format(comp_sum, "f"),
                        "actual": format(total_out, "f"),
                        "delta": format(delta, "f"),
                    }
                )

        # Check 4: Cross-check deterministic claim financial_fields against observation.exact_amounts
        det_mismatches: list[dict[str, Any]] = []
        for claim in claims:
            if claim.source_modality not in DETERMINISTIC_CLAIM_MODALITIES or not claim.financial_fields:
                continue
            for fk, fv in sorted(claim.financial_fields.items()):
                cd, err = _exact_dec_opt(fv)
                if err is not None:
                    det_mismatches.append({"claim_id": claim.claim_id, "field": fk, "error": err})
                    accounting_ok = False
                    continue
                if fk in parsed and cd is not None:
                    delta = cd - parsed[fk]
                    if abs(delta) > self.amount_tolerance:
                        det_mismatches.append(
                            {
                                "claim_id": claim.claim_id,
                                "field": fk,
                                "claimed": format(cd, "f"),
                                "authoritative": format(parsed[fk], "f"),
                                "delta": format(delta, "f"),
                            }
                        )
                        accounting_ok = False
                        contradictions.append(
                            {
                                "category": "deterministic_amount_mismatch",
                                "claim_id": claim.claim_id,
                                "field": fk,
                                "delta": format(delta, "f"),
                            }
                        )
        checks["deterministic_financial_cross_check_ok"] = not det_mismatches
        if det_mismatches:
            checks["deterministic_financial_mismatches"] = det_mismatches

        checks["all_invariants_ok"] = accounting_ok
        return checks, contradictions, accounting_ok

    def verify(
        self,
        observation: SignalObservation,
        claims: Sequence[ClaimRecord],
        *,
        as_of_ts: int,
        verdicts: Sequence[SubsystemVerdict] | Mapping[str, SubsystemVerdict] | None = None,
        envelopes: Sequence[Any] | Mapping[str, Any] | None = None,
        research_docs: Sequence[ResearchDocument] | Mapping[str, ResearchDocument] | None = None,
        primary_evidence_ids: Sequence[str] | set[str] | frozenset[str] | None = None,
        attribution_evidence_ids: Sequence[str] | set[str] | frozenset[str] | None = None,
        confirmed_attribution_entities: Sequence[str] | set[str] | frozenset[str] | None = None,
    ) -> VerificationReport:
        """Independently verify *claims* and optional *verdicts* (fail-closed)."""
        cutoff = int(as_of_ts)
        env_map = _normalize_envelopes(envelopes)
        doc_map = _normalize_research_docs(research_docs)
        explicit_primary = {str(x).strip() for x in (primary_evidence_ids or ()) if str(x).strip()}
        explicit_attr_ids = {str(x).strip() for x in (attribution_evidence_ids or ()) if str(x).strip()}
        confirmed_entities = {
            str(x).strip().lower() for x in (confirmed_attribution_entities or ()) if str(x).strip()
        }

        claim_map: dict[str, ClaimRecord] = {}
        rejected_map: dict[str, dict[str, Any]] = {}
        verified_ev_cache: dict[str, dict[str, Any]] = {}

        def _get_ev_check(eid: str) -> dict[str, Any]:
            if eid not in verified_ev_cache:
                verified_ev_cache[eid] = self._check_evidence_ref(
                    eid,
                    observation=observation,
                    as_of_ts=cutoff,
                    env_map=env_map,
                    doc_map=doc_map,
                    explicit_primary_ids=explicit_primary,
                    explicit_attribution_ids=explicit_attr_ids,
                )
            return verified_ev_cache[eid]

        def _reject(claim_id: str, reason: str, detail: str = "", **extra: Any) -> None:
            if claim_id in rejected_map:
                return
            entry: dict[str, Any] = {
                "claim_id": claim_id,
                "reason": reason,
            }
            if detail:
                entry["detail"] = detail
            entry.update(extra)
            rejected_map[claim_id] = entry

        # Register claims (reject duplicate IDs deterministically)
        for c in claims:
            if c.claim_id in claim_map:
                _reject(c.claim_id, "duplicate_claim_id", "multiple claims share same claim_id")
            else:
                claim_map[c.claim_id] = c

        # Index sequence-token timestamps for causal predecessor resolution
        seq_ts_map: dict[str, int] = {}
        if len(observation.sequence_tokens) == len(observation.sequence_timestamps):
            for tok, ts in zip(observation.sequence_tokens, observation.sequence_timestamps):
                seq_ts_map.setdefault(tok, int(ts))

        # --- Pass 1: Build support DAG & run 3-color DFS cycle detection ---
        dep_graph: dict[str, tuple[str, ...]] = {
            cid: tuple(dep for dep in c.depends_on_claims)
            for cid, c in claim_map.items()
        }
        cycle_nodes, cycles = _find_cycle_nodes(dep_graph)
        for cid in sorted(cycle_nodes):
            _reject(
                cid,
                "circular_or_ungrounded_reasoning",
                "cycle_detected",
                cycle_paths=[p for p in cycles if cid in p],
            )

        # --- Pass 2: Per-claim independent fail-closed checks ---
        direct_primary_grounded: dict[str, bool] = {}

        for cid in sorted(claim_map.keys()):
            c = claim_map[cid]

            # Self-citation check (claim citing itself in evidence_refs or depends_on_claims)
            if cid in c.evidence_refs or cid in c.depends_on_claims:
                _reject(
                    cid,
                    "circular_or_ungrounded_reasoning",
                    "self_citation",
                )
                continue

            # Financial non-authority check (ADR-001 / investigators/validator.py parity)
            if self.enforce_financial_authority:
                if c.financial_fields:
                    bad_types = []
                    for fk, fv in c.financial_fields.items():
                        _, err = _exact_dec_opt(fv)
                        if err is not None:
                            bad_types.append(f"{fk}:{err}")
                    if bad_types:
                        _reject(
                            cid,
                            "financial_non_authority",
                            f"invalid_financial_value_type:{','.join(bad_types)}",
                        )
                        continue
                    if c.source_modality not in DETERMINISTIC_CLAIM_MODALITIES:
                        _reject(
                            cid,
                            "financial_non_authority",
                            f"non_deterministic_modality:{c.source_modality}_cannot_assert_financial_fields",
                            financial_fields=dict(c.financial_fields),
                        )
                        continue
                if c.source_modality not in DETERMINISTIC_CLAIM_MODALITIES:
                    embedded_usd = extract_usd_amounts_from_text(c.statement)
                    prose_monetary = _extract_monetary_prose_mentions(c.statement)
                    if embedded_usd or prose_monetary:
                        _reject(
                            cid,
                            "financial_non_authority",
                            "non_deterministic_claim_contains_monetary_figure",
                            detected_usd_amounts=[format(a, "f") for a in embedded_usd],
                            detected_monetary_mentions=prose_monetary,
                        )
                        continue

            # Evidence refs presence check
            if not c.evidence_refs and not c.depends_on_claims:
                _reject(cid, "missing_evidence_ref", "claim_has_no_evidence_or_dependencies")
                continue

            # Verify every cited evidence_ref
            has_primary_leaf = False
            has_attr_primary = False
            ev_failed = False
            for eid in c.evidence_refs:
                res = _get_ev_check(eid)
                if not res["ok"]:
                    _reject(cid, str(res["reason"]), f"{eid}:{res['detail']}", evidence_id=eid)
                    ev_failed = True
                    break
                if res["is_primary"]:
                    has_primary_leaf = True
                if res["is_attribution_primary"]:
                    has_attr_primary = True
            direct_primary_grounded[cid] = has_primary_leaf
            if ev_failed:
                continue

            # Check missing claim dependencies
            missing_deps = [d for d in c.depends_on_claims if d not in claim_map]
            if missing_deps:
                _reject(
                    cid,
                    "circular_or_ungrounded_reasoning",
                    f"missing_dependency_claims:{','.join(missing_deps)}",
                    missing_dependencies=missing_deps,
                )
                continue

            # Unsupported attribution guard (fail closed; abstention suffix never bypasses)
            if self.enforce_attribution_guard and _is_attribution_accusation(c.statement, c.attributes_actor):
                stmt_low = c.statement.lower()
                valid_confirmed = [
                    ent for ent in confirmed_entities if ent not in {"unknown", "n/a_benign_deployment"}
                ]
                entity_ok = bool(valid_confirmed) and any(ent in stmt_low for ent in valid_confirmed)
                if not (has_attr_primary and entity_ok):
                    _reject(
                        cid,
                        "unsupported_attribution",
                        "actor_attribution_requires_verified_primary_attribution_evidence_and_confirmed_entity",
                        has_primary_attribution_evidence=has_attr_primary,
                        matches_confirmed_entity=entity_ok,
                    )
                    continue

            # Temporal check on claimed_timestamp
            if c.claimed_timestamp is not None and c.claimed_timestamp > cutoff:
                _reject(
                    cid,
                    "temporal_leakage",
                    f"claimed_timestamp={c.claimed_timestamp} > as_of_ts={cutoff}",
                )
                continue

            # Causal predecessor consistency check
            causal_failed = False
            for pred_ref in c.causal_predecessor_refs:
                pred_ts: int | None = None
                if pred_ref in claim_map:
                    pred_ts = claim_map[pred_ref].claimed_timestamp
                elif pred_ref in env_map:
                    ed = env_map[pred_ref]
                    pred_ts = _parse_ts_opt(ed.get("event_time"))
                    if pred_ts is None:
                        pred_ts = _parse_ts_opt(ed.get("publication_time"))
                    if pred_ts is None:
                        pred_ts = _parse_ts_opt(ed.get("observation_time"))
                elif pred_ref in doc_map:
                    pred_ts = doc_map[pred_ref].publication_time
                elif pred_ref in seq_ts_map:
                    pred_ts = seq_ts_map[pred_ref]
                elif pred_ref in observation.envelope_ids:
                    pred_ts = observation.event_time if observation.event_time is not None else observation.observation_time

                if pred_ts is None:
                    _reject(
                        cid,
                        "missing_causal_predecessor",
                        f"predecessor_timestamp_unresolved:{pred_ref}",
                        predecessor_ref=pred_ref,
                    )
                    causal_failed = True
                    break
                if pred_ts > cutoff:
                    _reject(
                        cid,
                        "temporal_leakage",
                        f"causal_predecessor={pred_ref} timestamp={pred_ts} > as_of_ts={cutoff}",
                        predecessor_ref=pred_ref,
                    )
                    causal_failed = True
                    break
                if c.claimed_timestamp is not None and pred_ts > c.claimed_timestamp:
                    _reject(
                        cid,
                        "causal_inversion",
                        f"predecessor={pred_ref} timestamp={pred_ts} > claimed_timestamp={c.claimed_timestamp}",
                        predecessor_ref=pred_ref,
                    )
                    causal_failed = True
                    break
            if causal_failed:
                continue

        # --- Pass 3: Transitive grounding & downstream propagation from cycles/rejections ---
        memo_grounded: dict[str, bool] = {}

        def _is_grounded(cid: str, visiting: set[str]) -> bool:
            if cid in memo_grounded:
                return memo_grounded[cid]
            if cid in rejected_map or cid in visiting:
                memo_grounded[cid] = False
                return False
            visiting.add(cid)
            c = claim_map[cid]
            grounded = direct_primary_grounded.get(cid, False)
            all_deps_ok = True
            for dep in c.depends_on_claims:
                if dep not in claim_map or not _is_grounded(dep, visiting):
                    all_deps_ok = False
                    break
                grounded = True
            visiting.remove(cid)
            ok = grounded and all_deps_ok
            memo_grounded[cid] = ok
            return ok

        # Fixed-point loop ensures deterministic rejection propagation across chains
        for cid in sorted(claim_map.keys()):
            if cid in rejected_map:
                continue
            if not _is_grounded(cid, set()):
                c = claim_map[cid]
                if any(dep in rejected_map for dep in c.depends_on_claims):
                    _reject(
                        cid,
                        "circular_or_ungrounded_reasoning",
                        "depends_on_rejected_or_cyclic_claim",
                    )
                else:
                    _reject(
                        cid,
                        "circular_or_ungrounded_reasoning",
                        "no_primary_evidence_leaf",
                    )

        # --- Pass 4: Exact mathematical conservation cross-checks ---
        inv_checks, contradictions, accounting_ok = self._check_conservation(observation, list(claim_map.values()))

        # --- Pass 5: SubsystemVerdict checks & cross-modality contradiction check ---
        verdict_list = (
            list(verdicts.values())
            if isinstance(verdicts, Mapping)
            else list(verdicts or ())
        )
        verdict_issues: list[dict[str, Any]] = []
        for v in verdict_list:
            for eid in v.evidence_refs:
                res = _get_ev_check(eid)
                if not res["ok"]:
                    verdict_issues.append(
                        {
                            "modality": v.modality,
                            "evidence_id": eid,
                            "reason": res["reason"],
                            "detail": res["detail"],
                        }
                    )
            if (
                not accounting_ok
                and v.modality != "deterministic"
                and v.label == "normal"
                and v.confidence >= 0.7
            ):
                contradictions.append(
                    {
                        "category": "verdict_vs_invariant_contradiction",
                        "modality": v.modality,
                        "verdict_label": v.label,
                        "detail": "high_confidence_normal_contradicts_failed_conservation_invariant",
                    }
                )
        inv_checks["verdict_evidence_issues"] = verdict_issues
        inv_checks["cycle_count"] = len(cycles)
        inv_checks["checked_claims_count"] = len(claim_map)
        inv_checks["checked_verdicts_count"] = len(verdict_list)
        inv_checks["strict_temporal_gating"] = self.strict_temporal_gating
        inv_checks["enforce_financial_authority"] = self.enforce_financial_authority
        inv_checks["enforce_attribution_guard"] = self.enforce_attribution_guard

        verified_ids = tuple(sorted(cid for cid in claim_map if cid not in rejected_map))
        rejected_list = tuple(rejected_map[cid] for cid in sorted(rejected_map))
        passed = (len(rejected_list) == 0) and accounting_ok and (len(verdict_issues) == 0)

        return VerificationReport(
            passed=passed,
            verified_claims=verified_ids,
            rejected_claims=rejected_list,
            invariant_checks=inv_checks,
            contradictions=tuple(contradictions),
        )
