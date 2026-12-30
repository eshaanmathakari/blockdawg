"""Temporally-gated security research ingestion for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Enforces:
  - ADR-005 strict temporal anti-leakage: ``publication_time`` is NEVER inferred
    from ``acquisition_time`` or ``event_time``. Documents with
    ``publication_time=None`` are permanently flagged ``temporal_gate_blocked=True``
    and excluded from all ``as_of_ts``-bounded queries.
  - Immutable provenance pinning via ``observatory.evidence_envelope.EvidenceEnvelope``
    with ``source_type="public_disclosure"``.
  - Exact-content SHA-256 deduplication and revision lineage via ``parent_revision``.
  - Deterministic structured observable extraction (abstract behavioral mechanics,
    invariant violations, structural/temporal observables — never incident IDs)
    with optional pluggable LLM interpreter whose output must pass deterministic
    verification before acceptance.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Callable, Mapping, Sequence

from intelligence.contracts import (
    RESEARCH_DOC_SCHEMA_VERSION,
    ResearchDocument,
    SemanticMemoryEntry,
    sha256_canonical,
)
from observatory.evidence_envelope import (
    EvidenceEnvelope,
    build_evidence_envelope,
    verify_envelope_integrity,
)

RESEARCH_INGEST_SCHEMA_VERSION = "research-ingestor-state/1"

# Patterns that must NEVER leak into extracted behavioral observables.
_INCIDENT_ID_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\binc(?:ident)?[-_ ]?\d{2,}\b", re.IGNORECASE),
    re.compile(r"\bcve-\d{4}-\d{3,}\b", re.IGNORECASE),
    re.compile(r"\bcase[-_ ]?\d{2,}\b", re.IGNORECASE),
    re.compile(r"\b\d{4}-[a-z0-9]+-(?:hack|exploit|drain|attack)\b", re.IGNORECASE),
)

# Attribution / entity blame terms excluded from abstract behavioral observables.
_FORBIDDEN_ATTRIBUTION_TERMS: tuple[str, ...] = (
    "lazarus",
    "dprk",
    "apt38",
    "ofac-designated",
    "ofac designated",
    "eisenberg",
    "north korea",
    "blue noroff",
)

_SELECTOR_RE = re.compile(r"\b0x[0-9a-fA-F]{8}\b")
_WS_RE = re.compile(r"\s+")
_WORD_RE = re.compile(r"[a-z0-9]{3,}")

_LLM_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "from", "that", "this", "when", "then",
        "into", "onto", "before", "after", "within", "during", "between",
        "without", "exceeds", "below", "above", "under", "over", "single",
        "multiple", "rapid", "direct", "state", "value", "call", "calls",
        "observable", "pattern", "behavior", "behavioral", "mechanism",
        "has", "have", "had", "was", "were", "are", "not", "been", "being",
        "every", "all", "user", "users", "funds", "fund", "completely",
        "also", "only", "more", "most", "some", "any", "each", "very",
        "such", "there", "their", "about", "other", "which", "where",
        "while", "could", "would", "should", "may", "can", "will", "via",
    }
)

_CURRENCY_CLAIM_RE = re.compile(
    r"(\$|(?<![a-z0-9])(?:usd|usdc|usdt|dollars?|million|billion|thousand)(?![a-z0-9])|\b\d+(?:\.\d+)?[kmb]\b)",
    re.IGNORECASE,
)

_ATTRIBUTION_CLAIM_RE = re.compile(
    r"\b(?:attributed\s+to|blamed\s+on|stolen\s+by|hacked\s+by|drained\s+by|perpetrated\s+by|carried\s+out\s+by|behind\s+the\s+(?:attack|exploit|hack|drain))\b",
    re.IGNORECASE,
)

# Canonical abstract behavioral extraction rules:
# (category, label, keywords_any_regex)
_MECHANIC_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "mechanic",
        "nested_callback_state_mutation",
        re.compile(r"\b(re-?entranc(?:y|t)|nested callback|callback loop|external call before state update|checks?-effects?-interactions?)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "atomic_flash_imbalance",
        re.compile(r"\b(flash[- ]?loan|flash[- ]?borrow|uncollateralized atomic borrow|single[- ]transaction borrow)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "spot_price_reference_skew",
        re.compile(r"\b(spot price skew|oracle manipulation|price oracle|spot reserve imbalance|twap divergence|stale oracle|price feed deviation)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "share_inflation_donation",
        re.compile(r"\b(share inflation|first[- ]depositor|vault donation|direct balance donation|rounding dilution|exchange[- ]rate jump|inflation attack)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "access_control_privilege_bypass",
        re.compile(r"\b(access control|missing modifier|unprotected initializer|ownership takeover|privilege escalation|unauthorized admin|role bypass)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "approval_delegate_drain",
        re.compile(r"\b(unlimited approval|allowance hijack|permit signature|delegatecall|approval sweep|token drain via allowance)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "cross_chain_proof_bypass",
        re.compile(r"\b(bridge proof|merkle root|unverified proof|cross[- ]chain message|validator quorum|signature verification bypass|fake deposit proof)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "governance_flash_voting",
        re.compile(r"\b(governance flash|flash[- ]funded vote|voting[- ]power spike|emergency proposal|timelock bypass|quorum hijack)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "accounting_conservation_failure",
        re.compile(r"\b(conservation shortfall|balance mismatch|invariant violation|double[- ]count|phantom mint|unbacked mint|reserve depletion|negative delta)\b", re.IGNORECASE),
    ),
    (
        "mechanic",
        "atomic_constructor_execution",
        re.compile(r"\b(constructor execution|initcode callback|selfdestruct|create2 redeployment|metamorphic contract)\b", re.IGNORECASE),
    ),
)

_OBSERVABLE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "invariant",
        "invariant:net_asset_outflow_exceeds_authorized_delta",
        re.compile(r"\b(outflow exceeds|excess extraction|unbacked mint|conservation shortfall|balance mismatch|reserve depletion)\b", re.IGNORECASE),
    ),
    (
        "invariant",
        "invariant:state_update_after_external_call",
        re.compile(r"\b(external call before state|state update after|re-?entranc(?:y|t)|nested callback)\b", re.IGNORECASE),
    ),
    (
        "invariant",
        "invariant:spot_price_diverges_from_twap",
        re.compile(r"\b(spot price|twap|oracle|price feed|reserve imbalance|stale price)\b", re.IGNORECASE),
    ),
    (
        "invariant",
        "invariant:share_exchange_rate_discontinuity",
        re.compile(r"\b(share inflation|exchange[- ]rate|donation|first[- ]depositor|rounding dilution)\b", re.IGNORECASE),
    ),
    (
        "invariant",
        "invariant:unauthorized_privileged_state_transition",
        re.compile(r"\b(access control|unauthorized|unprotected initializer|ownership transfer|privilege escalation|timelock bypass|role bypass)\b", re.IGNORECASE),
    ),
    (
        "invariant",
        "invariant:unverified_cross_chain_mint_exceeds_lock",
        re.compile(r"\b(bridge proof|merkle root|unverified proof|cross[- ]chain|validator quorum|fake deposit)\b", re.IGNORECASE),
    ),
    (
        "structural",
        "structural:unverified_delegatecall_target",
        re.compile(r"\b(delegatecall|mutable target|proxy implementation|uninitialized proxy)\b", re.IGNORECASE),
    ),
    (
        "structural",
        "structural:high_value_approval_or_permit_fanout",
        re.compile(r"\b(unlimited approval|allowance|permit|multi[- ]victim|sweep|fan[- ]out)\b", re.IGNORECASE),
    ),
    (
        "structural",
        "structural:fresh_funder_deployer_egress_chain",
        re.compile(r"\b(fresh funder|fresh deployer|fresh relayer|mixer|egress wallet|fan[- ]in|consolidation)\b", re.IGNORECASE),
    ),
    (
        "structural",
        "structural:atomic_single_tx_borrow_and_extract",
        re.compile(r"\b(flash[- ]?loan|flash[- ]?borrow|atomic|single[- ]transaction)\b", re.IGNORECASE),
    ),
    (
        "temporal",
        "temporal:staging_trigger_drain_sequence",
        re.compile(r"\b(staging|trigger|drain|multi[- ]step|deployment followed by|burst)\b", re.IGNORECASE),
    ),
    (
        "temporal",
        "temporal:rapid_edge_rate_or_voting_power_spike",
        re.compile(r"\b(burst|spike|rapid|instant proposal|voting[- ]power spike|edge[- ]rate)\b", re.IGNORECASE),
    ),
    (
        "temporal",
        "temporal:pre_execution_deposit_donation_ordering",
        re.compile(r"\b(tiny initial deposit|before subsequent deposit|direct donation|front[- ]run|sandwich)\b", re.IGNORECASE),
    ),
)

LLMInterpreterCallback = Callable[[str], Mapping[str, Any]]


@dataclass(frozen=True)
class ExtractedResearchStructure:
    """Structured abstract behavioral observables extracted from a research text."""

    extracted_mechanics: tuple[str, ...]
    testable_observables: tuple[str, ...]
    invariant_violations: tuple[str, ...]
    structural_observables: tuple[str, ...]
    temporal_observables: tuple[str, ...]
    selector_refs: tuple[str, ...] = ()
    used_llm_interpreter: bool = False
    rejected_llm_items: tuple[dict[str, str], ...] = ()
    verification_passed: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "extracted_mechanics": list(self.extracted_mechanics),
            "testable_observables": list(self.testable_observables),
            "invariant_violations": list(self.invariant_violations),
            "structural_observables": list(self.structural_observables),
            "temporal_observables": list(self.temporal_observables),
            "selector_refs": list(self.selector_refs),
            "used_llm_interpreter": self.used_llm_interpreter,
            "rejected_llm_items": [dict(item) for item in self.rejected_llm_items],
            "verification_passed": self.verification_passed,
        }


def _normalize_text(text: str) -> str:
    return _WS_RE.sub(" ", (text or "").strip())


def _content_text_hash(text: str) -> str:
    return sha256_canonical(_normalize_text(text).lower())


def _compute_research_doc_sha256(doc: ResearchDocument) -> str:
    body = {
        "schema_version": RESEARCH_DOC_SCHEMA_VERSION,
        "doc_id": doc.doc_id,
        "title": doc.title,
        "source_url": doc.source_url,
        "source_type": doc.source_type,
        "publication_time": doc.publication_time,
        "content_text": doc.content_text,
    }
    return sha256_canonical(body)


def _contains_incident_id(item: str) -> bool:
    return any(pat.search(item) for pat in _INCIDENT_ID_PATTERNS)


def _contains_forbidden_attribution(item: str) -> bool:
    low = item.lower()
    return any(term in low for term in _FORBIDDEN_ATTRIBUTION_TERMS)


def _verify_llm_extracted_item(
    item: Any,
    *,
    source_text_lower: str,
    source_tokens: set[str],
    canonical_vocab: set[str],
) -> tuple[str | None, str | None]:
    """Deterministically verify one LLM-proposed mechanic/observable string.

    Returns ``(cleaned_item, None)`` if accepted, or ``(None, reason_code)`` if rejected.
    """
    if not isinstance(item, str):
        return None, "non_string_item"
    cleaned = _normalize_text(item)
    if not cleaned:
        return None, "empty_item"
    if len(cleaned) > 160:
        return None, "item_too_long"
    if _contains_incident_id(cleaned):
        return None, "contains_incident_id"
    if _contains_forbidden_attribution(cleaned) or _ATTRIBUTION_CLAIM_RE.search(cleaned):
        return None, "contains_forbidden_attribution"

    low = cleaned.lower()

    # Reject currency / USD / magnitude claims unless every matched currency token is grounded in source.
    currency_hits = [m.group(0).lower() for m in _CURRENCY_CLAIM_RE.finditer(cleaned)]
    if currency_hits:
        if any(hit not in source_text_lower for hit in currency_hits):
            return None, "ungrounded_currency_amount"
        return None, "currency_claim_not_abstract_observable"

    # Allow canonical rule labels directly; otherwise require >= 0.50 substantive token overlap.
    if low in canonical_vocab:
        return cleaned, None

    item_tokens = {tok for tok in _WORD_RE.findall(low) if tok not in _LLM_STOPWORDS}
    if not item_tokens:
        return None, "no_meaningful_tokens"

    overlap = item_tokens & source_tokens
    if not overlap and low not in source_text_lower:
        return None, "ungrounded_in_source_text"
    overlap_ratio = len(overlap) / len(item_tokens)
    if overlap_ratio < 0.50:
        return None, "insufficient_source_grounding"
    return cleaned, None


def extract_research_structure(
    text: str,
    *,
    llm_interpreter: LLMInterpreterCallback | None = None,
) -> ExtractedResearchStructure:
    """Deterministically extract abstract mechanics & testable observables from *text*.

    Extracts invariant violations, structural observables, and temporal observables
    (NEVER incident IDs or attribution blame). If an optional ``llm_interpreter``
    callback is supplied, every proposed item is subjected to deterministic
    verification and rejected if ungrounded, attributed, or containing incident IDs.
    """
    raw = text or ""
    norm = _normalize_text(raw)

    mechanics: list[str] = []
    seen_mech: set[str] = set()
    for _, label, pattern in _MECHANIC_RULES:
        if pattern.search(norm) and label not in seen_mech:
            seen_mech.add(label)
            mechanics.append(label)

    invariants: list[str] = []
    structural: list[str] = []
    temporal: list[str] = []
    observables: list[str] = []
    seen_obs: set[str] = set()

    for category, label, pattern in _OBSERVABLE_RULES:
        if not pattern.search(norm) or label in seen_obs:
            continue
        seen_obs.add(label)
        observables.append(label)
        if category == "invariant":
            invariants.append(label)
        elif category == "structural":
            structural.append(label)
        elif category == "temporal":
            temporal.append(label)

    selectors = tuple(sorted({m.lower() for m in _SELECTOR_RE.findall(norm)}))
    for sel in selectors:
        obs_sel = f"structural:selector_ref:{sel}"
        if obs_sel not in seen_obs:
            seen_obs.add(obs_sel)
            structural.append(obs_sel)
            observables.append(obs_sel)

    used_llm = False
    rejected_items: list[dict[str, str]] = []
    verification_passed = True

    if llm_interpreter is not None:
        used_llm = True
        proposal = llm_interpreter(raw)
        if not isinstance(proposal, Mapping):
            verification_passed = False
            rejected_items.append({"field": "proposal", "item": "", "reason": "non_mapping_proposal"})
        else:
            src_low = norm.lower()
            src_tokens = {tok for tok in _WORD_RE.findall(src_low) if tok not in _LLM_STOPWORDS}
            mech_vocab = {label.lower() for _, label, _ in _MECHANIC_RULES}
            obs_vocab = {label.lower() for _, label, _ in _OBSERVABLE_RULES}

            for key in ("extracted_mechanics", "mechanics"):
                vals = proposal.get(key)
                if not vals:
                    continue
                if isinstance(vals, (str, bytes)) or not isinstance(vals, Sequence):
                    verification_passed = False
                    rejected_items.append({"field": key, "item": str(vals)[:80], "reason": "invalid_sequence"})
                    continue
                for raw_item in vals:
                    cleaned, reason = _verify_llm_extracted_item(
                        raw_item,
                        source_text_lower=src_low,
                        source_tokens=src_tokens,
                        canonical_vocab=mech_vocab,
                    )
                    if reason is not None:
                        verification_passed = False
                        rejected_items.append({"field": key, "item": str(raw_item)[:80], "reason": reason})
                    elif cleaned is not None and cleaned not in seen_mech:
                        seen_mech.add(cleaned)
                        mechanics.append(cleaned)

            for key in ("testable_observables", "observables"):
                vals = proposal.get(key)
                if not vals:
                    continue
                if isinstance(vals, (str, bytes)) or not isinstance(vals, Sequence):
                    verification_passed = False
                    rejected_items.append({"field": key, "item": str(vals)[:80], "reason": "invalid_sequence"})
                    continue
                for raw_item in vals:
                    cleaned, reason = _verify_llm_extracted_item(
                        raw_item,
                        source_text_lower=src_low,
                        source_tokens=src_tokens,
                        canonical_vocab=obs_vocab,
                    )
                    if reason is not None:
                        verification_passed = False
                        rejected_items.append({"field": key, "item": str(raw_item)[:80], "reason": reason})
                    elif cleaned is not None and cleaned not in seen_obs:
                        seen_obs.add(cleaned)
                        observables.append(cleaned)
                        if cleaned.startswith("invariant:"):
                            invariants.append(cleaned)
                        elif cleaned.startswith("temporal:"):
                            temporal.append(cleaned)
                        elif cleaned.startswith("structural:"):
                            structural.append(cleaned)

    return ExtractedResearchStructure(
        extracted_mechanics=tuple(mechanics),
        testable_observables=tuple(observables),
        invariant_violations=tuple(invariants),
        structural_observables=tuple(structural),
        temporal_observables=tuple(temporal),
        selector_refs=selectors,
        used_llm_interpreter=used_llm,
        rejected_llm_items=tuple(rejected_items),
        verification_passed=verification_passed,
    )


class ResearchIngestor:
    """Temporally-gated research ingestion store backed by immutable EvidenceEnvelopes."""

    def __init__(
        self,
        *,
        llm_interpreter: LLMInterpreterCallback | None = None,
        actor: str = "intelligence.research_ingestor",
    ) -> None:
        self._llm_interpreter = llm_interpreter
        self._actor = actor
        self._docs: dict[str, ResearchDocument] = {}
        self._envelopes: dict[str, EvidenceEnvelope] = {}
        self._doc_to_env: dict[str, str] = {}
        self._text_hash_to_doc: dict[str, str] = {}
        self._source_latest_doc: dict[str, str] = {}
        self._parent_doc: dict[str, str] = {}
        self._children_by_doc: dict[str, list[str]] = {}
        self._is_retrospective: dict[str, bool] = {}

    def _register_revision(self, child_id: str, parent_id: str) -> None:
        self._parent_doc[child_id] = parent_id
        children = self._children_by_doc.setdefault(parent_id, [])
        if child_id not in children:
            children.append(child_id)

    def ingest_with_envelope(
        self,
        *,
        title: str,
        source_url: str,
        content_text: str,
        acquisition_time: int,
        publication_time: int | None = None,
        source_type: str = "public_disclosure",
        doc_id: str | None = None,
        chain_id: int = 0,
        event_time: int | None = None,
        parent_doc_id: str | None = None,
        parent_revision: str | None = None,
        is_retrospective: bool = False,
        llm_interpreter: LLMInterpreterCallback | None = None,
    ) -> tuple[ResearchDocument, EvidenceEnvelope, bool]:
        """Ingest a research document, returning ``(doc, envelope, deduplicated)``.

        Strict ADR-005 rule: ``publication_time`` is NEVER inferred from
        ``acquisition_time`` or ``event_time``. If ``publication_time is None``,
        ``temporal_gate_blocked`` is forced to ``True``.
        """
        if isinstance(acquisition_time, bool) or not isinstance(acquisition_time, int):
            raise ValueError(f"acquisition_time must be int, got {type(acquisition_time).__name__}")
        if publication_time is not None and (isinstance(publication_time, bool) or not isinstance(publication_time, int)):
            raise ValueError(f"publication_time must be int or None, got {type(publication_time).__name__}")
        if event_time is not None and (isinstance(event_time, bool) or not isinstance(event_time, int)):
            raise ValueError(f"event_time must be int or None, got {type(event_time).__name__}")
        if not isinstance(is_retrospective, bool):
            raise ValueError("is_retrospective must be bool")

        norm_title = _normalize_text(title)
        norm_url = source_url.strip()
        if not norm_title:
            raise ValueError("title must be non-empty")
        if not norm_url:
            raise ValueError("source_url must be non-empty")
        if not isinstance(content_text, str) or not content_text.strip():
            raise ValueError("content_text must be non-empty")

        text_hash = _content_text_hash(content_text)

        # Deduplicate exact content hash unless caller explicitly specifies a new revision lineage.
        if parent_doc_id is None and parent_revision is None and text_hash in self._text_hash_to_doc:
            existing_id = self._text_hash_to_doc[text_hash]
            existing_doc = self._docs[existing_id]
            existing_env = self._envelopes[self._doc_to_env[existing_id]]
            return existing_doc, existing_env, True

        # Resolve parent revision lineage (explicit parent_doc_id, explicit parent_revision, or same source_url).
        resolved_parent_doc_id: str | None = None
        resolved_parent_rev_sha: str | None = parent_revision

        if parent_doc_id is not None:
            if parent_doc_id not in self._docs:
                raise KeyError(f"parent_doc_id not found: {parent_doc_id}")
            resolved_parent_doc_id = parent_doc_id
            prev_env = self._envelopes[self._doc_to_env[parent_doc_id]]
            if resolved_parent_rev_sha is None:
                resolved_parent_rev_sha = prev_env.envelope_sha256
        elif norm_url in self._source_latest_doc:
            resolved_parent_doc_id = self._source_latest_doc[norm_url]
            prev_env = self._envelopes[self._doc_to_env[resolved_parent_doc_id]]
            if resolved_parent_rev_sha is None:
                resolved_parent_rev_sha = prev_env.envelope_sha256

        # Determine unique immutable doc_id.
        if doc_id is not None and str(doc_id).strip():
            final_doc_id = str(doc_id).strip()
            if final_doc_id in self._docs:
                existing_doc = self._docs[final_doc_id]
                if _content_text_hash(existing_doc.content_text) == text_hash:
                    return existing_doc, self._envelopes[self._doc_to_env[final_doc_id]], True
                raise ValueError(f"doc_id {final_doc_id!r} already exists with different content; supply a new doc_id")
        else:
            base_id = f"res-{text_hash[:12]}"
            final_doc_id = base_id
            rev_idx = 2
            while final_doc_id in self._docs:
                final_doc_id = f"{base_id}-r{rev_idx}"
                rev_idx += 1

        interpreter = llm_interpreter if llm_interpreter is not None else self._llm_interpreter
        extracted = extract_research_structure(content_text, llm_interpreter=interpreter)

        env_id = f"env-{final_doc_id}"
        if env_id in self._envelopes:
            env_id = f"env-{final_doc_id}-{sha256_canonical({'t': acquisition_time, 'h': text_hash})[:8]}"

        # Fail closed: publication_time=None or retrospective ALWAYS blocks temporal-gated retrieval.
        blocked = (publication_time is None) or is_retrospective

        payload = {
            "doc_id": final_doc_id,
            "title": norm_title,
            "source_url": norm_url,
            "research_source_type": source_type,
            "content_text": content_text,
            "text_sha256": text_hash,
            "extracted_mechanics": list(extracted.extracted_mechanics),
            "testable_observables": list(extracted.testable_observables),
            "invariant_violations": list(extracted.invariant_violations),
            "structural_observables": list(extracted.structural_observables),
            "temporal_observables": list(extracted.temporal_observables),
            "selector_refs": list(extracted.selector_refs),
            "is_retrospective": is_retrospective,
            "temporal_gate_blocked": blocked,
            "extraction_verification_passed": extracted.verification_passed,
            "rejected_llm_items": [dict(r) for r in extracted.rejected_llm_items],
        }

        uncertainty: dict[str, Any] = {}
        if publication_time is None:
            uncertainty["publication_time_unavailable"] = True
            uncertainty["temporal_gate_blocked"] = True
        if is_retrospective:
            uncertainty["is_retrospective"] = True
            uncertainty["temporal_gate_blocked"] = True

        history: list[dict[str, Any]] = []
        if resolved_parent_doc_id is not None:
            prev_env = self._envelopes[self._doc_to_env[resolved_parent_doc_id]]
            history = [dict(s) for s in prev_env.transformation_history]
            history.append(
                {
                    "step": "revise_research_document",
                    "timestamp": acquisition_time,
                    "actor": self._actor,
                    "input_sha256": prev_env.content_sha256,
                    "output_sha256": sha256_canonical(payload),
                    "note": f"Revision of {resolved_parent_doc_id} from {norm_url}",
                }
            )

        envelope = build_evidence_envelope(
            evidence_id=env_id,
            source_type="public_disclosure",
            source_reference=norm_url,
            chain_id=chain_id,
            event_time=event_time,
            observation_time=acquisition_time,
            publication_time=publication_time,
            acquisition_time=acquisition_time,
            payload=payload,
            parent_revision=resolved_parent_rev_sha,
            verification_status="unreviewed",
            uncertainty=uncertainty,
            transformation_history=tuple(history),
            actor=self._actor,
        )

        doc = ResearchDocument(
            doc_id=final_doc_id,
            title=norm_title,
            source_url=norm_url,
            source_type=source_type,
            publication_time=publication_time,
            acquisition_time=acquisition_time,
            content_text=content_text,
            extracted_mechanics=extracted.extracted_mechanics,
            testable_observables=extracted.testable_observables,
            envelope_id=envelope.evidence_id,
            temporal_gate_blocked=blocked,
        )

        self._docs[final_doc_id] = doc
        self._envelopes[envelope.evidence_id] = envelope
        self._doc_to_env[final_doc_id] = envelope.evidence_id
        self._text_hash_to_doc.setdefault(text_hash, final_doc_id)
        self._source_latest_doc[norm_url] = final_doc_id
        self._is_retrospective[final_doc_id] = is_retrospective
        if resolved_parent_doc_id is not None:
            self._register_revision(final_doc_id, resolved_parent_doc_id)

        return doc, envelope, False

    def ingest(
        self,
        *,
        title: str,
        source_url: str,
        content_text: str,
        acquisition_time: int,
        publication_time: int | None = None,
        source_type: str = "public_disclosure",
        doc_id: str | None = None,
        chain_id: int = 0,
        event_time: int | None = None,
        parent_doc_id: str | None = None,
        parent_revision: str | None = None,
        is_retrospective: bool = False,
        llm_interpreter: LLMInterpreterCallback | None = None,
    ) -> ResearchDocument:
        """Convenience wrapper returning the ingested (or deduplicated) ``ResearchDocument``."""
        doc, _, _ = self.ingest_with_envelope(
            title=title,
            source_url=source_url,
            content_text=content_text,
            acquisition_time=acquisition_time,
            publication_time=publication_time,
            source_type=source_type,
            doc_id=doc_id,
            chain_id=chain_id,
            event_time=event_time,
            parent_doc_id=parent_doc_id,
            parent_revision=parent_revision,
            is_retrospective=is_retrospective,
            llm_interpreter=llm_interpreter,
        )
        return doc

    def get_document(self, doc_id: str) -> ResearchDocument | None:
        return self._docs.get(doc_id)

    def get_envelope(self, doc_id_or_env_id: str) -> EvidenceEnvelope | None:
        if doc_id_or_env_id in self._envelopes:
            return self._envelopes[doc_id_or_env_id]
        env_id = self._doc_to_env.get(doc_id_or_env_id)
        return self._envelopes.get(env_id) if env_id is not None else None

    def get_revision_lineage(self, doc_id: str) -> list[str]:
        """Return ordered revision chain ``[root_doc_id, ..., doc_id]``."""
        if doc_id not in self._docs:
            return []
        chain: list[str] = []
        seen: set[str] = set()
        curr: str | None = doc_id
        while curr is not None and curr not in seen:
            seen.add(curr)
            chain.append(curr)
            curr = self._parent_doc.get(curr)
        chain.reverse()
        return chain

    def _has_visible_successor(self, doc_id: str, as_of_ts: int) -> bool:
        """Return True iff a child revision is itself visible at *as_of_ts*."""
        for child_id in self._children_by_doc.get(doc_id, ()):
            child_doc = self._docs.get(child_id)
            if child_doc is None:
                continue
            if child_doc.is_visible_at(as_of_ts):
                return True
            if self._has_visible_successor(child_id, as_of_ts):
                return True
        return False

    def list_visible_as_of(
        self,
        as_of_ts: int,
        *,
        include_superseded: bool = False,
    ) -> list[ResearchDocument]:
        """Return documents strictly visible at *as_of_ts* (zero future or undated leaks)."""
        if isinstance(as_of_ts, bool) or not isinstance(as_of_ts, int):
            raise ValueError(f"as_of_ts must be int, got {type(as_of_ts).__name__}")
        visible: list[ResearchDocument] = []
        for doc_id, doc in self._docs.items():
            if not doc.is_visible_at(as_of_ts):
                continue
            if not include_superseded and self._has_visible_successor(doc_id, as_of_ts):
                continue
            visible.append(doc)
        visible.sort(key=lambda d: (d.publication_time or 0, d.doc_id))
        return visible

    def list_blocked_documents(self) -> list[ResearchDocument]:
        """Return documents blocked from temporal-gated use (e.g. missing publication_time)."""
        blocked = [d for d in self._docs.values() if d.temporal_gate_blocked or d.publication_time is None]
        blocked.sort(key=lambda d: (d.acquisition_time, d.doc_id))
        return blocked

    def to_memory_entry(
        self,
        doc_id: str,
        *,
        memory_id: str | None = None,
    ) -> SemanticMemoryEntry:
        """Convert an ingested ``ResearchDocument`` into a research-tier ``SemanticMemoryEntry``."""
        if doc_id not in self._docs:
            raise KeyError(f"ResearchDocument not found: {doc_id}")
        doc = self._docs[doc_id]
        mid = memory_id or f"mem-{doc.doc_id}"
        summary_parts = [doc.title, doc.content_text]
        if doc.extracted_mechanics:
            summary_parts.append("mechanics: " + ", ".join(doc.extracted_mechanics))
        if doc.testable_observables:
            summary_parts.append("observables: " + ", ".join(doc.testable_observables))
        text = " | ".join(summary_parts)

        keywords = tuple(dict.fromkeys([*doc.extracted_mechanics, *doc.testable_observables]))
        obs_feats = {
            "source_type": doc.source_type,
            "extracted_mechanics": list(doc.extracted_mechanics),
            "testable_observables": list(doc.testable_observables),
            "temporal_gate_blocked": doc.temporal_gate_blocked,
        }
        status = "quarantined" if (doc.temporal_gate_blocked or doc.publication_time is None) else "validated"
        return SemanticMemoryEntry(
            memory_id=mid,
            memory_kind="research",
            text=text,
            keywords=keywords,
            observable_features=obs_feats,
            source_envelope_ids=(doc.envelope_id,) if doc.envelope_id else (),
            publication_time=doc.publication_time,
            observation_time=doc.acquisition_time,
            adjudication_id=None,
            provenance="published_research",
            relevance_score=1.0,
            access_count=0,
            last_accessed_ts=doc.publication_time if doc.publication_time is not None else doc.acquisition_time,
            created_ts=doc.acquisition_time,
            adjudication_status=status,
        )

    def verify_integrity(self) -> bool:
        """Verify SHA-256 integrity of every stored ResearchDocument and EvidenceEnvelope."""
        for doc_id, doc in self._docs.items():
            if _compute_research_doc_sha256(doc) != doc.content_sha256:
                return False
            env_id = self._doc_to_env.get(doc_id)
            if env_id is None or env_id not in self._envelopes:
                return False
            if not verify_envelope_integrity(self._envelopes[env_id]):
                return False
        return True

    def _state_body(self) -> dict[str, Any]:
        return {
            "schema_version": RESEARCH_INGEST_SCHEMA_VERSION,
            "actor": self._actor,
            "documents": {k: self._docs[k].to_dict() for k in sorted(self._docs)},
            "envelopes": {k: self._envelopes[k].to_dict() for k in sorted(self._envelopes)},
            "doc_to_env": dict(sorted(self._doc_to_env.items())),
            "text_hash_to_doc": dict(sorted(self._text_hash_to_doc.items())),
            "source_latest_doc": dict(sorted(self._source_latest_doc.items())),
            "parent_doc": dict(sorted(self._parent_doc.items())),
            "children_by_doc": {k: list(self._children_by_doc[k]) for k in sorted(self._children_by_doc)},
            "is_retrospective": dict(sorted(self._is_retrospective.items())),
        }

    def snapshot_sha256(self) -> str:
        """Return canonical SHA-256 digest of the full ingestor state."""
        return sha256_canonical(self._state_body())

    def to_state_dict(self) -> dict[str, Any]:
        """Serialize ingestor state canonically with SHA-256 snapshot pin."""
        body = self._state_body()
        body["snapshot_sha256"] = sha256_canonical(body)
        return body

    @classmethod
    def from_state_dict(
        cls,
        data: Mapping[str, Any],
        *,
        llm_interpreter: LLMInterpreterCallback | None = None,
    ) -> "ResearchIngestor":
        """Restore a ``ResearchIngestor`` verifying snapshot and envelope SHA-256 integrity."""
        if data.get("schema_version") != RESEARCH_INGEST_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported research ingestor schema_version: {data.get('schema_version')!r}"
            )
        expected_snap = data.get("snapshot_sha256")
        if not isinstance(expected_snap, str) or len(expected_snap) != 64:
            raise ValueError("ResearchIngestor snapshot_sha256 is required and must be a 64-char hex digest")
        body = {k: v for k, v in data.items() if k != "snapshot_sha256"}
        if sha256_canonical(body) != expected_snap:
            raise ValueError("ResearchIngestor snapshot_sha256 mismatch")

        inst = cls(
            llm_interpreter=llm_interpreter,
            actor=str(data.get("actor", "intelligence.research_ingestor")),
        )
        retro_map = {str(k): bool(v) for k, v in (data.get("is_retrospective") or {}).items()}
        for k, doc_raw in (data.get("documents") or {}).items():
            doc = ResearchDocument.from_dict(doc_raw)
            if _compute_research_doc_sha256(doc) != doc.content_sha256:
                raise ValueError(f"ResearchDocument content_sha256 mismatch for {k!r}")
            if (doc.publication_time is None or retro_map.get(str(k), False)) and not doc.temporal_gate_blocked:
                raise ValueError(f"ResearchDocument {k!r} violates temporal_gate_blocked invariant")
            inst._docs[str(k)] = doc
        for k, env_raw in (data.get("envelopes") or {}).items():
            env = EvidenceEnvelope.from_dict(env_raw)
            if not verify_envelope_integrity(env):
                raise ValueError(f"EvidenceEnvelope integrity verification failed for {k!r}")
            inst._envelopes[str(k)] = env
        inst._doc_to_env = {str(k): str(v) for k, v in (data.get("doc_to_env") or {}).items()}
        inst._text_hash_to_doc = {str(k): str(v) for k, v in (data.get("text_hash_to_doc") or {}).items()}
        inst._source_latest_doc = {str(k): str(v) for k, v in (data.get("source_latest_doc") or {}).items()}
        inst._parent_doc = {str(k): str(v) for k, v in (data.get("parent_doc") or {}).items()}
        inst._children_by_doc = {
            str(k): [str(c) for c in v] for k, v in (data.get("children_by_doc") or {}).items()
        }
        inst._is_retrospective = retro_map
        return inst
