"""Blind, zero-leakage feature extraction for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Enforces strict anti-leakage rules identified in the v0.5 benchmark audit:
  - Strips ``attack_vectors``, attack-class keywords in titles, post-hoc
    ``recovered_usd_exact`` / ``recovery_info``, ``evidence_gaps``, ``tier``,
    ``corpus_schema_version``, ``independent_reconciliation_complete``,
    retrospective ``note`` / ``summary`` / ``reason`` prose, and revisions.
  - Enforces ADR-005 three-clock visibility (``event_time``, ``observation_time``,
    ``publication_time``): external disclosures with ``publication_time=None``,
    ``is_retrospective=True``, or ``publication_time > as_of_ts`` are strictly withheld.
  - Provides ``assert_blind_observation_clean`` to audit sanitized observations
    for leaked keys or forbidden terms.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Mapping, Sequence

from intelligence.contracts import (
    PROVENANCE_CLASSES,
    SignalObservation,
    sha256_canonical,
    validate_exact_decimal_str,
)

# Fields that NEVER belong inside a blind observation payload.
FORBIDDEN_LEAKAGE_KEYS: frozenset[str] = frozenset(
    {
        "attack_vectors",
        "primary_vector",
        "vector_id",
        "vectors",
        "label",
        "is_attack",
        "should_abstain",
        "requires_abstention",
        "evidence_gaps",
        "gaps",
        "tier",
        "corpus_schema_version",
        "schema_version",
        "independent_reconciliation_complete",
        "recovered_usd_exact",
        "recovery_info",
        "recovery_status",
        "recovery_time",
        "title",
        "root_cause",
        "postmortem",
        "post_mortem",
        "attribution",
        "attributions",
        "is_retrospective",
        "revisions",
        "triage",
        "verdict",
        "score",
        "heuristic_score",
        "unreviewed_heuristic_alert",
        "confirmed_malicious",
        "note",
        "notes",
        "summary",
        "reason",
    }
)

# Canonical attack-class & post-hoc terms forbidden inside blind observations.
DEFAULT_FORBIDDEN_TERMS: tuple[str, ...] = (
    # Canonical taxonomy IDs & variants
    "flash_loan_manipulation",
    "flash loan",
    "flashloan",
    "governance_bypass",
    "reentrancy_callback",
    "reentrancy",
    "re-entrancy",
    "oracle_manipulation",
    "oracle manipulation",
    "access_control_hijack",
    "access control hijack",
    "approval_delegate_drain",
    "delegate_drain",
    "accounting_share_inflation",
    "share inflation",
    "bridge_validator_compromise",
    "validator compromise",
    "atomic_constructor_attack",
    "unknown_anomalous_behavior",
    # Post-hoc exploit / root-cause / attribution prose
    "exploit",
    "exploited",
    "exploiter",
    "hack",
    "hacked",
    "hacker",
    "drain",
    "drained",
    "compromise",
    "compromised",
    "hijack",
    "hijacked",
    "rug pull",
    "rugpull",
    "honeypot",
    "bad debt",
    "donateToReserves",
    "checkLiquidity",
    "self-liquidat",
    "malicious",
    "attacker",
    "lazarus",
    "dprk",
    "apt38",
    "ofac-designated",
    "ofac designated",
    "eisenberg",
    "postmortem",
    "post-mortem",
    "root cause",
    "retrospective",
    "recovered",
    "recoverable",
    "returned funds",
    "recovery_reported",
    "root_cause_documented",
    "exploit_observed",
)

# Neutral metadata keys exempt from forbidden-term value checks (e.g., enum constants).
_EXEMPT_VALUE_KEYS: frozenset[str] = frozenset({"provenance_class", "blind_sanitized"})

_DISCLOSURE_SOURCE_TYPES: frozenset[str] = frozenset(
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

_SAFE_CATEGORICAL_KEYS: frozenset[str] = frozenset(
    {
        "chain",
        "source_type",
        "asset_type",
        "network",
        "event_kind",
        "protocol_alias",
    }
)

_SAFE_AMOUNT_KEYS: frozenset[str] = frozenset(
    {
        "deployer_balance_wei",
        "value_wei",
        "gas_price_wei",
        "reported_gross_usd_exact",
        "confirmed_loss_usd_exact",
        "transfer_amount_raw",
    }
)

_CHAIN_NAME_TO_ID: dict[str, int] = {
    "ethereum": 1,
    "optimism": 10,
    "bsc": 56,
    "bnb": 56,
    "polygon": 137,
    "fantom": 250,
    "base": 8453,
    "arbitrum": 42161,
    "avalanche": 43114,
}


def _parse_iso_ts_opt(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _parse_date_floor_ts(date_str: Any) -> int | None:
    if not isinstance(date_str, str) or not date_str.strip():
        return None
    return _parse_iso_ts_opt(f"{date_str.strip()}T00:00:00Z")


def _alias_id(prefix: str, raw: str) -> str:
    return f"{prefix}_{sha256_canonical(raw.strip().lower())[:10]}"


def _compile_forbidden_patterns(terms: Sequence[str]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for raw in terms:
        term = str(raw).strip()
        if not term:
            continue
        escaped = re.escape(term)
        # Allow underscores/hyphens as word separators and match whole tokens unless prefix-stem.
        start_b = r"(?<![a-zA-Z0-9])" if term[0].isalnum() else ""
        end_b = r"(?![a-zA-Z0-9])" if (term[-1].isalnum() and not term.endswith("-")) else ""
        compiled.append((term, re.compile(f"{start_b}{escaped}{end_b}", re.IGNORECASE)))
    return tuple(compiled)


def _contains_forbidden_term(text: str, patterns: Sequence[tuple[str, re.Pattern[str]]]) -> list[str]:
    if not text:
        return []
    hits: list[str] = []
    for term, pat in patterns:
        if pat.search(text):
            hits.append(term)
    return hits


def _safe_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        f = float(value)
        if f != f or f in (float("inf"), float("-inf")):
            return None
        return round(f, 6)
    return None


def _is_graph_edge_visible(edge: Mapping[str, Any], as_of_ts: int | None) -> bool:
    ts_keys = ("timestamp", "observed_at", "valid_from", "event_time")
    has_any_valid = False
    for key in ts_keys:
        if key not in edge or edge.get(key) is None:
            continue
        ts = _parse_iso_ts_opt(edge.get(key))
        if ts is None:
            return False  # fail closed on malformed/bool/non-finite timestamp
        has_any_valid = True
        if as_of_ts is not None and ts > as_of_ts:
            return False
    if as_of_ts is not None and not has_any_valid:
        return False  # fail closed when no verifiable timestamp exists under strict cutoff
    if "valid_to" in edge and edge.get("valid_to") is not None:
        vt = _parse_iso_ts_opt(edge.get("valid_to"))
        if vt is None:
            return False
        if as_of_ts is not None and vt <= as_of_ts:
            return False
    return True


def _sanitize_value_recursive(
    value: Any,
    patterns: Sequence[tuple[str, re.Pattern[str]]],
) -> Any:
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for sk, sv in value.items():
            sks = str(sk)
            if sks.lower() in FORBIDDEN_LEAKAGE_KEYS or _contains_forbidden_term(sks, patterns):
                continue
            if isinstance(sv, str) and _contains_forbidden_term(sv, patterns):
                continue
            sanitized = _sanitize_value_recursive(sv, patterns)
            if sanitized is not None:
                out[sks] = sanitized
        return out
    if isinstance(value, (list, tuple)):
        items: list[Any] = []
        for elem in value:
            if isinstance(elem, str) and _contains_forbidden_term(elem, patterns):
                continue
            sanitized = _sanitize_value_recursive(elem, patterns)
            if sanitized is not None:
                items.append(sanitized)
        return items
    return value


def _sanitize_edge(
    edge: Mapping[str, Any],
    patterns: Sequence[tuple[str, re.Pattern[str]]],
) -> dict[str, Any]:
    result = _sanitize_value_recursive(edge, patterns)
    return result if isinstance(result, dict) else {}


def sanitize_blind_observation(
    observation: SignalObservation,
    *,
    as_of_ts: int | None = None,
    anonymize_subject: bool = False,
    strip_texts: bool = False,
    forbidden_terms: Sequence[str] = DEFAULT_FORBIDDEN_TERMS,
) -> SignalObservation:
    """Return a strictly sanitized, blind ``SignalObservation`` with zero leakage."""
    patterns = _compile_forbidden_patterns(forbidden_terms)
    cutoff = int(as_of_ts) if as_of_ts is not None else None

    obs_id = observation.observation_id
    if _contains_forbidden_term(obs_id, patterns):
        obs_id = _alias_id("obs", obs_id)

    subj = observation.subject_id
    if anonymize_subject or _contains_forbidden_term(subj, patterns):
        subj = _alias_id("proto", subj)

    cohort = observation.cohort_id
    if _contains_forbidden_term(cohort, patterns):
        cohort = _alias_id("cohort", cohort)

    # Filter numeric features (drop leakage/forbidden feature keys)
    clean_num: dict[str, float] = {}
    for k, v in observation.numeric_features.items():
        if k.lower() in FORBIDDEN_LEAKAGE_KEYS or _contains_forbidden_term(k, patterns):
            continue
        clean_num[k] = v

    # Filter categorical features (drop leakage keys and values containing forbidden terms)
    clean_cat: dict[str, str] = {}
    for k, v in observation.categorical_features.items():
        if k.lower() in FORBIDDEN_LEAKAGE_KEYS or _contains_forbidden_term(k, patterns):
            continue
        if _contains_forbidden_term(v, patterns):
            continue
        clean_cat[k] = v

    # Filter sequence tokens strictly by cutoff timestamp and forbidden terms
    clean_tokens: list[str] = []
    clean_seq_ts: list[int] = []
    has_ts = len(observation.sequence_timestamps) == len(observation.sequence_tokens) and bool(
        observation.sequence_timestamps
    )
    for idx, tok in enumerate(observation.sequence_tokens):
        ts = observation.sequence_timestamps[idx] if has_ts else None
        if cutoff is not None and ts is not None and ts > cutoff:
            continue
        if _contains_forbidden_term(tok, patterns):
            continue
        clean_tokens.append(tok)
        if has_ts and ts is not None:
            clean_seq_ts.append(ts)

    # Filter graph edges strictly by cutoff and scrub leaky keys/terms
    clean_edges = [
        _sanitize_edge(e, patterns)
        for e in observation.graph_edges
        if _is_graph_edge_visible(e, cutoff)
    ]

    # Filter raw evidence texts
    if strip_texts:
        clean_texts: list[str] = []
    else:
        clean_texts = [
            t for t in observation.raw_evidence_texts if not _contains_forbidden_term(t, patterns)
        ]

    # Filter exact amounts (drop post-hoc / recovery keys)
    clean_amounts: dict[str, str] = {}
    for k, v in observation.exact_amounts.items():
        if k.lower() in FORBIDDEN_LEAKAGE_KEYS or _contains_forbidden_term(k, patterns):
            continue
        clean_amounts[k] = v

    # Gate publication_time against cutoff (never leak future publication timestamp)
    pub_t = observation.publication_time
    if cutoff is not None and pub_t is not None and pub_t > cutoff:
        pub_t = None

    event_t = observation.event_time
    if cutoff is not None and event_t is not None and event_t > cutoff:
        event_t = None

    return SignalObservation(
        observation_id=obs_id,
        subject_id=subj,
        chain_id=observation.chain_id,
        event_time=event_t,
        observation_time=min(observation.observation_time, cutoff) if cutoff is not None else observation.observation_time,
        publication_time=pub_t,
        envelope_ids=observation.envelope_ids,
        numeric_features=clean_num,
        categorical_features=clean_cat,
        sequence_tokens=tuple(clean_tokens),
        sequence_timestamps=tuple(clean_seq_ts) if has_ts else (),
        graph_edges=tuple(clean_edges),
        raw_evidence_texts=tuple(clean_texts),
        exact_amounts=clean_amounts,
        cohort_id=cohort,
        provenance_class=observation.provenance_class,
        blind_sanitized=True,
    )


def extract_signal_from_corpus_record(
    record_dict: Mapping[str, Any],
    *,
    as_of_ts: int,
    anonymize_protocol: bool = True,
    forbidden_terms: Sequence[str] = DEFAULT_FORBIDDEN_TERMS,
) -> SignalObservation:
    """Extract a strictly blind ``SignalObservation`` from a ``historical-incident/1`` record.

    Intentionally drops:
      - ``attack_vectors``, ``title``, ``evidence_gaps``, ``tier``, ``schema_version``
      - ``recovery_info`` / ``recovered_usd_exact`` (post-hoc outcome leakage)
      - ``confirmed_blockchain_evidence[*].note`` (retrospective prose)
      - ``revisions`` (post-hoc root-cause / recovery timeline)
      - ``primary_references`` that are retrospective or lack verifiable ``publication_time <= as_of_ts``
      - ``original_reported_claims`` lacking verifiable ``reported_at <= as_of_ts``
      - ``protocol`` / ``protocol_family`` names when ``anonymize_protocol=True``
    """
    cutoff = int(as_of_ts)
    patterns = _compile_forbidden_patterns(forbidden_terms)

    inc_id = str(record_dict.get("incident_id") or "unknown")
    obs_id = _alias_id("obs", inc_id) if anonymize_protocol else f"obs-{inc_id}"
    raw_proto = str(record_dict.get("protocol_family") or record_dict.get("protocol") or inc_id)
    subject_id = _alias_id("proto", raw_proto) if anonymize_protocol else raw_proto

    chain_name = str(record_dict.get("chain") or "ethereum").strip().lower()
    raw_chain_id = record_dict.get("chain_id")
    if isinstance(raw_chain_id, int) and not isinstance(raw_chain_id, bool) and raw_chain_id >= 0:
        chain_id = raw_chain_id
    else:
        chain_id = _CHAIN_NAME_TO_ID.get(chain_name, 0)

    chron = record_dict.get("event_chronology") or {}
    event_time = _parse_iso_ts_opt(chron.get("event_time"))
    obs_time = _parse_iso_ts_opt(chron.get("observation_time"))
    pub_time = _parse_iso_ts_opt(chron.get("earliest_verifiable_disclosure_time"))
    if pub_time is not None and pub_time > cutoff:
        pub_time = None

    # Never fabricate event_time; if observation_time is unavailable, use event_date floor
    # solely as the observation bucket bounded by cutoff.
    if obs_time is None:
        date_floor = _parse_date_floor_ts(chron.get("event_date"))
        obs_time = event_time if event_time is not None else (date_floor if date_floor is not None else cutoff)

    # Filter on-chain evidence pointers (drop retrospective prose `note` completely!)
    kind_counts: dict[str, int] = {}
    graph_edges: list[dict[str, Any]] = []
    seq_tokens: list[str] = []
    seq_ts: list[int] = []
    min_block: int | None = None

    for idx, ev in enumerate(record_dict.get("confirmed_blockchain_evidence") or ()):
        if not isinstance(ev, Mapping):
            continue
        ev_block = ev.get("block_number")
        ev_kind = str(ev.get("kind") or "onchain_pointer").strip().lower()
        if _contains_forbidden_term(ev_kind, patterns):
            continue
        kind_counts[ev_kind] = kind_counts.get(ev_kind, 0) + 1
        if isinstance(ev_block, int) and not isinstance(ev_block, bool):
            min_block = ev_block if min_block is None else min(min_block, ev_block)
        raw_val = str(ev.get("value") or "").strip().lower()
        target_id = _alias_id("ent", raw_val) if (anonymize_protocol and raw_val) else (raw_val or f"ent_{idx}")
        if event_time is None or event_time <= cutoff:
            edge_ts = event_time if event_time is not None else obs_time
            if edge_ts <= cutoff:
                graph_edges.append(
                    {
                        "source": subject_id,
                        "target": target_id,
                        "edge_type": f"linked_{ev_kind}",
                        "observed_at": edge_ts,
                        "verified_onchain": bool(ev.get("verified_onchain", False)),
                    }
                )
                seq_tokens.append(f"pointer:{ev_kind}")
                seq_ts.append(edge_ts)

    # Count ONLY strictly contemporaneous, non-retrospective references with publication_time <= cutoff
    visible_ref_count = 0
    for ref in record_dict.get("primary_references") or ():
        if not isinstance(ref, Mapping):
            continue
        if ref.get("is_retrospective") is True:
            continue
        ref_pub = _parse_iso_ts_opt(ref.get("publication_time"))
        if ref_pub is None or ref_pub > cutoff:
            continue
        visible_ref_count += 1

    # Exact amounts: NEVER leak recovery_info / recovered_usd_exact!
    exact_amounts: dict[str, str] = {}
    reconciled = record_dict.get("independently_reconciled_amounts") or {}
    rec_at = _parse_iso_ts_opt(reconciled.get("reconciled_at"))
    rec_loss = reconciled.get("confirmed_loss_usd_exact")
    if rec_loss is not None and rec_at is not None and rec_at <= cutoff:
        exact_amounts["confirmed_loss_usd_exact"] = validate_exact_decimal_str(
            rec_loss, "confirmed_loss_usd_exact"
        )

    visible_claim_count = 0
    for claim in record_dict.get("original_reported_claims") or ():
        if not isinstance(claim, Mapping):
            continue
        rep_at = _parse_iso_ts_opt(claim.get("reported_at"))
        if rep_at is None or rep_at > cutoff:
            continue
        visible_claim_count += 1
        amt = claim.get("amount_usd_exact")
        if amt is not None and "reported_gross_usd_exact" not in exact_amounts:
            exact_amounts["reported_gross_usd_exact"] = validate_exact_decimal_str(
                amt, "reported_gross_usd_exact"
            )

    numeric_features: dict[str, float] = {
        "onchain_pointer_count": float(sum(kind_counts.values())),
        "visible_reference_count": float(visible_ref_count),
        "visible_claim_count": float(visible_claim_count),
        "has_exact_event_time": 1.0 if event_time is not None else 0.0,
        "has_disclosure_time": 1.0 if pub_time is not None else 0.0,
        "has_verified_block": 1.0 if min_block is not None else 0.0,
    }
    if min_block is not None:
        numeric_features["first_block_number"] = float(min_block)
    for k, cnt in sorted(kind_counts.items()):
        numeric_features[f"pointer_count_{k}"] = float(cnt)

    cat_features: dict[str, str] = {"chain": chain_name}
    if not anonymize_protocol:
        cat_features["protocol_alias"] = subject_id

    raw_prov = str(record_dict.get("provenance") or "")
    prov_class = (
        "historical_verified_trace"
        if raw_prov == "historical_verified"
        else "historical_behavioral_reconstruction"
    )

    obs = SignalObservation(
        observation_id=obs_id,
        subject_id=subject_id,
        chain_id=chain_id,
        event_time=event_time if (event_time is not None and event_time <= cutoff) else None,
        observation_time=min(obs_time, cutoff),
        publication_time=pub_time,
        envelope_ids=(),
        numeric_features=numeric_features,
        categorical_features=cat_features,
        sequence_tokens=tuple(seq_tokens),
        sequence_timestamps=tuple(seq_ts),
        graph_edges=tuple(graph_edges),
        raw_evidence_texts=(),  # Zero retrospective prose leaked
        exact_amounts=exact_amounts,
        cohort_id=f"chain:{chain_name}",
        provenance_class=prov_class,
        blind_sanitized=True,
    )
    return sanitize_blind_observation(
        obs,
        as_of_ts=cutoff,
        anonymize_subject=anonymize_protocol,
        strip_texts=True,
        forbidden_terms=forbidden_terms,
    )


def extract_signal_from_watchdog_features(
    obs_dict: Mapping[str, Any],
    *,
    as_of_ts: int,
    anonymize_subject: bool = False,
    forbidden_terms: Sequence[str] = DEFAULT_FORBIDDEN_TERMS,
) -> SignalObservation:
    """Extract a blind ``SignalObservation`` from a Watchdog observation or flat feature dict.

    Accepts either an ``ObservationRecord``-shaped dict (with ``payload``) or a
    flat ``watchdog.scorer.feature_vector`` dict. Strips all verdicts, scores,
    labels, and attack-vector annotations.
    """
    cutoff = int(as_of_ts)
    patterns = _compile_forbidden_patterns(forbidden_terms)
    payload = dict(obs_dict.get("payload") or {}) if isinstance(obs_dict.get("payload"), Mapping) else dict(obs_dict)

    raw_obs_id = str(obs_dict.get("observation_id") or payload.get("tx_hash") or payload.get("contract_address") or "wd-obs")
    raw_subj = str(payload.get("contract_address") or payload.get("deployer") or obs_dict.get("subject_id") or raw_obs_id)
    chain_name = str(obs_dict.get("chain") or payload.get("chain") or "ethereum").strip().lower()
    raw_cid = payload.get("chain_id")
    if isinstance(raw_cid, int) and not isinstance(raw_cid, bool) and raw_cid >= 0:
        chain_id = raw_cid
    else:
        chain_id = _CHAIN_NAME_TO_ID.get(chain_name, 0)

    event_time = _parse_iso_ts_opt(payload.get("block_timestamp") or obs_dict.get("event_time"))
    obs_time = _parse_iso_ts_opt(obs_dict.get("observed_ts") or obs_dict.get("observed_at") or event_time)
    if obs_time is None:
        obs_time = event_time if event_time is not None else cutoff

    numeric_features: dict[str, float] = {}
    categorical_features: dict[str, str] = {"chain": chain_name}
    exact_amounts: dict[str, str] = {}

    # Flatten nested feature_vector if provided without mutating caller input
    source_map: dict[str, Any] = dict(payload)
    fv = payload.get("feature_vector")
    if isinstance(fv, Mapping):
        source_map.update(fv)

    for k, v in sorted(source_map.items()):
        kl = str(k).lower()
        if kl in FORBIDDEN_LEAKAGE_KEYS or _contains_forbidden_term(kl, patterns):
            continue
        if kl in _SAFE_AMOUNT_KEYS:
            if v is not None and not isinstance(v, (bool, float)):
                try:
                    exact_amounts[kl] = validate_exact_decimal_str(v, kl)
                except ValueError:
                    pass
            continue
        if kl in _SAFE_CATEGORICAL_KEYS and isinstance(v, str):
            if not _contains_forbidden_term(v, patterns):
                categorical_features[kl] = v
            continue
        if kl in {"block_timestamp", "observed_ts", "observed_at", "event_time", "chain_id"}:
            continue
        num = _safe_float(v)
        if num is not None:
            numeric_features[kl] = num

    graph_edges: list[dict[str, Any]] = []
    deployer = str(payload.get("deployer") or "").strip().lower()
    contract = str(payload.get("contract_address") or "").strip().lower()
    if deployer and contract and (event_time is None or event_time <= cutoff):
        src_node = _alias_id("addr", deployer) if anonymize_subject else deployer
        dst_node = _alias_id("proto", contract) if anonymize_subject else contract
        graph_edges.append(
            {
                "source": src_node,
                "target": dst_node,
                "edge_type": "deployed",
                "observed_at": min(event_time if event_time is not None else obs_time, cutoff),
            }
        )

    seq_tokens: list[str] = []
    seq_ts: list[int] = []
    if event_time is None or event_time <= cutoff:
        ts_val = min(event_time if event_time is not None else obs_time, cutoff)
        seq_tokens.append("deployment:observed")
        seq_ts.append(ts_val)

    raw_prov = str(obs_dict.get("provenance") or "")
    if raw_prov == "live_observed":
        prov_class = "live_mainnet_observed"
    elif raw_prov == "historical_verified":
        prov_class = "historical_verified_trace"
    elif raw_prov == "historical_reconstruction":
        prov_class = "historical_behavioral_reconstruction"
    else:
        prov_class = "controlled_synthetic_control"

    obs = SignalObservation(
        observation_id=raw_obs_id,
        subject_id=raw_subj,
        chain_id=chain_id,
        event_time=event_time if (event_time is not None and event_time <= cutoff) else None,
        observation_time=min(obs_time, cutoff),
        publication_time=None,
        envelope_ids=(str(obs_dict["envelope_id"]),) if obs_dict.get("envelope_id") else (),
        numeric_features=numeric_features,
        categorical_features=categorical_features,
        sequence_tokens=tuple(seq_tokens),
        sequence_timestamps=tuple(seq_ts),
        graph_edges=tuple(graph_edges),
        raw_evidence_texts=(),
        exact_amounts=exact_amounts,
        cohort_id=f"chain:{chain_name}",
        provenance_class=prov_class if prov_class in PROVENANCE_CLASSES else "controlled_synthetic_control",
        blind_sanitized=True,
    )
    return sanitize_blind_observation(
        obs,
        as_of_ts=cutoff,
        anonymize_subject=anonymize_subject,
        strip_texts=True,
        forbidden_terms=forbidden_terms,
    )


def _envelope_to_dict(env: Any) -> dict[str, Any]:
    if hasattr(env, "to_dict") and callable(env.to_dict):
        return dict(env.to_dict())
    if isinstance(env, Mapping):
        return dict(env)
    raise TypeError(f"Expected EvidenceEnvelope or Mapping, got {type(env).__name__}")


def _is_envelope_visible_at(env_dict: Mapping[str, Any], as_of_ts: int) -> bool:
    """Apply strict ADR-005 three-clock visibility to an ``EvidenceEnvelope`` dict."""
    if str(env_dict.get("verification_status", "")) == "superseded_reorg":
        return False
    obs_t = _parse_iso_ts_opt(env_dict.get("observation_time"))
    if obs_t is None or obs_t > as_of_ts:
        return False
    event_t = _parse_iso_ts_opt(env_dict.get("event_time"))
    if event_t is not None and event_t > as_of_ts:
        return False
    src_type = str(env_dict.get("source_type", "")).strip().lower()
    payload = env_dict.get("payload") or {}
    if src_type in _DISCLOSURE_SOURCE_TYPES:
        if isinstance(payload, Mapping) and payload.get("is_retrospective") is True:
            return False
        pub_t = _parse_iso_ts_opt(env_dict.get("publication_time"))
        if pub_t is None or pub_t > as_of_ts:
            return False
    else:
        pub_t = _parse_iso_ts_opt(env_dict.get("publication_time"))
        if pub_t is not None and pub_t > as_of_ts:
            return False
    return True


def extract_signal_from_envelopes(
    envelopes: Sequence[Any],
    *,
    subject_id: str,
    chain_id: int,
    as_of_ts: int,
    observation_id: str | None = None,
    anonymize_subject: bool = False,
    provenance_class: str = "live_mainnet_observed",
    forbidden_terms: Sequence[str] = DEFAULT_FORBIDDEN_TERMS,
) -> SignalObservation:
    """Build a blind, cutoff-gated ``SignalObservation`` from ``EvidenceEnvelope`` items."""
    cutoff = int(as_of_ts)
    patterns = _compile_forbidden_patterns(forbidden_terms)

    visible_envs: list[dict[str, Any]] = []
    for raw in envelopes:
        ed = _envelope_to_dict(raw)
        if _is_envelope_visible_at(ed, cutoff):
            visible_envs.append(ed)

    # Sort deterministically by observation_time, evidence_id
    visible_envs.sort(key=lambda d: (_parse_iso_ts_opt(d.get("observation_time")) or 0, str(d["evidence_id"])))

    env_ids: list[str] = []
    src_counts: dict[str, int] = {}
    seq_tokens: list[str] = []
    seq_ts: list[int] = []
    graph_edges: list[dict[str, Any]] = []
    exact_amounts: dict[str, str] = {}
    event_times: list[int] = []
    obs_times: list[int] = []
    pub_times: list[int] = []
    tx_count_sum = 0.0
    code_size_sum = 0.0

    subj = _alias_id("proto", subject_id) if anonymize_subject else subject_id

    for ed in visible_envs:
        eid = str(ed["evidence_id"])
        env_ids.append(eid)
        st = str(ed.get("source_type") or "unknown").strip().lower()
        src_counts[st] = src_counts.get(st, 0) + 1
        ot_parsed = _parse_iso_ts_opt(ed.get("observation_time"))
        if ot_parsed is None:
            continue
        ot = ot_parsed
        obs_times.append(ot)
        et = _parse_iso_ts_opt(ed.get("event_time"))
        if et is not None:
            event_times.append(et)
        pt = _parse_iso_ts_opt(ed.get("publication_time"))
        if pt is not None:
            pub_times.append(pt)

        token_ts = et if et is not None else ot
        seq_tokens.append(f"env:{st}")
        seq_ts.append(token_ts)

        payload = ed.get("payload") if isinstance(ed.get("payload"), Mapping) else {}
        if isinstance(payload.get("tx_count"), (int, float)) and not isinstance(payload.get("tx_count"), bool):
            tx_count_sum += float(payload["tx_count"])
        if isinstance(payload.get("code_size"), (int, float)) and not isinstance(payload.get("code_size"), bool):
            code_size_sum += float(payload["code_size"])

        deployer = str(payload.get("deployer") or "").strip().lower()
        contract = str(payload.get("contract_address") or "").strip().lower()
        if deployer and contract:
            src_node = _alias_id("addr", deployer) if anonymize_subject else deployer
            dst_node = _alias_id("proto", contract) if anonymize_subject else contract
            graph_edges.append(
                {
                    "source": src_node,
                    "target": dst_node,
                    "edge_type": "deployed",
                    "observed_at": token_ts,
                }
            )

        for ak in _SAFE_AMOUNT_KEYS:
            val = payload.get(ak)
            if val is not None and not isinstance(val, (bool, float)) and ak not in exact_amounts:
                try:
                    exact_amounts[ak] = validate_exact_decimal_str(val, ak)
                except ValueError:
                    pass

    numeric_features: dict[str, float] = {
        "visible_envelope_count": float(len(visible_envs)),
        "tx_count_sum": round(tx_count_sum, 6),
        "code_size_sum": round(code_size_sum, 6),
    }
    for st, cnt in sorted(src_counts.items()):
        if not _contains_forbidden_term(st, patterns):
            numeric_features[f"source_count_{st}"] = float(cnt)

    obs_id = observation_id or f"obs-env-{sha256_canonical({'s': subj, 'c': chain_id, 't': cutoff, 'e': env_ids})[:12]}"
    obs = SignalObservation(
        observation_id=obs_id,
        subject_id=subj,
        chain_id=chain_id,
        event_time=min(event_times) if event_times else None,
        observation_time=max(obs_times) if obs_times else cutoff,
        publication_time=min(pub_times) if pub_times else None,
        envelope_ids=tuple(env_ids),
        numeric_features=numeric_features,
        categorical_features={"chain_id": str(chain_id)},
        sequence_tokens=tuple(seq_tokens),
        sequence_timestamps=tuple(seq_ts),
        graph_edges=tuple(graph_edges),
        raw_evidence_texts=(),
        exact_amounts=exact_amounts,
        cohort_id=f"chain_id:{chain_id}",
        provenance_class=provenance_class if provenance_class in PROVENANCE_CLASSES else "controlled_synthetic_control",
        blind_sanitized=True,
    )
    return sanitize_blind_observation(
        obs,
        as_of_ts=cutoff,
        anonymize_subject=anonymize_subject,
        strip_texts=True,
        forbidden_terms=forbidden_terms,
    )


def assert_blind_observation_clean(
    observation: SignalObservation,
    forbidden_terms: Sequence[str] = DEFAULT_FORBIDDEN_TERMS,
    *,
    forbidden_keys: Sequence[str] = (),
) -> None:
    """Audit *observation* and raise ``ValueError`` if ANY leakage key or term is present."""
    if not observation.blind_sanitized:
        raise ValueError(f"Observation {observation.observation_id!r} is not marked blind_sanitized=True")

    bad_keys = set(FORBIDDEN_LEAKAGE_KEYS) | {str(k).strip().lower() for k in forbidden_keys if str(k).strip()}
    patterns = _compile_forbidden_patterns(forbidden_terms)
    violations: list[str] = []

    def _walk(node: Any, path: str, key_name: str = "") -> None:
        if isinstance(node, Mapping):
            for k, v in node.items():
                ks = str(k)
                kl = ks.lower()
                child_path = f"{path}.{ks}" if path else ks
                if kl in bad_keys:
                    violations.append(f"forbidden_key:{child_path}")
                for term in _contains_forbidden_term(ks, patterns):
                    violations.append(f"forbidden_key_term:{child_path}={term!r}")
                _walk(v, child_path, kl)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]", key_name)
        elif isinstance(node, str):
            if key_name in _EXEMPT_VALUE_KEYS:
                return
            for term in _contains_forbidden_term(node, patterns):
                violations.append(f"forbidden_value_term:{path}={term!r}")

    _walk(observation.to_dict(), "observation")
    if violations:
        sample = "; ".join(violations[:12])
        raise ValueError(
            f"Blind observation leakage audit failed ({len(violations)} violation(s)): {sample}"
        )
