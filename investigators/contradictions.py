"""Exact-Decimal contradiction detection and deterministic resolution.

Zero floating-point arithmetic anywhere in financial reconciliation. Handles all
four required contradiction categories:
  1. ``conflicting_financial_claims``
  2. ``valuation_timestamp_mismatch``
  3. ``gross_vs_net_loss``
  4. ``recovery_discrepancy``
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from typing import Any, Mapping, Sequence

from investigators.base import ContradictionResolution
from observatory.incident_model import EvidenceItem, IncidentRecord, ts_from_iso_utc

_VALUATION_KEYWORDS = (
    "exploit-time",
    "exploit time",
    "disclosure-time",
    "disclosure time",
    "later-date",
    "later date",
    "spot price",
    "valuation date",
    "price at",
    "revalued",
    "mark-to-market",
    "at incident time",
    "at reporting time",
)

_PLEDGED_OR_UNVERIFIED_RECOVERY_KEYWORDS = (
    "pledged",
    "promised",
    "reported seized",
    "allegedly returned",
    "offered",
    "negotiating",
    "unverified",
    "bounty offer",
)


def _dec_opt(value: Any) -> Decimal | None:
    if value is None or isinstance(value, (bool, float)):
        return None
    try:
        text = str(value).strip().replace(",", "").lstrip("$")
        if not text:
            return None
        d = Decimal(text)
        return d if d.is_finite() else None
    except InvalidOperation:
        return None


def _fmt_usd(val: Decimal) -> str:
    return f"{val.quantize(Decimal('0.01')):.2f}"


def _parse_iso_ts_opt(value: Any) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return ts_from_iso_utc(value.strip())
    except Exception:
        return None


def _is_reconciled(incident: IncidentRecord, raw_corpus_record: Mapping[str, Any] | None) -> bool:
    if raw_corpus_record is not None:
        rec_amt = (raw_corpus_record.get("independently_reconciled_amounts") or {}).get(
            "confirmed_loss_usd_exact"
        )
        return rec_amt is not None
    conv = incident.financial_impact.accounting_conventions or {}
    if "independent_reconciliation_complete" in conv:
        return bool(conv["independent_reconciliation_complete"])
    return not any(
        "independent_onchain_reconciliation_pending" in note
        for note in incident.financial_impact.uncertainty_notes
    )


def resolve_contradictions(
    incident: IncidentRecord,
    *,
    visible_evidence: Sequence[EvidenceItem] | None = None,
    raw_corpus_record: Mapping[str, Any] | None = None,
    tolerance_pct: str = "0",
) -> tuple[ContradictionResolution, ...]:
    """Deterministically detect and resolve contradictions using exact Decimal math."""
    ev_list = list(visible_evidence if visible_evidence is not None else incident.evidence)
    tol = _dec_opt(tolerance_pct)
    if tol is None:
        tol = Decimal("0")

    resolutions: list[ContradictionResolution] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(
        category: str,
        dedup_key: str,
        summary: str,
        winning_basis: str,
        delta: Decimal | None,
        refs: Sequence[str],
        status: str,
    ) -> None:
        key = (category, dedup_key)
        if key in seen_keys:
            return
        seen_keys.add(key)
        resolutions.append(
            ContradictionResolution(
                contradiction_id=f"ctr-{len(resolutions) + 1:03d}",
                category=category,
                summary=summary,
                winning_basis=winning_basis,
                delta_usd_exact=_fmt_usd(delta) if delta is not None else None,
                evidence_refs=tuple(str(r) for r in refs if str(r).strip()),
                status=status,
            )
        )

    reconciled = _is_reconciled(incident, raw_corpus_record)
    confirmed_loss = _dec_opt(incident.financial_impact.confirmed_loss_usd_exact) or Decimal("0")
    recovered = _dec_opt(incident.financial_impact.recovered_usd_exact) or Decimal("0")
    net_loss = _dec_opt(incident.financial_impact.net_loss_usd_exact) or Decimal("0")
    expected_net = confirmed_loss - recovered

    primary_refs = [ev.evidence_id for ev in ev_list if ev.fact_type in {"on_chain_fact", "static_observation"}]
    onchain_recovery_evs = [
        ev
        for ev in ev_list
        if ev.fact_type == "on_chain_fact"
        and ev.kind in {"recovery_event", "whitehat_return", "funds_recovered"}
    ]
    external_claims = [ev for ev in ev_list if ev.fact_type == "external_claim"]

    def _exceeds_tol(claimed: Decimal, auth: Decimal) -> tuple[bool, Decimal]:
        diff = claimed - auth
        if auth == 0:
            return abs(diff) > Decimal("0.01"), diff
        rel = (abs(diff) / abs(auth)) * Decimal("100")
        return rel > tol, diff

    # --- Collect external reported loss claims (from evidence + optional raw corpus record) ---
    reported_loss_entries: list[dict[str, Any]] = []
    for ev in external_claims:
        data = ev.data or {}
        amt = _dec_opt(data.get("claimed_loss_usd_exact"))
        basis = str(data.get("loss_basis") or data.get("valuation_basis") or data.get("basis") or "").strip().lower()
        val_ts = (
            _parse_iso_ts_opt(data.get("valuation_time"))
            or _parse_iso_ts_opt(data.get("reported_at"))
            or ev.observed_at_ts
        )
        val_label = str(data.get("valuation_label") or "").strip().lower()
        if amt is not None:
            reported_loss_entries.append(
                {
                    "id": ev.evidence_id,
                    "source": ev.source,
                    "amount": amt,
                    "basis": basis,
                    "val_ts": val_ts,
                    "val_label": val_label,
                    "summary": ev.summary,
                    "data": data,
                }
            )

    if raw_corpus_record is not None:
        for idx, cl in enumerate(raw_corpus_record.get("original_reported_claims") or (), start=1):
            amt = _dec_opt(cl.get("amount_usd_exact"))
            if amt is None:
                continue
            ref_id = str(cl.get("source_ref") or f"claim-{idx}")
            ev_id = f"{incident.incident_id}-{ref_id}"
            reported_loss_entries.append(
                {
                    "id": ev_id,
                    "source": ref_id,
                    "amount": amt,
                    "basis": str(cl.get("basis") or "").strip().lower(),
                    "val_ts": _parse_iso_ts_opt(cl.get("reported_at")),
                    "val_label": str(cl.get("uncertainty_note") or "").lower(),
                    "summary": str(cl.get("uncertainty_note") or ""),
                    "data": dict(cl),
                }
            )

    # --- Category 3: gross_vs_net_loss ---
    if confirmed_loss > 0 and recovered > 0:
        if abs(net_loss - expected_net) > Decimal("0.01"):
            _add(
                "gross_vs_net_loss",
                "record-conservation",
                (
                    f"Recorded net_loss_usd_exact (${_fmt_usd(net_loss)}) does not equal "
                    f"gross (${_fmt_usd(confirmed_loss)}) minus recovered (${_fmt_usd(recovered)}) "
                    f"= ${_fmt_usd(expected_net)}."
                ),
                "unresolved_arithmetic_mismatch",
                net_loss - expected_net,
                primary_refs or [ev.evidence_id for ev in ev_list[:1]],
                "unresolved",
            )
        for entry in reported_loss_entries:
            amt = entry["amount"]
            explicit_net = "net" in entry["basis"] or "net" in entry["summary"].lower()
            matches_net = abs(amt - expected_net) <= Decimal("0.01")
            matches_gross = abs(amt - confirmed_loss) <= Decimal("0.01")
            if matches_net and not matches_gross:
                refs = list(dict.fromkeys([entry["id"], *primary_refs[:2]]))
                _add(
                    "gross_vs_net_loss",
                    entry["id"],
                    (
                        f"Claim {entry['id']} reports net loss (${_fmt_usd(amt)}) vs gross drained "
                        f"(${_fmt_usd(confirmed_loss)}) less verified recovery (${_fmt_usd(recovered)}) "
                        f"= net (${_fmt_usd(expected_net)})."
                    ),
                    "exact_decimal_gross_minus_recovery",
                    confirmed_loss - amt,
                    refs,
                    "resolved",
                )
            elif explicit_net and matches_gross:
                refs = list(dict.fromkeys([entry["id"], *primary_refs[:2]]))
                _add(
                    "gross_vs_net_loss",
                    entry["id"],
                    (
                        f"Claim {entry['id']} labels gross amount (${_fmt_usd(amt)}) as net; "
                        f"subtracting verified recovery (${_fmt_usd(recovered)}) yields net loss "
                        f"(${_fmt_usd(expected_net)})."
                    ),
                    "exact_decimal_gross_minus_recovery",
                    recovered,
                    refs,
                    "resolved",
                )

    # Also detect gross_vs_net_loss across two external claims even if confirmed_loss == 0
    if len(reported_loss_entries) >= 2 and recovered > 0:
        for i in range(len(reported_loss_entries)):
            for j in range(i + 1, len(reported_loss_entries)):
                a, b = reported_loss_entries[i], reported_loss_entries[j]
                high, low = (a, b) if a["amount"] >= b["amount"] else (b, a)
                if abs((high["amount"] - low["amount"]) - recovered) <= Decimal("0.01") and high["amount"] != low["amount"]:
                    refs = list(dict.fromkeys([high["id"], low["id"], *primary_refs[:1]]))
                    _add(
                        "gross_vs_net_loss",
                        f"{high['id']}:{low['id']}",
                        (
                            f"Apparent discrepancy between {high['id']} (${_fmt_usd(high['amount'])}, gross) "
                            f"and {low['id']} (${_fmt_usd(low['amount'])}, net) is reconciled exactly by "
                            f"recovery (${_fmt_usd(recovered)})."
                        ),
                        "exact_decimal_gross_minus_recovery",
                        recovered,
                        refs,
                        "resolved",
                    )

    # --- Category 2: valuation_timestamp_mismatch ---
    incident_ts = incident.first_observed_ts
    for entry in reported_loss_entries:
        val_ts = entry["val_ts"]
        data = entry["data"]
        basis_text = " ".join(
            [
                entry["basis"],
                entry["val_label"],
                entry["summary"].lower(),
                str(data.get("valuation_stage") or "").lower(),
            ]
        )
        has_valuation_tag = any(kw in basis_text for kw in _VALUATION_KEYWORDS) or (
            data.get("valuation_time") is not None
        )
        diff_from_event_sec = (val_ts - incident_ts) if val_ts is not None else None
        is_delayed = diff_from_event_sec is not None and abs(diff_from_event_sec) >= 86400
        if has_valuation_tag or (is_delayed and abs(entry["amount"] - confirmed_loss) > Decimal("0.01")):
            if val_ts is None:
                stage = "unverified_valuation_timestamp"
                status = "unresolved"
                basis = "missing_valuation_timestamp"
            else:
                if abs(diff_from_event_sec or 0) < 3600:
                    stage = "exploit_time_valuation"
                elif abs(diff_from_event_sec or 0) <= 7 * 86400:
                    stage = "disclosure_time_valuation"
                else:
                    stage = "later_date_valuation"
                status = "resolved"
                basis = f"explicit_valuation_timestamp:{stage}"
            delta_amt = (entry["amount"] - confirmed_loss) if reconciled else None
            refs = list(dict.fromkeys([entry["id"], *primary_refs[:1]]))
            ts_note = (
                f"delta={diff_from_event_sec}s from event_ts={incident_ts}"
                if diff_from_event_sec is not None
                else "valuation_timestamp=missing"
            )
            _add(
                "valuation_timestamp_mismatch",
                entry["id"],
                (
                    f"Claim {entry['id']} (${_fmt_usd(entry['amount'])}) reflects {stage} ({ts_note}) "
                    f"distinct from exploit-time baseline."
                ),
                basis,
                delta_amt,
                refs,
                status,
            )

    # Also detect pairwise valuation timestamp mismatch between two external claims
    if len(reported_loss_entries) >= 2:
        for i in range(len(reported_loss_entries)):
            for j in range(i + 1, len(reported_loss_entries)):
                a, b = reported_loss_entries[i], reported_loss_entries[j]
                if (
                    a["val_ts"] is not None
                    and b["val_ts"] is not None
                    and abs(a["val_ts"] - b["val_ts"]) >= 86400
                    and abs(a["amount"] - b["amount"]) > Decimal("0.01")
                ):
                    earlier, later = (a, b) if a["val_ts"] <= b["val_ts"] else (b, a)
                    _add(
                        "valuation_timestamp_mismatch",
                        f"pair:{earlier['id']}:{later['id']}",
                        (
                            f"Claims {earlier['id']} (${_fmt_usd(earlier['amount'])}) and "
                            f"{later['id']} (${_fmt_usd(later['amount'])}) use different valuation "
                            f"timestamps (delta={later['val_ts'] - earlier['val_ts']}s)."
                        ),
                        "exploit_time_vs_later_date_valuation",
                        later["amount"] - earlier["amount"],
                        [earlier["id"], later["id"]],
                        "resolved",
                    )

    # --- Category 1: conflicting_financial_claims ---
    gross_net_ids = {r.contradiction_id for r in resolutions if r.category == "gross_vs_net_loss"}
    explained_as_net_ev_ids: set[str] = set()
    for r in resolutions:
        if r.category == "gross_vs_net_loss" and r.status == "resolved":
            explained_as_net_ev_ids.update(r.evidence_refs)

    for entry in reported_loss_entries:
        if not reconciled:
            # Flag unresolved if multiple claims conflict OR reconciliation is explicitly pending
            if len(reported_loss_entries) >= 2:
                continue  # handled pairwise below
            _add(
                "conflicting_financial_claims",
                f"unreconciled:{entry['id']}",
                (
                    f"Reported loss claim {entry['id']} (${_fmt_usd(entry['amount'])}) cannot be "
                    "promoted to confirmed loss because independent on-chain reconciliation is pending."
                ),
                "pending_independent_onchain_reconciliation",
                entry["amount"],
                [entry["id"]],
                "unresolved",
            )
            continue

        # Reconciled incident: skip claims already cleanly explained as net = gross - recovery
        if entry["id"] in explained_as_net_ev_ids and abs(entry["amount"] - expected_net) <= Decimal("0.01"):
            continue
        exceeds, diff = _exceeds_tol(entry["amount"], confirmed_loss)
        if exceeds:
            refs = list(dict.fromkeys([entry["id"], *primary_refs[:2]]))
            _add(
                "conflicting_financial_claims",
                entry["id"],
                (
                    f"External claim {entry['id']} (${_fmt_usd(entry['amount'])}) conflicts with "
                    f"deterministic on-chain accounting (${_fmt_usd(confirmed_loss)}); "
                    f"delta=${_fmt_usd(diff)}."
                ),
                "deterministic_onchain_accounting",
                diff,
                refs,
                "resolved",
            )

    # Pairwise conflict when independent reconciliation is pending
    if not reconciled and len(reported_loss_entries) >= 2:
        for i in range(len(reported_loss_entries)):
            for j in range(i + 1, len(reported_loss_entries)):
                a, b = reported_loss_entries[i], reported_loss_entries[j]
                if abs(a["amount"] - b["amount"]) > Decimal("0.01"):
                    _add(
                        "conflicting_financial_claims",
                        f"pair:{a['id']}:{b['id']}",
                        (
                            f"External claims {a['id']} (${_fmt_usd(a['amount'])}) and "
                            f"{b['id']} (${_fmt_usd(b['amount'])}) conflict while independent "
                            "on-chain reconciliation is pending."
                        ),
                        "pending_independent_onchain_reconciliation",
                        a["amount"] - b["amount"],
                        [a["id"], b["id"]],
                        "unresolved",
                    )

    # Also detect conservation_ok == False as unresolved financial conflict
    if incident.financial_impact.conservation_ok is False:
        _add(
            "conflicting_financial_claims",
            "conservation_failed",
            "Dual-accounting conservation check failed (conservation_ok=False).",
            "unresolved_conservation_failure",
            None,
            primary_refs,
            "unresolved",
        )

    # --- Category 4: recovery_discrepancy ---
    # Compute verified on-chain recovery sum if structured amounts are present
    onchain_rec_amounts: list[Decimal] = []
    for ev in onchain_recovery_evs:
        val = _dec_opt(
            (ev.data or {}).get("verified_recovered_usd_exact")
            or (ev.data or {}).get("claimed_recovered_usd_exact")
            or (ev.data or {}).get("amount_usd_exact")
        )
        if val is not None:
            onchain_rec_amounts.append(val)
    verified_onchain_recovery: Decimal | None = (
        sum(onchain_rec_amounts, Decimal("0")) if onchain_rec_amounts else (recovered if onchain_recovery_evs else None)
    )

    for ev in external_claims:
        data = ev.data or {}
        claimed_rec = _dec_opt(data.get("claimed_recovered_usd_exact"))
        is_pledged = any(kw in ev.summary.lower() for kw in _PLEDGED_OR_UNVERIFIED_RECOVERY_KEYWORDS) or bool(
            data.get("pledged") or data.get("unverified")
        )
        if claimed_rec is None and not (ev.kind == "recovery_event" and is_pledged):
            continue
        baseline_rec = verified_onchain_recovery if verified_onchain_recovery is not None else Decimal("0")
        if claimed_rec is not None:
            exceeds, diff = _exceeds_tol(claimed_rec, baseline_rec)
            if exceeds or (verified_onchain_recovery is None and claimed_rec > 0) or is_pledged:
                refs = list(dict.fromkeys([ev.evidence_id, *[r.evidence_id for r in onchain_recovery_evs]]))
                if verified_onchain_recovery is not None and not is_pledged:
                    status = "resolved"
                    basis = "verified_onchain_recovery_events"
                    delta_val = claimed_rec - verified_onchain_recovery
                else:
                    status = "unresolved"
                    basis = "unverified_or_pledged_recovery_claim"
                    delta_val = claimed_rec - baseline_rec
                _add(
                    "recovery_discrepancy",
                    ev.evidence_id,
                    (
                        f"Reported/pledged recovery claim {ev.evidence_id} (${_fmt_usd(claimed_rec)}) "
                        f"differs from verified on-chain recovery (${_fmt_usd(baseline_rec)})."
                    ),
                    basis,
                    delta_val,
                    refs,
                    status,
                )
        elif is_pledged:
            _add(
                "recovery_discrepancy",
                ev.evidence_id,
                f"Recovery claim {ev.evidence_id} is pledged/unverified without confirmed on-chain return.",
                "unverified_or_pledged_recovery_claim",
                None,
                [ev.evidence_id],
                "unresolved",
            )

    # Corpus-level recovery gap check
    if raw_corpus_record is not None:
        rec_info = raw_corpus_record.get("recovery_info") or {}
        gaps = set(raw_corpus_record.get("evidence_gaps") or ())
        corpus_rec = _dec_opt(rec_info.get("recovered_usd_exact"))
        if corpus_rec is not None and corpus_rec > 0 and not onchain_recovery_evs:
            _add(
                "recovery_discrepancy",
                "corpus-recovery-unpinned",
                (
                    f"Corpus record reports recovery of ${_fmt_usd(corpus_rec)} without a pinned "
                    "on_chain_fact recovery_event item."
                ),
                "unverified_or_pledged_recovery_claim",
                corpus_rec,
                [ev.evidence_id for ev in ev_list[:1]],
                "unresolved",
            )
        elif "recovery_amount_unverified" in gaps or "recovery_status_unverified" in gaps:
            _add(
                "recovery_discrepancy",
                "corpus-recovery-gap",
                "Recovery status/amount is explicitly unverified in corpus record.",
                "recovery_amount_unverified",
                None,
                [ev.evidence_id for ev in ev_list[:1]],
                "unresolved",
            )

    return tuple(resolutions)
