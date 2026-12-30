"""Property-based anti-leakage & independent reconstruction tests for Time Machine."""

from __future__ import annotations

import json
import random
import unittest

from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    CoverageSummary,
    EvidenceItem,
    FinancialImpact,
    append_revision,
    build_incident_record,
    iso_utc_from_ts,
    ts_from_iso_utc,
)
from observatory.taxonomy import normalize_signals
from observatory.time_machine import (
    DIFF_SCHEMA_VERSION,
    TIME_MACHINE_SCHEMA_VERSION,
    compare_snapshots,
    extract_item_timestamps,
    generate_interval_snapshots,
    is_evidence_visible_at,
    replay_at,
)


class TimeMachineTests(unittest.TestCase):
    def test_three_timestamp_visibility_rules(self) -> None:
        t0 = ts_from_iso_utc("2026-06-01T00:00:00Z")
        t1 = t0 + 3600
        t2 = t0 + 7200

        ev_onchain = EvidenceItem(
            evidence_id="ev-oc",
            kind="on_chain_tx",
            fact_type="on_chain_fact",
            source="https://etherscan.io/tx/0x1",
            observed_at=iso_utc_from_ts(t1),
            summary="On-chain fact observed at t1",
            data={"event_time": t0, "observation_time": t1, "publication_time": None},
        )
        self.assertFalse(is_evidence_visible_at(ev_onchain, t0))
        self.assertTrue(is_evidence_visible_at(ev_onchain, t1))
        self.assertIsNone(extract_item_timestamps(ev_onchain)["publication_time"])

        # Retrospective article MUST be withheld even when publication_time <= cutoff
        ev_retro = EvidenceItem(
            evidence_id="ev-retro",
            kind="postmortem",
            fact_type="external_claim",
            source="https://example.org/postmortem",
            observed_at=iso_utc_from_ts(t0),
            summary="Retrospective summary",
            data={"event_time": t0, "observation_time": t0, "publication_time": t0, "is_retrospective": True},
        )
        self.assertFalse(is_evidence_visible_at(ev_retro, t2))

        # External disclosure without verified publication_time MUST be withheld
        ev_no_pub = EvidenceItem(
            evidence_id="ev-nopub",
            kind="external_disclosure",
            fact_type="external_claim",
            source="https://example.org/nopub",
            observed_at=iso_utc_from_ts(t0),
            summary="No publication timestamp",
            data={"event_time": t0, "observation_time": t0, "publication_time": None, "is_retrospective": False},
        )
        self.assertFalse(is_evidence_visible_at(ev_no_pub, t2))

        # Contemporaneous disclosure visible ONLY once publication_time <= T and observation_time <= T
        ev_contemp = EvidenceItem(
            evidence_id="ev-contemp",
            kind="external_disclosure",
            fact_type="external_claim",
            source="https://example.org/alert",
            observed_at=iso_utc_from_ts(t2),
            summary="Contemporaneous alert",
            data={"event_time": t0, "observation_time": t2, "publication_time": t1, "is_retrospective": False},
        )
        self.assertFalse(is_evidence_visible_at(ev_contemp, t1))
        self.assertTrue(is_evidence_visible_at(ev_contemp, t2))

    def test_property_based_anti_leakage_60_randomized_trials(self) -> None:
        rng = random.Random(20261229)
        corpus = build_seed_corpus()

        for trial in range(60):
            base = rng.choice(corpus)
            max_ts = max(
                [base.first_observed_ts]
                + [r.timestamp_ts for r in base.revisions]
                + [e.observed_at_ts for e in base.evidence]
            )
            cutoff = rng.randint(base.first_observed_ts, max_ts)
            baseline_snap = replay_at(base, cutoff)
            self.assertEqual(baseline_snap.schema_version, TIME_MACHINE_SCHEMA_VERSION)

            secret = f"SECRET_LEAK_TOKEN_TRIAL_{trial}"
            future_ts = max(cutoff, max_ts) + rng.randint(60, 86400 * 30)

            injected_ev = (
                EvidenceItem(
                    evidence_id=f"{base.incident_id}-fut-oc-{trial}",
                    kind="on_chain_tx",
                    fact_type="on_chain_fact",
                    source=f"https://etherscan.io/tx/0x{trial:064x}",
                    observed_at=iso_utc_from_ts(future_ts),
                    summary=f"{secret}_ONCHAIN",
                    data={"event_time": future_ts, "observation_time": future_ts, "publication_time": None},
                ),
                EvidenceItem(
                    evidence_id=f"{base.incident_id}-retro-{trial}",
                    kind="postmortem",
                    fact_type="external_claim",
                    source=f"https://retro.example/{trial}",
                    observed_at=iso_utc_from_ts(cutoff),
                    summary=f"{secret}_RETRO",
                    data={"event_time": base.first_observed_ts, "observation_time": cutoff, "publication_time": cutoff, "is_retrospective": True},
                ),
                EvidenceItem(
                    evidence_id=f"{base.incident_id}-nopub-{trial}",
                    kind="external_claim",
                    fact_type="external_claim",
                    source=f"https://nopub.example/{trial}",
                    observed_at=iso_utc_from_ts(cutoff),
                    summary=f"{secret}_NOPUB",
                    data={"publication_time": None, "is_retrospective": False, "claimed_loss_usd_exact": "77777777.00"},
                ),
                EvidenceItem(
                    evidence_id=f"{base.incident_id}-futpub-{trial}",
                    kind="external_disclosure",
                    fact_type="external_claim",
                    source=f"https://futpub.example/{trial}",
                    observed_at=iso_utc_from_ts(cutoff),
                    summary=f"{secret}_FUTPUB",
                    data={"publication_time": cutoff + 1, "observation_time": cutoff, "is_retrospective": False},
                ),
            )
            polluted = append_revision(
                base,
                actor="future-injector",
                reason=f"{secret}_REVISION",
                timestamp=iso_utc_from_ts(future_ts),
                status="resolved",
                financial_impact=FinancialImpact(confirmed_loss_usd_exact="999999999.00", recovered_usd_exact="555.00"),
                new_evidence=injected_ev,
            )

            test_snap = replay_at(polluted, cutoff)
            self.assertEqual(test_snap.snapshot_sha256, baseline_snap.snapshot_sha256, f"Hash drifted on trial {trial}")
            self.assertEqual(test_snap.to_dict(), baseline_snap.to_dict())
            serialized = json.dumps(test_snap.to_dict())
            self.assertNotIn(secret, serialized)

    def test_independent_reconstruction_produces_identical_sha256(self) -> None:
        t0 = ts_from_iso_utc("2026-07-01T00:00:00Z")
        t1 = t0 + 3600
        t2 = t0 + 7200

        ev_early = EvidenceItem(
            evidence_id="ev-early",
            kind="on_chain_tx",
            fact_type="on_chain_fact",
            source="https://etherscan.io/tx/0xabc",
            observed_at=iso_utc_from_ts(t0),
            summary="Early confirmed outflow",
            data={"event_time": t0, "observation_time": t0, "publication_time": None},
        )
        ev_retro = EvidenceItem(
            evidence_id="ev-retro-hidden",
            kind="postmortem",
            fact_type="external_claim",
            source="https://retro.example/postmortem",
            observed_at=iso_utc_from_ts(t0),
            summary="Should never be visible at t0",
            data={"publication_time": None, "is_retrospective": True},
        )
        ev_late = EvidenceItem(
            evidence_id="ev-late",
            kind="recovery_event",
            fact_type="on_chain_fact",
            source="https://etherscan.io/tx/0xdef",
            observed_at=iso_utc_from_ts(t2),
            summary="Recovery at t2",
            data={"event_time": t2, "observation_time": t2, "claimed_recovered_usd_exact": "400.00"},
        )

        # Independently constructed truncated incident with ONLY ev_early
        truncated = build_incident_record(
            incident_id="indep-001",
            title="Independent Reconstruction Test",
            protocol="ProtoX",
            chain="ethereum",
            status="investigating",
            first_observed_at=iso_utc_from_ts(t0),
            coverage=CoverageSummary(status="partial", blocks_attempted=5, blocks_observed=4, blocks_failed=1),
            attack_vectors=normalize_signals(["flash_loan_voting"]),
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="1000.00", recovered_usd_exact="0.00"),
            evidence=(ev_early,),
        )
        full = build_incident_record(
            incident_id="indep-001",
            title="Independent Reconstruction Test",
            protocol="ProtoX",
            chain="ethereum",
            status="investigating",
            first_observed_at=iso_utc_from_ts(t0),
            coverage=CoverageSummary(status="partial", blocks_attempted=5, blocks_observed=4, blocks_failed=1),
            attack_vectors=normalize_signals(["flash_loan_voting"]),
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="1000.00", recovered_usd_exact="0.00"),
            evidence=(ev_early, ev_retro),
        )
        full = append_revision(
            full,
            actor="analyst",
            reason="Late claim and recovery",
            timestamp=iso_utc_from_ts(t2),
            status="mitigated",
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="1000.00", recovered_usd_exact="400.00"),
            new_evidence=(ev_late,),
        )

        snap_trunc = replay_at(truncated, t1)
        snap_full = replay_at(full, t1)
        self.assertEqual(snap_full.snapshot_sha256, snap_trunc.snapshot_sha256)
        self.assertEqual(snap_full.to_dict(), snap_trunc.to_dict())

    def test_intervals_and_compare_snapshots(self) -> None:
        t0 = ts_from_iso_utc("2026-08-01T00:00:00Z")
        t1 = t0 + 3600
        ev1 = EvidenceItem(
            evidence_id="ev-1",
            kind="on_chain_tx",
            fact_type="on_chain_fact",
            source="https://etherscan.io/tx/0x1",
            observed_at=iso_utc_from_ts(t0),
            summary="Initial outflow",
            data={"event_time": t0, "observation_time": t0},
        )
        ev_claim = EvidenceItem(
            evidence_id="ev-claim",
            kind="external_claim",
            fact_type="external_claim",
            source="https://alert.example/update",
            observed_at=iso_utc_from_ts(t1),
            summary="Contemporaneous claim reports $5000 loss",
            data={
                "event_time": t0,
                "observation_time": t1,
                "publication_time": t1,
                "is_retrospective": False,
                "claimed_loss_usd_exact": "5000.00",
            },
        )
        ev_rec = EvidenceItem(
            evidence_id="ev-rec",
            kind="recovery_event",
            fact_type="on_chain_fact",
            source="https://etherscan.io/tx/0x2",
            observed_at=iso_utc_from_ts(t1),
            summary="Returned $200",
            data={"event_time": t1, "observation_time": t1, "claimed_recovered_usd_exact": "200.00"},
        )
        base = build_incident_record(
            incident_id="cmp-001",
            title="Compare Test",
            protocol="ProtoC",
            chain="ethereum",
            status="investigating",
            first_observed_at=iso_utc_from_ts(t0),
            attack_vectors=normalize_signals(["reentrancy"]),
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="1000.00"),
            evidence=(ev1,),
        )
        updated = append_revision(
            base,
            actor="reconciler",
            reason="Claim and recovery",
            timestamp=iso_utc_from_ts(t1),
            status="mitigated",
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="1000.00", recovered_usd_exact="200.00"),
            new_evidence=(ev_claim, ev_rec),
        )

        snaps = generate_interval_snapshots(updated, offsets_seconds=(0, 1800, 3600))
        self.assertEqual([s.cutoff_ts for s in snaps], [t0, t0 + 1800, t1])

        diff = compare_snapshots(snaps[0], snaps[-1])
        self.assertEqual(diff.schema_version, DIFF_SCHEMA_VERSION)
        self.assertTrue(diff.status_transition["changed"])
        self.assertEqual(diff.status_transition["from"], "investigating")
        self.assertEqual(diff.status_transition["to"], "mitigated")
        self.assertEqual(set(diff.evidence_added_ids), {"ev-claim", "ev-rec"})
        self.assertEqual(diff.financial_changes["recovered_usd_exact"], {"from": "0.00", "to": "200.00"})
        self.assertEqual(len(diff.new_conflicts), 1)
        self.assertEqual(len(diff.recovery_changes), 1)
        self.assertGreater(len(diff.graph_nodes_added), 0)
        self.assertGreater(len(diff.graph_edges_added), 0)
        self.assertEqual(len(diff.claims_changed), 1)
        self.assertTrue(diff.diff_sha256)

    def test_direct_corpus_record_replay_withholds_retrospective_refs(self) -> None:
        from observatory.time_machine import _load_repo_corpus_loader

        flagships = _load_repo_corpus_loader().load_corpus(tier="tier_10")
        rec = flagships[0]
        chron = rec["event_chronology"]
        t0 = ts_from_iso_utc(chron.get("event_time") or f"{chron['event_date']}T00:00:00Z")
        snap = replay_at(rec, t0, corpus_incidents=flagships)
        self.assertEqual(snap.incident_id, rec["incident_id"])
        # All retrospective primary_references in corpus must be strictly withheld!
        for ev in snap.available_evidence:
            self.assertNotEqual(ev["fact_type"], "external_claim")
        self.assertEqual(snap.evidence_availability_progression["claims_count"], 0)
        self.assertTrue(snap.snapshot_sha256)


if __name__ == "__main__":
    unittest.main()
