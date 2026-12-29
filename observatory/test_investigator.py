"""Unit tests for deterministic evidence-grounded EvidenceInvestigator."""

from __future__ import annotations

import unittest

from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    AttributionRecord,
    CoverageSummary,
    EvidenceItem,
    FinancialImpact,
    build_incident_record,
    verify_record_pin,
)
from observatory.investigator import (
    BRIEF_SCHEMA_VERSION,
    EvidenceInvestigator,
    reconcile_new_claim,
)
from observatory.taxonomy import normalize_signals


class DummyPlugin:
    plugin_id = "test-plugin/1"

    def review(self, incident, brief_dict):
        return {"reviewed_incident": incident.incident_id, "fact_count": len(brief_dict["verified_facts"])}


class EvidenceInvestigatorTests(unittest.TestCase):
    def test_separates_facts_inferences_conflicts_unsupported_and_unknowns(self) -> None:
        corpus = {i.incident_id: i for i in build_seed_corpus()}
        erc = corpus["synth-erc4626-inflation"]

        brief = EvidenceInvestigator().investigate(erc, generated_at="2026-10-05T12:00:00Z")
        self.assertEqual(brief.version, BRIEF_SCHEMA_VERSION)
        self.assertTrue(brief.brief_sha256)
        self.assertEqual(brief.incident_record_sha256, erc.record_sha256)

        # Primary facts cite direct evidence IDs
        self.assertEqual(len(brief.verified_facts), 1)
        self.assertEqual(brief.verified_facts[0].evidence_ids, ("synth-erc4626-ev-001",))
        self.assertEqual(brief.calibration_summary.citation_coverage_pct, "100.00")

        # Social rumor claim ($2.4M vs $250k confirmed) triggers conflict AND unsupported claim
        self.assertEqual(len(brief.conflicting_claims), 1)
        self.assertEqual(brief.conflicting_claims[0].field, "loss_usd_exact")
        self.assertEqual(brief.conflicting_claims[0].claimed_value, "2400000.00")
        self.assertEqual(brief.conflicting_claims[0].authoritative_value, "250000.00")
        self.assertEqual(len(brief.unsupported_claims), 1)
        self.assertEqual(brief.accounting_reconciliation.status, "discrepancy_detected")

        # Coverage gap + unknown attribution + uncertain exposure trigger abstention
        unknown_cats = {u.category for u in brief.explicit_unknowns}
        self.assertIn("coverage_gap", unknown_cats)
        self.assertIn("attribution", unknown_cats)
        self.assertIn("valuation", unknown_cats)
        self.assertTrue(brief.calibration_summary.abstention_triggered)

    def test_reconcile_new_claim_appends_revision_and_detects_status_and_attribution_conflicts(self) -> None:
        inc = build_incident_record(
            incident_id="inc-recon",
            title="Reconciliation test",
            protocol="BridgeX",
            chain="ethereum",
            status="confirmed",
            first_observed_at="2026-05-01T00:00:00Z",
            coverage=CoverageSummary(status="complete", blocks_attempted=5, blocks_observed=5, blocks_failed=0),
            attack_vectors=normalize_signals(["validator_compromise"]),
            financial_impact=FinancialImpact(
                confirmed_loss_usd_exact="1000000.00",
                recovered_usd_exact="100000.00",
                accounting_conventions={"conservation_ok": True},
            ),
            evidence=(
                EvidenceItem(
                    evidence_id="ev-1",
                    kind="on_chain_tx",
                    fact_type="on_chain_fact",
                    source="https://etherscan.io/tx/0xabc",
                    observed_at="2026-05-01T00:00:00Z",
                    summary="Confirmed 1M outflow",
                ),
            ),
            attributions=(
                AttributionRecord(
                    entity="Group A",
                    status="confirmed",
                    sources=("https://example.org/report",),
                ),
            ),
        )
        new_claim = EvidenceItem(
            evidence_id="ev-claim-conflict",
            kind="external_claim",
            fact_type="external_claim",
            source="https://news.example/article",
            observed_at="2026-05-02T00:00:00Z",
            summary="Article claims $500k recovered, incident resolved, and Group B responsible.",
            data={
                "claimed_recovered_usd_exact": "500000.00",
                "claimed_status": "resolved",
                "claimed_attribution": "Group B",
            },
        )
        updated, brief = reconcile_new_claim(
            inc,
            new_claim,
            actor="analyst-bot",
            promote_status_on_conflict=True,
        )
        self.assertTrue(verify_record_pin(updated))
        self.assertEqual(len(updated.revisions), 2)
        self.assertEqual(updated.status, "disputed")
        conflict_fields = {c.field for c in brief.conflicting_claims}
        self.assertIn("recovered_usd_exact", conflict_fields)
        self.assertIn("attribution", conflict_fields)

    def test_novel_anomaly_triggers_root_cause_abstention_and_plugin_hook(self) -> None:
        corpus = {i.incident_id: i for i in build_seed_corpus()}
        novel = corpus["synth-novel-anomaly"]
        inv = EvidenceInvestigator(verifier_plugin=DummyPlugin())
        brief = inv.investigate(novel, generated_at="2026-12-01T04:00:00Z")
        cats = {u.category for u in brief.explicit_unknowns}
        self.assertIn("root_cause", cats)
        self.assertIn("coverage_gap", cats)
        self.assertEqual(brief.calibration_summary.plugin_id, "test-plugin/1")
        self.assertEqual(brief.plugin_annotations["reviewed_incident"], "synth-novel-anomaly")

    def test_https_external_claim_without_primary_refs_is_flagged_unsupported(self) -> None:
        inc = build_incident_record(
            incident_id="inc-unsup",
            title="Unsupported https claim test",
            protocol="TestProto",
            chain="ethereum",
            status="confirmed",
            first_observed_at="2026-06-01T00:00:00Z",
            coverage=CoverageSummary(status="complete", blocks_attempted=1, blocks_observed=1, blocks_failed=0),
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="100.00", accounting_conventions={"conservation_ok": True}),
            evidence=(
                EvidenceItem(
                    evidence_id="ev-primary",
                    kind="on_chain_tx",
                    fact_type="on_chain_fact",
                    source="https://etherscan.io/tx/0xabc",
                    observed_at="2026-06-01T00:00:00Z",
                    summary="Confirmed 100 USD outflow",
                ),
                EvidenceItem(
                    evidence_id="ev-blog",
                    kind="external_claim",
                    fact_type="external_claim",
                    source="https://random-blog.example/rumor",
                    observed_at="2026-06-01T01:00:00Z",
                    summary="Blog agrees it was $100 but cites zero on-chain evidence.",
                    data={"claimed_loss_usd_exact": "100.00"},
                ),
            ),
        )
        brief = EvidenceInvestigator().investigate(inc, generated_at="2026-06-01T02:00:00Z")
        self.assertEqual(len(brief.conflicting_claims), 0)
        self.assertEqual(len(brief.unsupported_claims), 1)
        self.assertEqual(brief.unsupported_claims[0].evidence_id, "ev-blog")
        self.assertIn("primary", brief.unsupported_claims[0].reason.lower())


if __name__ == "__main__":
    unittest.main()
