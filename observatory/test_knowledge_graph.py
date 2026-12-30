"""Unit tests for TemporalKnowledgeGraph time-travel and anti-future-leakage."""

from __future__ import annotations

import unittest

from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    EvidenceItem,
    FinancialImpact,
    append_revision,
    build_incident_record,
    ts_from_iso_utc,
)
from observatory.knowledge_graph import (
    GraphEdge,
    GraphNode,
    TemporalKnowledgeGraph,
    build_corpus_graph,
    build_incident_graph,
)
from observatory.taxonomy import normalize_signals


class TemporalKnowledgeGraphTests(unittest.TestCase):
    def test_snapshot_as_of_excludes_future_nodes_and_edges(self) -> None:
        corpus = build_seed_corpus()
        kg = build_corpus_graph(corpus, add_similarity_edges=True)

        # Right after Ronin (2022-03-23) and before Beanstalk (2022-04-17)
        t_early = ts_from_iso_utc("2022-03-25T00:00:00Z")
        snap_early = kg.snapshot_as_of(t_early)
        early_inc_ids = {
            n.attributes["incident_id"] for n in snap_early.nodes if n.node_type == "incident"
        }
        self.assertEqual(early_inc_ids, {"hist-ronin-2022"})
        # No edge observed after t_early may appear
        self.assertTrue(all(e.observed_at <= t_early for e in snap_early.edges))

        # After Nomad (2022-08-01), before Mango (2022-10-11)
        t_mid = ts_from_iso_utc("2022-08-02T00:00:00Z")
        snap_mid = kg.snapshot_as_of(t_mid)
        mid_inc_ids = {
            n.attributes["incident_id"] for n in snap_mid.nodes if n.node_type == "incident"
        }
        self.assertEqual(mid_inc_ids, {"hist-ronin-2022", "hist-beanstalk-2022", "hist-nomad-2022"})
        self.assertNotIn("hist-euler-2023", mid_inc_ids)
        self.assertNotIn("hist-curve-vyper-2023", mid_inc_ids)

    def test_find_similar_incidents_zero_future_leakage(self) -> None:
        # Both Ronin (Mar 2022) and Nomad (Aug 2022) involve bridge_validator_compromise.
        # Querying as of April 2022 MUST NOT return Nomad!
        corpus = build_seed_corpus()
        kg = build_corpus_graph(corpus, add_similarity_edges=True)

        query_vecs = normalize_signals(["bridge_drain", "validator_compromise"])
        t_april_2022 = ts_from_iso_utc("2022-04-01T00:00:00Z")
        early_matches = kg.find_similar_incidents(query_vecs, as_of_ts=t_april_2022)
        early_ids = [m.incident_id for m in early_matches]
        self.assertIn("hist-ronin-2022", early_ids)
        self.assertNotIn("hist-nomad-2022", early_ids)

        # Querying as of September 2022 may now return both Ronin and Nomad.
        t_sep_2022 = ts_from_iso_utc("2022-09-01T00:00:00Z")
        later_matches = kg.find_similar_incidents(query_vecs, as_of_ts=t_sep_2022)
        later_ids = [m.incident_id for m in later_matches]
        self.assertIn("hist-ronin-2022", later_ids)
        self.assertIn("hist-nomad-2022", later_ids)

    def test_edge_supersedes_and_validity_window(self) -> None:
        kg = TemporalKnowledgeGraph()
        kg.add_node(GraphNode("inc:1", "incident", "Test", 100, "test"))
        kg.add_node(GraphNode("acct:1", "accounting_report", "R1", 100, "test"))
        kg.add_node(GraphNode("acct:2", "accounting_report", "R2", 200, "test"))

        kg.add_edge(
            GraphEdge(
                edge_id="e1",
                source="inc:1",
                target="acct:1",
                edge_type="RECONCILED_BY",
                valid_from=100,
                observed_at=100,
                confidence=0.8,
                provenance="test",
                revision_id="rev-001",
            )
        )
        kg.add_edge(
            GraphEdge(
                edge_id="e2",
                source="inc:1",
                target="acct:2",
                edge_type="RECONCILED_BY",
                valid_from=200,
                observed_at=200,
                confidence=1.0,
                provenance="test",
                revision_id="rev-002",
                supersedes="e1",
            )
        )

        s1 = kg.snapshot_as_of(150)
        self.assertEqual([e.edge_id for e in s1.edges], ["e1"])

        s2 = kg.snapshot_as_of(250)
        self.assertEqual([e.edge_id for e in s2.edges], ["e2"])

    def test_build_incident_graph_tracks_revision_superseding_and_roundtrip(self) -> None:
        base = build_incident_record(
            incident_id="inc-g1",
            title="Graph revision test",
            protocol="ProtoG",
            chain="ethereum",
            first_observed_at="2024-01-01T00:00:00Z",
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="5000.00"),
            evidence=(
                EvidenceItem(
                    evidence_id="ev-1",
                    kind="on_chain_tx",
                    fact_type="on_chain_fact",
                    source="https://etherscan.io/tx/0x1",
                    observed_at="2024-01-01T00:00:00Z",
                    summary="Initial outflow",
                    data={"destination_address": "0x" + "9" * 40},
                ),
            ),
        )
        r2 = append_revision(
            base,
            actor="reconciler",
            reason="Updated loss",
            timestamp="2024-01-02T00:00:00Z",
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="7500.00"),
        )
        r3 = append_revision(
            r2,
            actor="reconciler",
            reason="Partial recovery",
            timestamp="2024-01-03T00:00:00Z",
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="7500.00", recovered_usd_exact="2500.00"),
        )
        kg = build_incident_graph(r3)
        # Round-trip JSON serialization
        kg2 = TemporalKnowledgeGraph.from_dict(kg.to_dict())
        s_day2 = kg2.snapshot_as_of(ts_from_iso_utc("2024-01-02T12:00:00Z"))
        s_day3 = kg2.snapshot_as_of(ts_from_iso_utc("2024-01-03T12:00:00Z"))

        recon_day2 = [e for e in s_day2.edges if e.edge_type == "RECONCILED_BY"]
        recon_day3 = [e for e in s_day3.edges if e.edge_type == "RECONCILED_BY"]
        self.assertEqual(len(recon_day2), 1)
        self.assertEqual(recon_day2[0].revision_id, "rev-002")
        self.assertEqual(len(recon_day3), 1)
        self.assertEqual(recon_day3[0].revision_id, "rev-003")

    def test_no_future_status_or_revision_id_leak_on_ronin(self) -> None:
        corpus = {i.incident_id: i for i in build_seed_corpus()}
        ronin = corpus["hist-ronin-2022"]
        kg = build_incident_graph(ronin)

        snap_init = kg.snapshot_as_of(ronin.first_observed_ts)
        inc_node = next(n for n in snap_init.nodes if n.node_id == "inc:hist-ronin-2022")
        self.assertEqual(inc_node.attributes["status"], "investigating")
        self.assertEqual(inc_node.attributes["record_sha256"], ronin.revisions[0].record_sha256)

        snap_disc = kg.snapshot_as_of(ts_from_iso_utc("2022-03-30T00:00:00Z"))
        disc_edge = next(e for e in snap_disc.edges if e.edge_type == "DISCLOSED_BY")
        self.assertEqual(disc_edge.revision_id, "rev-001")

        snap_apr = kg.snapshot_as_of(ts_from_iso_utc("2022-04-15T00:00:00Z"))
        tx_edge = next(e for e in snap_apr.edges if e.edge_type == "TRANSFERRED_TO")
        self.assertEqual(tx_edge.revision_id, "rev-002")


if __name__ == "__main__":
    unittest.main()
