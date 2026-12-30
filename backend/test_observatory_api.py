"""Comprehensive unit and live HTTP integration tests for BlockDawg Observatory API (v0.3.0).

Covers Phase 0.1-0.6 hardening:
- 0.1: Live ephemeral uvicorn HTTP integration test with fail-fast exit-code + stderr capture
- 0.2: Empty production DB by default, explicit demo seeding, strict provenance enforcement
       (presets forced to synthetic_fixture, caller-claimed live_observed rejected, operational
       vs demonstration metrics separated)
- 0.3: Deterministic event-fingerprint deduplication + ObservationRecord/AlertRecord separation
- 0.4: Complete temporal anti-leakage across all 6 historical reconstruction incidents
       (appending future revisions never changes past incident/graph/investigation digests)
- 0.5: Optimistic Concurrency Control (stale parent revision/digest -> HTTP 409 Conflict)
- 0.6: Honest benchmark provenance, representation warnings, and failure/unavailable surfacing
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tracer") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tracer"))

from backend.auth import AdminAuthError  # noqa: E402
from backend.observatory_api import (  # noqa: E402
    OBSERVATORY_API_VERSION,
    ObservatoryService,
    ObservatoryValidationError,
)
from observatory.store import (  # noqa: E402
    IncidentNotFoundError,
    ObservatoryStore,
    StaleRevisionError,
)

HISTORICAL_IDS = (
    "hist-ronin-2022",
    "hist-beanstalk-2022",
    "hist-nomad-2022",
    "hist-mango-2022",
    "hist-euler-2023",
    "hist-curve-vyper-2023",
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict, dict[str, str]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw), dict(resp.headers.items())
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        parsed = json.loads(raw) if raw else {}
        return err.code, parsed, dict(err.headers.items())


class ObservatoryServiceUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = ObservatoryStore(":memory:", auto_seed=False)
        self.svc = ObservatoryService(store=self.store, seed_demo=True)

    def tearDown(self) -> None:
        self.store.close()

    def test_empty_default_store_and_explicit_demo_seed(self) -> None:
        empty_store = ObservatoryStore(":memory:")
        try:
            empty_svc = ObservatoryService(store=empty_store, seed_demo=False)
            h = empty_svc.get_health()
            self.assertEqual(h["incident_count"], 0)
            self.assertEqual(h["operational_incidents"], 0)
            self.assertEqual(h["demonstration_incidents"], 0)
            self.assertEqual(h["synthetic_incidents"], 0)
            self.assertEqual(empty_svc.list_incidents()["count"], 0)

            seeded = empty_svc.seed_demo_corpus()
            self.assertEqual(seeded["seeded"], 10)
            h2 = empty_svc.get_health()
            self.assertEqual(h2["incident_count"], 10)
            self.assertEqual(h2["operational_incidents"], 0)
            self.assertEqual(h2["demonstration_incidents"], 10)
            self.assertEqual(h2["synthetic_incidents"], 4)
            # Re-seeding is idempotent
            self.assertEqual(empty_svc.seed_demo_corpus()["seeded"], 0)
        finally:
            empty_store.close()

    def test_health_taxonomy_coverage_and_presets(self) -> None:
        health = self.svc.get_health()
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["version"], OBSERVATORY_API_VERSION)
        self.assertEqual(health["incident_count"], 10)
        self.assertEqual(health["operational_incidents"], 0)
        self.assertEqual(health["demonstration_incidents"], 10)
        self.assertEqual(health["synthetic_incidents"], 4)
        self.assertGreaterEqual(health["schema_version"], 4)
        self.assertEqual(health["modules"], {
            "observatory": "ok",
            "watchdog": "ok",
            "scanner": "ok",
            "tracer": "ok",
        })
        self.assertTrue(health["coverage_summary"]["fault_injection_verified"])

        tax = self.svc.get_taxonomy()
        self.assertEqual(tax["version"], "attack-taxonomy/1")
        vector_ids = {v["vector_id"] for v in tax["vectors"]}
        self.assertIn("flash_loan_manipulation", vector_ids)
        self.assertIn("oracle_manipulation", vector_ids)
        self.assertIn("unknown_anomalous_behavior", vector_ids)

        cov = self.svc.get_coverage()
        self.assertEqual(cov["total_incidents"], 10)
        self.assertEqual(cov["operational_coverage"]["total"], 0)
        self.assertEqual(cov["demonstration_coverage"]["total"], 10)
        self.assertEqual(
            cov["complete_count"] + cov["partial_count"] + cov["unavailable_count"],
            cov["total_incidents"],
        )
        self.assertGreaterEqual(cov["partial_count"], 1)
        self.assertTrue(cov["fault_injection_verified"])

        presets = self.svc.get_presets()
        self.assertEqual(len(presets["deployments"]), 4)
        self.assertEqual(len(presets["sources"]), 3)
        self.assertEqual(len(presets["tx_bundles"]), 2)

    def test_incidents_filter_create_provenance_guards_and_pin(self) -> None:
        all_res = self.svc.list_incidents()
        self.assertEqual(all_res["count"], 10)
        ts_list = [i["first_observed_ts"] for i in all_res["incidents"]]
        self.assertEqual(ts_list, sorted(ts_list, reverse=True))

        hist = self.svc.list_incidents(provenance="historical_reconstruction")
        synth = self.svc.list_incidents(provenance="synthetic_fixture")
        self.assertEqual(hist["count"], 6)
        self.assertEqual(synth["count"], 4)

        sol = self.svc.list_incidents(chain="solana")
        self.assertTrue(any(i["incident_id"] == "hist-mango-2022" for i in sol["incidents"]))

        q_res = self.svc.list_incidents(q="euler")
        self.assertEqual(q_res["count"], 1)
        self.assertEqual(q_res["incidents"][0]["incident_id"], "hist-euler-2023")

        limited = self.svc.list_incidents(limit=3)
        self.assertEqual(limited["count"], 3)

        # Default provenance is user_submitted_unverified
        created = self.svc.create_incident(
            {
                "incident_id": "unit-custom-001",
                "title": "Custom Test Incident",
                "protocol": "TestVault",
                "chain": "base",
                "status": "investigating",
                "financial_impact": {
                    "confirmed_loss_usd_exact": "12345.67",
                    "uncertain_exposure_usd_exact": "500.00",
                    "recovered_usd_exact": "0.00",
                },
            }
        )
        self.assertTrue(created["pin_valid"])
        self.assertEqual(created["incident"]["provenance"], "user_submitted_unverified")
        self.assertEqual(created["incident"]["financial_impact"]["net_loss_usd_exact"], "12345.67")

        # Reject forged operational provenance loudly
        for bad_prov in ("live_observed", "independently_confirmed"):
            with self.assertRaises(ObservatoryValidationError):
                self.svc.create_incident(
                    {
                        "title": "Forged Operational",
                        "protocol": "Spoof",
                        "provenance": bad_prov,
                    }
                )

        # Reject float money and traversal IDs
        with self.assertRaises(ObservatoryValidationError):
            self.svc.create_incident(
                {
                    "title": "Float Money Rejected",
                    "protocol": "Bad",
                    "financial_impact": {"confirmed_loss_usd_exact": 100.5},
                }
            )
        with self.assertRaises(ObservatoryValidationError):
            self.svc.get_incident("../etc/passwd")
        with self.assertRaises(IncidentNotFoundError):
            self.svc.get_incident("nonexistent-id-xyz")

    def test_temporal_anti_leakage_invariance_all_six_historical(self) -> None:
        for inc_id in HISTORICAL_IDS:
            full = self.svc.get_incident(inc_id)["incident"]
            t0 = full["first_observed_ts"]

            inc_t0_before = self.svc.get_incident(inc_id, as_of=t0)["incident"]
            graph_t0_before = self.svc.get_incident_graph(inc_id, as_of=t0)
            inv_t0_before = self.svc.get_investigation(inc_id, as_of=t0)

            # Verify zero future timestamps or milestones leak at t0
            self.assertTrue(all(ts <= t0 for ts in graph_t0_before["timeline_timestamps"]))
            self.assertTrue(all(ms["timestamp"] <= t0 for ms in graph_t0_before["revision_milestones"]))
            self.assertTrue(all(m["first_observed_ts"] <= t0 for m in graph_t0_before["similar_incidents"]))

            # Append a future revision + evidence at t_future >> t0
            t_future = "2027-01-15T00:00:00Z"
            self.svc.submit_claim(
                inc_id,
                {
                    "summary": "FUTURE_LEAK_SENTINEL claim from 2027",
                    "source": "https://example.org/future-2027",
                    "claimed_loss_usd_exact": "999999999.00",
                    "claimed_status": "disputed",
                    "observed_at": t_future,
                    "actor": "future-writer",
                },
            )

            # Past views & SHA-256 digests MUST remain byte-for-byte identical
            inc_t0_after = self.svc.get_incident(inc_id, as_of=t0)["incident"]
            graph_t0_after = self.svc.get_incident_graph(inc_id, as_of=t0)
            inv_t0_after = self.svc.get_investigation(inc_id, as_of=t0)

            self.assertEqual(inc_t0_after["record_sha256"], inc_t0_before["record_sha256"])
            self.assertEqual(graph_t0_after["record_sha256"], graph_t0_before["record_sha256"])
            self.assertEqual(graph_t0_after["revision_milestones"], graph_t0_before["revision_milestones"])
            self.assertEqual(graph_t0_after["timeline_timestamps"], graph_t0_before["timeline_timestamps"])
            self.assertEqual(graph_t0_after["snapshot"]["snapshot_sha256"], graph_t0_before["snapshot"]["snapshot_sha256"])
            self.assertEqual(inv_t0_after["brief_sha256"], inv_t0_before["brief_sha256"])
            self.assertNotIn("FUTURE_LEAK_SENTINEL", json.dumps(graph_t0_after))
            self.assertNotIn("FUTURE_LEAK_SENTINEL", json.dumps(inv_t0_after))

            # Scrub back strictly BEFORE t0 -> empty snapshot
            before = self.svc.get_incident_graph(inc_id, as_of=t0 - 10)
            self.assertEqual(before["snapshot"]["node_count"], 0)
            self.assertEqual(before["snapshot"]["edge_count"], 0)

    def test_claim_reconciliation_evidence_append_and_occ(self) -> None:
        before = self.svc.get_incident("hist-euler-2023")["incident"]
        before_revs = len(before["revisions"])
        stale_parent = before["revisions"][-1]["revision_id"]
        stale_sha = before["record_sha256"]

        res = self.svc.submit_claim(
            "hist-euler-2023",
            {
                "summary": "Unverified social post claims $900M stolen.",
                "source": "social://rumor-thread-99",
                "fact_type": "external_claim",
                "claimed_loss_usd_exact": "900000000.00",
                "claimed_status": "confirmed",
                "actor": "test-analyst",
                "expected_parent_revision_id": stale_parent,
                "expected_record_sha256": stale_sha,
            },
        )
        self.assertTrue(res["pin_valid"])
        self.assertEqual(len(res["incident"]["revisions"]), before_revs + 1)
        self.assertGreaterEqual(len(res["brief"]["conflicting_claims"]), 1)
        self.assertGreaterEqual(len(res["brief"]["unsupported_claims"]), 1)

        # Reusing stale parent/digest MUST raise StaleRevisionError
        with self.assertRaises(StaleRevisionError):
            self.svc.submit_claim(
                "hist-euler-2023",
                {
                    "summary": "Stale concurrent claim",
                    "source": "social://stale",
                    "expected_parent_revision_id": stale_parent,
                    "expected_record_sha256": stale_sha,
                },
            )

        # Evidence append with current head succeeds
        ev_res = self.svc.submit_evidence(
            "hist-euler-2023",
            {
                "kind": "on_chain_note",
                "fact_type": "on_chain_fact",
                "source": "https://etherscan.io/tx/" + "ab" * 32,
                "summary": "Verified treasury attestation confirmed.",
                "actor": "auditor",
                "new_status": "resolved",
            },
        )
        self.assertTrue(ev_res["pin_valid"])
        self.assertEqual(ev_res["incident"]["status"], "resolved")
        self.assertEqual(len(ev_res["incident"]["revisions"]), before_revs + 2)

    def test_analyze_provenance_dedup_and_conflicting_evidence(self) -> None:
        presets = self.svc.get_presets()

        # 1. Deployment preset forced to synthetic_fixture & deduplicates on repeat promotion
        oracle_payload = dict(presets["deployments"][0]["payload"])
        oracle_payload["promote_to_incident"] = True
        dep1 = self.svc.analyze_deployment(oracle_payload)
        self.assertEqual(dep1["provenance"], "synthetic_fixture")
        self.assertTrue(dep1["created_new"])
        self.assertFalse(dep1["deduplicated"])
        self.assertEqual(dep1["observation_count"], 1)

        dep2 = self.svc.analyze_deployment(oracle_payload)
        self.assertEqual(dep2["incident_id"], dep1["incident_id"])
        self.assertFalse(dep2["created_new"])
        self.assertTrue(dep2["deduplicated"])
        self.assertEqual(dep2["observation_count"], 2)

        obs_list = self.svc.list_incident_observations(dep1["incident_id"])
        self.assertEqual(obs_list["observation_count"], 2)
        self.assertEqual(obs_list["alert_count"], 2)

        # Caller trying to forge live_observed on analyzer is rejected
        with self.assertRaises(ObservatoryValidationError):
            self.svc.analyze_deployment({**oracle_payload, "provenance": "live_observed"})

        # Benign control
        benign_res = self.svc.analyze_deployment(presets["deployments"][3]["payload"])
        self.assertEqual(benign_res["triage"]["label"], "BENIGN")
        self.assertEqual(benign_res["similar_incidents"], [])
        self.assertIsNone(benign_res["incident_id"])

        # 2. Source preset deduplication & traversal rejection
        reent_payload = dict(presets["sources"][0]["payload"])
        reent_payload["promote_to_incident"] = True
        src1 = self.svc.analyze_source(reent_payload)
        src2 = self.svc.analyze_source(reent_payload)
        self.assertEqual(src1["provenance"], "synthetic_fixture")
        self.assertEqual(src1["incident_id"], src2["incident_id"])
        self.assertTrue(src2["deduplicated"])
        self.assertEqual(src2["observation_count"], 2)

        with self.assertRaises(ObservatoryValidationError):
            self.svc.analyze_source({"source": "pragma solidity 0.8.24; contract A {}", "filename": "../../etc/passwd.sol"})

        # 3. Tx bundle preset dedup + conflicting transfer evidence on same incident
        tx_full = dict(presets["tx_bundles"][0]["payload"])
        tx_full["promote_to_incident"] = True
        tx1 = self.svc.analyze_tx_bundle(tx_full)
        self.assertEqual(tx1["provenance"], "synthetic_fixture")
        self.assertTrue(tx1["accounting"]["conserved"])
        self.assertEqual(tx1["accounting"]["methods"]["fifo"]["labeledTerminalShareDecimal"], "1.000000")
        self.assertEqual(tx1["accounting"]["methods"]["haircut"]["labeledTerminalShareDecimal"], "0.500000")

        # Second submission of same seed with different transfer amount -> SAME incident, 2 observations
        tx_conflict = json.loads(json.dumps(tx_full))
        tx_conflict["transfers"][1]["amount_raw"] = "50000000000000000000"
        tx2 = self.svc.analyze_tx_bundle(tx_conflict)
        self.assertEqual(tx2["incident_id"], tx1["incident_id"])
        self.assertTrue(tx2["deduplicated"])
        self.assertEqual(tx2["observation_count"], 2)
        self.assertEqual(len(self.svc.get_incident(tx1["incident_id"])["incident"]["revisions"]), 2)

        # Float rejected loudly
        with self.assertRaises(ObservatoryValidationError):
            self.svc.analyze_tx_bundle({**tx_full, "seed_amount_raw": 100.5})

    def test_benchmarks_honest_provenance_and_cache_refresh(self) -> None:
        b1 = self.svc.get_benchmarks(refresh=False)
        b2 = self.svc.get_benchmarks(refresh=False)
        self.assertIs(b1, b2)
        self.assertEqual(b1["status"], "ok")
        self.assertEqual(b1["evidence_classification"], "reconstructed_and_synthetic_fixtures_only")
        self.assertFalse(b1["demonstrates_real_world_accuracy"])
        self.assertTrue(b1["representation_warning"])
        self.assertTrue(b1["watchdog"]["threshold_parity_verified"])
        self.assertTrue(b1["watchdog"]["as_of_cutoff_enforced"])
        self.assertIn("by_provenance_class", b1["watchdog"])
        self.assertIn("failed_cases", b1["watchdog"])
        self.assertIn("unavailable_checks", b1["watchdog"])
        self.assertEqual(b1["investigator"]["operational_incidents"], 0)
        self.assertEqual(b1["investigator"]["demonstration_incidents"], 10)
        self.assertTrue(b1["coverage_fault_injection"]["verified"])

        b3 = self.svc.get_benchmarks(refresh=True)
        self.assertIsNot(b1, b3)

    def test_phase1_observation_envelopes_and_phase2_corpus(self) -> None:
        # Phase 1: record real checkpoint, coverage range, run, and envelope in store
        self.store.record_coverage_range(
            range_id="rng-test-001",
            chain="ethereum",
            chain_id=1,
            from_block=21000000,
            to_block=21000009,
            status="observed",
            provider_name="test-rpc",
            provider_url="https://mock.local",
            observed_at=1766880001,
            latency_ms=120.5,
        )
        self.store.record_coverage_range(
            range_id="rng-test-002",
            chain="ethereum",
            chain_id=1,
            from_block=21000010,
            to_block=21000011,
            status="unavailable",
            provider_name="test-rpc",
            provider_url="https://mock.local",
            observed_at=1766880002,
            error_detail="simulated timeout",
        )
        self.store.save_observation_run(
            {
                "run_id": "run-test-001",
                "chain": "ethereum",
                "started_at": 1766880000,
                "ended_at": 1766880005,
                "blocks_attempted": 12,
                "blocks_observed": 10,
                "blocks_unavailable": 2,
                "blocks_skipped": 0,
                "deployments_observed": 1,
                "alerts_emitted": 0,
                "duplicates_skipped": 0,
                "reorgs_detected": 0,
                "provider_errors": 1,
                "avg_latency_ms": 120.5,
                "p95_latency_ms": 180.0,
                "status": "degraded",
                "metrics": {},
            }
        )

        # Promote a deployment & submit a claim -> both must persist canonical immutable envelopes
        presets = self.svc.get_presets()
        dep = self.svc.analyze_deployment({**presets["deployments"][0]["payload"], "promote_to_incident": True})
        clm = self.svc.submit_claim(
            "hist-euler-2023",
            {
                "summary": "Envelope test claim",
                "source": "https://example.org/claim-env",
            },
        )
        self.assertTrue(clm["pin_valid"])

        obs_status = self.svc.get_observation_status(chain="ethereum")
        self.assertGreaterEqual(obs_status["schema_version"], 4)
        self.assertEqual(obs_status["observation_coverage"]["observed_blocks"], 10)
        self.assertEqual(obs_status["observation_coverage"]["unavailable_blocks"], 2)
        # Observation coverage strictly separated from incident coverage!
        self.assertIn("incident_coverage", obs_status)
        self.assertNotEqual(obs_status["observation_coverage"], obs_status["incident_coverage"])

        cov = self.svc.get_observation_coverage(chain="ethereum", status="unavailable")
        self.assertEqual(cov["count"], 1)
        self.assertEqual(cov["ranges"][0]["status"], "unavailable")

        runs = self.svc.get_observation_runs(chain="ethereum")
        self.assertEqual(runs["count"], 1)
        self.assertEqual(runs["runs"][0]["run_id"], "run-test-001")

        envs = self.svc.list_envelopes()
        self.assertGreaterEqual(envs["count"], 2)
        self.assertTrue(all(e["integrity_valid"] for e in envs["envelopes"]))
        single_env = self.svc.get_envelope(dep["observation_id"])
        self.assertTrue(single_env["integrity_valid"])
        self.assertEqual(single_env["envelope"]["schema_version"], "evidence-envelope/1")
        with self.assertRaises(IncidentNotFoundError):
            self.svc.get_envelope("missing-envelope-id")

        # Phase 2: documented historical corpus (100 real, 0 synthetic)
        manifest = self.svc.get_corpus_manifest()
        self.assertEqual(manifest["synthetic_incidents"], 0)
        self.assertEqual(manifest["manifest"]["total_incidents"], 100)
        self.assertTrue(manifest["validation"]["ok"])

        all_c = self.svc.list_corpus_incidents(limit=100)
        self.assertEqual(all_c["total_corpus_incidents"], 100)
        self.assertEqual(all_c["count"], 100)
        self.assertEqual(all_c["synthetic_incidents"], 0)

        t10 = self.svc.list_corpus_incidents(tier="tier_10")
        self.assertEqual(t10["count"], 10)

        first_id = t10["incidents"][0]["incident_id"]
        detail = self.svc.get_corpus_incident_detail(first_id)
        self.assertEqual(detail["incident"]["incident_id"], first_id)
        self.assertEqual(detail["observatory_record"]["incident_id"], first_id)
        with self.assertRaises(IncidentNotFoundError):
            self.svc.get_corpus_incident_detail("nonexistent-corpus-999")

    def test_phase3_time_machine_phase4_arena_and_phase5_investigators(self) -> None:
        # Phase 3: Time Machine on stored incident AND documented corpus incident
        snaps = self.svc.get_time_machine_snapshots("hist-ronin-2022")
        self.assertEqual(snaps["incident_id"], "hist-ronin-2022")
        self.assertGreaterEqual(snaps["count"], 2)
        t_first = snaps["snapshots"][0]["cutoff_ts"]
        t_last = snaps["snapshots"][-1]["cutoff_ts"]

        r_first = self.svc.get_time_machine_replay("hist-ronin-2022", cutoff_ts=t_first)
        self.assertEqual(r_first["schema_version"], "time-machine-snapshot/1")
        self.assertTrue(r_first["snapshot_sha256"])

        cmp_res = self.svc.get_time_machine_compare("hist-ronin-2022", from_ts=t_first, to_ts=t_last)
        self.assertEqual(cmp_res["diff"]["schema_version"], "time-machine-diff/1")
        self.assertEqual(cmp_res["from_snapshot"]["snapshot_sha256"], r_first["snapshot_sha256"])

        # Also works directly on a documented corpus/ incident
        corpus_id = self.svc.list_corpus_incidents(tier="tier_10")["incidents"][0]["incident_id"]
        c_snaps = self.svc.get_time_machine_snapshots(corpus_id)
        self.assertGreaterEqual(c_snaps["count"], 1)
        with self.assertRaises(IncidentNotFoundError):
            self.svc.get_time_machine_snapshots("no-such-tm-incident")

        # Phase 4: Blind Benchmark Arena manifest + dev scorecard + sealed guardrail
        arena_man = self.svc.get_arena_manifest()
        self.assertTrue(arena_man["verification"]["ok"])
        self.assertEqual(arena_man["manifest"]["partitions"]["dev"]["count"], 50)
        self.assertEqual(arena_man["manifest"]["partitions"]["val"]["count"], 20)
        self.assertEqual(arena_man["manifest"]["partitions"]["sealed"]["count"], 30)

        sc_det = self.svc.get_arena_scorecard(partition="dev", investigator="deterministic")
        self.assertEqual(sc_det["schema_version"], "blind-investigation-scorecard/1")
        self.assertEqual(sc_det["metrics"]["temporal_leakage_rate"]["value"], 0.0)

        sc_comb = self.svc.get_arena_scorecard(partition="dev", investigator="combined")
        self.assertEqual(sc_comb["schema_version"], "blind-investigation-scorecard/1")
        self.assertEqual(sc_comb["metrics"]["temporal_leakage_rate"]["value"], 0.0)

        with self.assertRaises(ObservatoryValidationError):
            self.svc.get_arena_scorecard(partition="sealed", acknowledge_sealed_eval=False)

        # Phase 5: Investigators list, run, and ablation
        inv_list = self.svc.list_investigators()
        self.assertEqual(inv_list["count"], 5)
        self.assertFalse(inv_list["paid_api_required"])
        self.assertIn("mlx_local", inv_list["adapters"])
        self.assertIn("local_http", inv_list["adapters"])
        self.assertIn("offline_extractive_fallback", inv_list["adapters"])

        run_res = self.svc.run_investigator(
            {"incident_id": "hist-ronin-2022", "investigator": "combined"}
        )
        self.assertEqual(run_res["investigator_name"], "combined")
        self.assertTrue(run_res["result_sha256"])
        self.assertIn("citation_validation_report", run_res)

        with self.assertRaises(ObservatoryValidationError):
            self.svc.run_investigator({"incident_id": "hist-ronin-2022", "investigator": "bogus_ai"})
        with self.assertRaises(IncidentNotFoundError):
            self.svc.run_investigator({"incident_id": "no-such-inv-id", "investigator": "deterministic"})

        abl = self.svc.get_investigator_ablation()
        self.assertTrue(abl["report_sha256"])
        self.assertIn("negative_or_neutral_findings", abl)
        self.assertGreaterEqual(len(abl["negative_or_neutral_findings"]), 1)

    def test_phase6_visibility_admin_rbac_and_evidence_bundles(self) -> None:
        # 1. Fail-closed 503 when admin token is unconfigured
        unconfigured = ObservatoryService(store=self.store, admin_token="")
        st_unconf = unconfigured.get_admin_status()
        self.assertFalse(st_unconf["admin_configured"])
        self.assertFalse(st_unconf["authenticated"])
        self.assertEqual(st_unconf["public_access_mode"], "read_only_default")
        with self.assertRaises(AdminAuthError) as ctx503:
            unconfigured.get_admin_review_queue()
        self.assertEqual(ctx503.exception.status_code, 503)

        # 2. Configure admin token & promote a private user-submitted vulnerability scan
        admin_tok = "phase6-unit-admin-token"
        svc = ObservatoryService(store=self.store, admin_token=admin_tok)
        scan_res = svc.analyze_source(
            {
                "source": (
                    "pragma solidity 0.8.24;\n"
                    "contract PrivateVault {\n"
                    "    mapping(address => uint256) b;\n"
                    "    function withdraw() external {\n"
                    "        (bool ok,) = msg.sender.call{value: b[msg.sender]}(\"\");\n"
                    "        require(ok);\n"
                    "        b[msg.sender] = 0;\n"
                    "    }\n"
                    "}\n"
                ),
                "filename": "PrivateVault.sol",
                "promote_to_incident": True,
            }
        )
        priv_id = scan_res["incident_id"]
        self.assertEqual(scan_res["provenance"], "user_submitted_unverified")

        # Public queries MUST NOT expose private unreviewed incident
        pub_ids = {i["incident_id"] for i in svc.list_incidents(include_private=False)["incidents"]}
        self.assertNotIn(priv_id, pub_ids)
        for fn in (
            lambda: svc.get_incident(priv_id, is_admin=False),
            lambda: svc.get_incident_graph(priv_id, is_admin=False),
            lambda: svc.get_investigation(priv_id, is_admin=False),
            lambda: svc.get_evidence_bundle(priv_id, is_admin=False),
            lambda: svc.get_time_machine_snapshots(priv_id, is_admin=False),
        ):
            with self.assertRaises(IncidentNotFoundError):
                fn()

        # Missing or wrong admin token -> 401
        with self.assertRaises(AdminAuthError) as ctx401_missing:
            svc.get_admin_review_queue()
        self.assertEqual(ctx401_missing.exception.status_code, 401)
        with self.assertRaises(AdminAuthError) as ctx401_wrong:
            svc.get_admin_review_queue(x_admin_token="wrong-token")
        self.assertEqual(ctx401_wrong.exception.status_code, 401)

        # Valid token sees queue & approves to public with immutable audit entry
        q = svc.get_admin_review_queue(x_admin_token=admin_tok)
        self.assertTrue(any(item["incident_id"] == priv_id for item in q["items"]))

        rev = svc.submit_admin_review(
            priv_id,
            {
                "decision": "approve_public",
                "reviewer": "sec-lead",
                "rationale": "Patch deployed and verified publicly.",
            },
            authorization=f"Bearer {admin_tok}",
        )
        self.assertEqual(rev["review_state"]["visibility"], "public_reviewed")
        self.assertEqual(rev["audit_entry"]["new_visibility"], "public_reviewed")

        audit = svc.get_admin_audit_log(incident_id=priv_id, x_admin_token=admin_tok)
        self.assertEqual(audit["count"], 1)
        self.assertNotIn(admin_tok, json.dumps(audit))

        # Now visible publicly!
        self.assertIn(priv_id, {i["incident_id"] for i in svc.list_incidents()["incidents"]})
        bundle = svc.get_evidence_bundle(priv_id, is_admin=False)
        self.assertEqual(bundle["schema_version"], "evidence-bundle/1")
        v_ok = svc.verify_evidence_or_envelope(bundle)
        self.assertTrue(v_ok["valid"])

        tampered = json.loads(json.dumps(bundle))
        tampered["incident"]["title"] = "TAMPERED"
        v_bad = svc.verify_evidence_or_envelope(tampered)
        self.assertFalse(v_bad["valid"])
        self.assertTrue(v_bad["errors"])

        # Envelope verification works too
        env_rec = svc.get_envelope(scan_res["observation_id"])["envelope"]
        self.assertTrue(svc.verify_evidence_or_envelope(env_rec)["valid"])
        env_bad = dict(env_rec, source_reference="https://tampered.example")
        self.assertFalse(svc.verify_evidence_or_envelope(env_bad)["valid"])


class ObservatoryLiveHTTPIntegrationTest(unittest.TestCase):
    """Spawns a real ephemeral uvicorn server backed by a temp SQLite DB and verifies every endpoint over HTTP."""

    def test_live_http_endpoints_and_backward_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "test_obs.db")
            port = _free_port()
            base_url = f"http://127.0.0.1:{port}"
            env = {
                **os.environ,
                "BLOCKDAWG_OBSERVATORY_DB": db_path,
                "BLOCKDAWG_SEED_DEMO": "0",
                "BLOCKDAWG_ADMIN_TOKEN": "http-test-admin-secret",
                "FRONTEND_URL": "http://127.0.0.1:3000",
                "PYTHONPATH": f"{REPO_ROOT}:{REPO_ROOT / 'tracer'}",
            }
            log_path = Path(tmp) / "uvicorn.log"
            log_file = log_path.open("w+", encoding="utf-8")
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "backend.main:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--log-level",
                    "error",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            try:
                # Fail immediately if subprocess exits early
                deadline = time.time() + 15.0
                ready = False
                while time.time() < deadline:
                    exit_code = proc.poll()
                    if exit_code is not None:
                        log_file.flush()
                        output = log_path.read_text(encoding="utf-8", errors="replace")
                        self.fail(
                            f"Ephemeral uvicorn server exited early with code {exit_code}.\n"
                            f"Captured stdout/stderr:\n{output}"
                        )
                    try:
                        status, data, _ = _http_json(f"{base_url}/health", timeout=1.0)
                        if status == 200 and data.get("status") == "ok":
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.1)
                if not ready:
                    log_file.flush()
                    output = log_path.read_text(encoding="utf-8", errors="replace")
                    self.fail(
                        "Ephemeral uvicorn server failed to start in time.\n"
                        f"Captured stdout/stderr:\n{output}"
                    )

                # Production DB starts EMPTY by default!
                st, h0, _ = _http_json(f"{base_url}/api/v2/observatory/health")
                self.assertEqual(st, 200)
                self.assertEqual(h0["incident_count"], 0)
                self.assertEqual(h0["operational_incidents"], 0)

                # Root & backward-compatible v2 router + CORS
                st, root, headers = _http_json(
                    f"{base_url}/",
                    headers={"Origin": "http://127.0.0.1:3000"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(root["version"], OBSERVATORY_API_VERSION)
                self.assertEqual(
                    headers.get("access-control-allow-origin", headers.get("Access-Control-Allow-Origin")),
                    "http://127.0.0.1:3000",
                )
                st, v2_list, _ = _http_json(f"{base_url}/api/v2/incidents")
                self.assertEqual(st, 200)
                self.assertIn("incidents", v2_list)

                # Explicit opt-in demo seed
                st, seeded, _ = _http_json(f"{base_url}/api/v2/observatory/demo/seed", method="POST")
                self.assertEqual(st, 200)
                self.assertEqual(seeded["seeded"], 10)

                st, h, _ = _http_json(f"{base_url}/api/v2/observatory/health")
                self.assertEqual(st, 200)
                self.assertEqual(h["incident_count"], 10)
                self.assertEqual(h["operational_incidents"], 0)
                self.assertEqual(h["demonstration_incidents"], 10)

                st, tax, _ = _http_json(f"{base_url}/api/v2/observatory/taxonomy")
                self.assertEqual(st, 200)
                self.assertGreaterEqual(len(tax["vectors"]), 5)

                st, cov, _ = _http_json(f"{base_url}/api/v2/observatory/coverage")
                self.assertEqual(st, 200)
                self.assertEqual(cov["operational_coverage"]["total"], 0)
                self.assertTrue(cov["fault_injection_verified"])

                st, presets, _ = _http_json(f"{base_url}/api/v2/observatory/presets")
                self.assertEqual(st, 200)
                self.assertEqual(len(presets["deployments"]), 4)

                # Forged live_observed rejected loudly (400)
                st, _bad_prov, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents",
                    method="POST",
                    body={
                        "title": "Forged",
                        "protocol": "Spoof",
                        "provenance": "live_observed",
                    },
                )
                self.assertEqual(st, 400)

                # 404 & 201 create
                st, _missing, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/does-not-exist-404")
                self.assertEqual(st, 404)

                st, created, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents",
                    method="POST",
                    body={
                        "incident_id": "http-smoke-01",
                        "title": "HTTP Created Incident",
                        "protocol": "SmokeProto",
                        "chain": "arbitrum",
                        "financial_impact": {"confirmed_loss_usd_exact": "42000.00"},
                    },
                )
                self.assertEqual(st, 201)
                self.assertTrue(created["pin_valid"])
                self.assertEqual(created["incident"]["provenance"], "user_submitted_unverified")
                self.assertEqual(created["review_state"]["visibility"], "private_unreviewed")

                # Unauthenticated caller gets 404 (no existence leak!) for private_unreviewed incident
                st, _priv404, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/http-smoke-01")
                self.assertEqual(st, 404)
                st, _bnd404, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/http-smoke-01/evidence-bundle")
                self.assertEqual(st, 404)

                # Admin status never leaks secret; missing/bad token -> 401
                st, adm_st, _ = _http_json(f"{base_url}/api/v2/observatory/admin/status")
                self.assertEqual(st, 200)
                self.assertTrue(adm_st["admin_configured"])
                self.assertFalse(adm_st["authenticated"])
                self.assertNotIn("http-test-admin-secret", json.dumps(adm_st))

                st, _unauth, _ = _http_json(f"{base_url}/api/v2/observatory/admin/review-queue")
                self.assertEqual(st, 401)
                st, _badauth, _ = _http_json(
                    f"{base_url}/api/v2/observatory/admin/review-queue",
                    headers={"X-BlockDawg-Admin-Token": "wrong"},
                )
                self.assertEqual(st, 401)

                # Valid admin token approves http-smoke-01 to public + verifies immutable audit log
                adm_headers = {"X-BlockDawg-Admin-Token": "http-test-admin-secret"}
                st, rq, _ = _http_json(
                    f"{base_url}/api/v2/observatory/admin/review-queue",
                    headers=adm_headers,
                )
                self.assertEqual(st, 200)
                self.assertTrue(any(item["incident_id"] == "http-smoke-01" for item in rq["items"]))

                st, rev_res, _ = _http_json(
                    f"{base_url}/api/v2/observatory/admin/incidents/http-smoke-01/review",
                    method="POST",
                    headers=adm_headers,
                    body={
                        "decision": "approve_public",
                        "reviewer": "http-admin",
                        "rationale": "Cleared for public observatory display.",
                    },
                )
                self.assertEqual(st, 200)
                self.assertEqual(rev_res["review_state"]["visibility"], "public_reviewed")

                st, audit_res, _ = _http_json(
                    f"{base_url}/api/v2/observatory/admin/audit-log?incident_id=http-smoke-01",
                    headers=adm_headers,
                )
                self.assertEqual(st, 200)
                self.assertEqual(audit_res["count"], 1)

                # Public caller can now read, export evidence bundle, and verify SHA-256 pins!
                st, pub_bnd, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents/http-smoke-01/evidence-bundle"
                )
                self.assertEqual(st, 200)
                st, ver_ok, _ = _http_json(
                    f"{base_url}/api/v2/observatory/evidence/verify",
                    method="POST",
                    body=pub_bnd,
                )
                self.assertEqual(st, 200)
                self.assertTrue(ver_ok["valid"])

                tampered_bnd = json.loads(json.dumps(pub_bnd))
                tampered_bnd["incident"]["title"] = "tampered-over-http"
                st, ver_bad, _ = _http_json(
                    f"{base_url}/api/v2/observatory/evidence/verify",
                    method="POST",
                    body=tampered_bnd,
                )
                self.assertEqual(st, 200)
                self.assertFalse(ver_bad["valid"])

                head_rev = created["incident"]["revisions"][-1]["revision_id"]
                head_sha = created["incident"]["record_sha256"]

                # Claim & Evidence POST + HTTP 409 Conflict on stale OCC
                st, clm, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents/http-smoke-01/claims",
                    method="POST",
                    body={
                        "summary": "Rumor says $5M lost.",
                        "source": "twitter://rumor",
                        "claimed_loss_usd_exact": "5000000.00",
                        "expected_parent_revision_id": head_rev,
                        "expected_record_sha256": head_sha,
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(clm["pin_valid"])

                st, _conflict, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents/http-smoke-01/claims",
                    method="POST",
                    body={
                        "summary": "Stale rumor write",
                        "source": "twitter://stale",
                        "expected_parent_revision_id": head_rev,
                        "expected_record_sha256": head_sha,
                    },
                )
                self.assertEqual(st, 409)

                # Temporal anti-leakage on graph & investigation ?as_of=
                st, euler_full, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/hist-euler-2023")
                self.assertEqual(st, 200)
                t0 = euler_full["incident"]["first_observed_ts"]
                st, g0, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/hist-euler-2023/graph?as_of={t0}")
                self.assertEqual(st, 200)
                self.assertTrue(all(ms["timestamp"] <= t0 for ms in g0["revision_milestones"]))
                st, inv0, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/hist-euler-2023/investigation?as_of={t0}")
                self.assertEqual(st, 200)
                self.assertTrue(inv0["brief_sha256"])

                # Preset promotion forced to synthetic_fixture + deduplicates cleanly
                st, dep1, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/deployment",
                    method="POST",
                    body={**presets["deployments"][1]["payload"], "promote_to_incident": True},
                )
                self.assertEqual(st, 200)
                self.assertEqual(dep1["provenance"], "synthetic_fixture")
                self.assertTrue(dep1["created_new"])

                st, dep2, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/deployment",
                    method="POST",
                    body={**presets["deployments"][1]["payload"], "promote_to_incident": True},
                )
                self.assertEqual(st, 200)
                self.assertEqual(dep2["incident_id"], dep1["incident_id"])
                self.assertTrue(dep2["deduplicated"])
                self.assertEqual(dep2["observation_count"], 2)

                st, obs_res, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents/{dep1['incident_id']}/observations"
                )
                self.assertEqual(st, 200)
                self.assertEqual(obs_res["observation_count"], 2)
                self.assertEqual(obs_res["alert_count"], 2)

                # Float rejected (400) & missing required field rejected (422)
                st, _bad_flt, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/tx-bundle",
                    method="POST",
                    body={**presets["tx_bundles"][0]["payload"], "seed_amount_raw": 12.34},
                )
                self.assertEqual(st, 400)

                st, _bad_pyd, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/source",
                    method="POST",
                    body={"filename": "Empty.sol"},
                )
                self.assertEqual(st, 422)

                # Honest benchmarks endpoint
                st, bench, _ = _http_json(f"{base_url}/api/v2/observatory/benchmarks?refresh=true")
                self.assertEqual(st, 200)
                self.assertEqual(bench["evidence_classification"], "reconstructed_and_synthetic_fixtures_only")
                self.assertFalse(bench["demonstrates_real_world_accuracy"])
                self.assertTrue(bench["watchdog"]["threshold_parity_verified"])
                self.assertTrue(bench["coverage_fault_injection"]["verified"])
                self.assertEqual(bench["investigator"]["operational_incidents"], 0)

                # Phase 1: observation status, coverage, runs, canonical envelopes
                st, obs_st, _ = _http_json(f"{base_url}/api/v2/observatory/observation/status")
                self.assertEqual(st, 200)
                self.assertGreaterEqual(obs_st["schema_version"], 4)
                self.assertIn("observation_coverage", obs_st)
                self.assertIn("incident_coverage", obs_st)

                st, obs_cov, _ = _http_json(f"{base_url}/api/v2/observatory/observation/coverage")
                self.assertEqual(st, 200)
                self.assertIn("ranges", obs_cov)

                st, obs_runs, _ = _http_json(f"{base_url}/api/v2/observatory/observation/runs")
                self.assertEqual(st, 200)
                self.assertIn("runs", obs_runs)

                st, envs, _ = _http_json(f"{base_url}/api/v2/observatory/envelopes")
                self.assertEqual(st, 200)
                self.assertGreaterEqual(envs["count"], 2)
                self.assertTrue(all(e["integrity_valid"] for e in envs["envelopes"]))

                st, env1, _ = _http_json(f"{base_url}/api/v2/observatory/envelopes/{dep1['observation_id']}")
                self.assertEqual(st, 200)
                self.assertTrue(env1["integrity_valid"])
                st, _env404, _ = _http_json(f"{base_url}/api/v2/observatory/envelopes/no-such-envelope")
                self.assertEqual(st, 404)

                # Phase 2: documented historical corpus (100 real, 0 synthetic)
                st, c_man, _ = _http_json(f"{base_url}/api/v2/observatory/corpus/manifest")
                self.assertEqual(st, 200)
                self.assertEqual(c_man["synthetic_incidents"], 0)
                self.assertEqual(c_man["manifest"]["total_incidents"], 100)
                self.assertTrue(c_man["validation"]["ok"])

                st, c_list, _ = _http_json(f"{base_url}/api/v2/observatory/corpus/incidents?tier=tier_10")
                self.assertEqual(st, 200)
                self.assertEqual(c_list["count"], 10)
                self.assertEqual(c_list["synthetic_incidents"], 0)

                cid = c_list["incidents"][0]["incident_id"]
                st, c_det, _ = _http_json(f"{base_url}/api/v2/observatory/corpus/incidents/{cid}")
                self.assertEqual(st, 200)
                self.assertEqual(c_det["incident"]["incident_id"], cid)
                self.assertEqual(c_det["observatory_record"]["incident_id"], cid)
                st, _c404, _ = _http_json(f"{base_url}/api/v2/observatory/corpus/incidents/no-such-corpus")
                self.assertEqual(st, 404)

                # Phase 3: Blockchain Time Machine over HTTP
                st, tm_snaps, _ = _http_json(
                    f"{base_url}/api/v2/observatory/time-machine/hist-ronin-2022/snapshots"
                )
                self.assertEqual(st, 200)
                self.assertGreaterEqual(tm_snaps["count"], 2)
                tf = tm_snaps["snapshots"][0]["cutoff_ts"]
                tl = tm_snaps["snapshots"][-1]["cutoff_ts"]

                st, tm_rep, _ = _http_json(
                    f"{base_url}/api/v2/observatory/time-machine/hist-ronin-2022/replay?cutoff_ts={tf}"
                )
                self.assertEqual(st, 200)
                self.assertTrue(tm_rep["snapshot_sha256"])

                st, tm_cmp, _ = _http_json(
                    f"{base_url}/api/v2/observatory/time-machine/hist-ronin-2022/compare?from_ts={tf}&to_ts={tl}"
                )
                self.assertEqual(st, 200)
                self.assertEqual(tm_cmp["diff"]["schema_version"], "time-machine-diff/1")

                # Phase 4: Blind Investigation Benchmark Arena over HTTP
                st, ar_man, _ = _http_json(f"{base_url}/api/v2/observatory/arena/manifest")
                self.assertEqual(st, 200)
                self.assertTrue(ar_man["verification"]["ok"])

                st, ar_sc, _ = _http_json(
                    f"{base_url}/api/v2/observatory/arena/scorecard?partition=dev&investigator=deterministic"
                )
                self.assertEqual(st, 200)
                self.assertEqual(ar_sc["metrics"]["temporal_leakage_rate"]["value"], 0.0)

                st, _sealed_blocked, _ = _http_json(
                    f"{base_url}/api/v2/observatory/arena/scorecard?partition=sealed"
                )
                self.assertEqual(st, 400)

                # Phase 5: Evidence-Grounded Investigators & Ablation over HTTP
                st, invs, _ = _http_json(f"{base_url}/api/v2/observatory/investigators")
                self.assertEqual(st, 200)
                self.assertEqual(invs["count"], 5)

                st, inv_run, _ = _http_json(
                    f"{base_url}/api/v2/observatory/investigators/run",
                    method="POST",
                    body={"incident_id": "hist-ronin-2022", "investigator": "combined"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(inv_run["investigator_name"], "combined")
                self.assertTrue(inv_run["result_sha256"])

                st, inv_abl, _ = _http_json(f"{base_url}/api/v2/observatory/investigators/ablation")
                self.assertEqual(st, 200)
                self.assertTrue(inv_abl["report_sha256"])
                self.assertIn("negative_or_neutral_findings", inv_abl)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5.0)
                log_file.close()


if __name__ == "__main__":
    unittest.main()
