"""Comprehensive unit and live HTTP integration tests for BlockDawg Observatory API (v0.3.0).

Tests BOTH `ObservatoryService` directly AND real HTTP requests via stdlib
`urllib.request` against an ephemeral `uvicorn` server backed by a temporary
SQLite database (no `httpx` dependency required).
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

from backend.observatory_api import (  # noqa: E402
    OBSERVATORY_API_VERSION,
    ObservatoryService,
    ObservatoryValidationError,
)
from observatory.store import IncidentNotFoundError, ObservatoryStore  # noqa: E402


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
        self.store = ObservatoryStore(":memory:", auto_seed=True)
        self.svc = ObservatoryService(store=self.store)

    def tearDown(self) -> None:
        self.store.close()

    def test_health_taxonomy_coverage_and_presets(self) -> None:
        health = self.svc.get_health()
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["version"], OBSERVATORY_API_VERSION)
        self.assertGreaterEqual(health["incident_count"], 10)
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
        self.assertEqual(cov["total_incidents"], health["incident_count"])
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

    def test_incidents_filter_create_validation_and_pin(self) -> None:
        all_res = self.svc.list_incidents()
        self.assertGreaterEqual(all_res["count"], 10)
        ts_list = [i["first_observed_ts"] for i in all_res["incidents"]]
        self.assertEqual(ts_list, sorted(ts_list, reverse=True))

        hist = self.svc.list_incidents(provenance="historical_documented")
        synth = self.svc.list_incidents(provenance="synthetic_scenario")
        self.assertGreaterEqual(hist["count"], 6)
        self.assertGreaterEqual(synth["count"], 4)
        self.assertTrue(all(i["provenance"] == "historical_documented" for i in hist["incidents"]))

        sol = self.svc.list_incidents(chain="solana")
        self.assertTrue(any(i["incident_id"] == "hist-mango-2022" for i in sol["incidents"]))

        q_res = self.svc.list_incidents(q="euler")
        self.assertEqual(q_res["count"], 1)
        self.assertEqual(q_res["incidents"][0]["incident_id"], "hist-euler-2023")

        limited = self.svc.list_incidents(limit=3)
        self.assertEqual(limited["count"], 3)

        # Create & verify pin
        created = self.svc.create_incident(
            {
                "incident_id": "unit-custom-001",
                "title": "Custom Test Incident",
                "protocol": "TestVault",
                "chain": "base",
                "status": "investigating",
                "provenance": "analyst_submitted",
                "financial_impact": {
                    "confirmed_loss_usd_exact": "12345.67",
                    "uncertain_exposure_usd_exact": "500.00",
                    "recovered_usd_exact": "0.00",
                },
            }
        )
        self.assertTrue(created["pin_valid"])
        self.assertEqual(created["incident"]["incident_id"], "unit-custom-001")
        self.assertEqual(created["incident"]["financial_impact"]["net_loss_usd_exact"], "12345.67")

        # Reject invalid inputs loudly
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

    def test_graph_time_travel_anti_leakage(self) -> None:
        full = self.svc.get_incident_graph("hist-euler-2023")
        self.assertEqual(full["incident_id"], "hist-euler-2023")
        self.assertGreaterEqual(len(full["timeline_timestamps"]), 2)
        self.assertGreaterEqual(len(full["revision_milestones"]), 2)
        self.assertGreater(full["snapshot"]["node_count"], 0)
        self.assertGreater(full["snapshot"]["edge_count"], 0)

        # Scrub back to BEFORE first observation -> 0 nodes, 0 edges, NO future incidents in similar_incidents
        earliest_ts = full["timeline_timestamps"][0]
        before = self.svc.get_incident_graph("hist-euler-2023", as_of=earliest_ts - 10)
        self.assertEqual(before["snapshot"]["node_count"], 0)
        self.assertEqual(before["snapshot"]["edge_count"], 0)
        for m in before["similar_incidents"]:
            self.assertLessEqual(m["first_observed_ts"], earliest_ts - 10)

        # At earliest_ts, no future similar incident may appear
        at_start = self.svc.get_incident_graph("hist-euler-2023", as_of=earliest_ts)
        self.assertLessEqual(at_start["snapshot"]["node_count"], full["snapshot"]["node_count"])
        for m in at_start["similar_incidents"]:
            self.assertLessEqual(m["first_observed_ts"], earliest_ts)

    def test_claim_reconciliation_and_evidence_append(self) -> None:
        before_inc = self.svc.get_incident("hist-euler-2023")["incident"]
        before_revs = len(before_inc["revisions"])

        res = self.svc.submit_claim(
            "hist-euler-2023",
            {
                "summary": "Unverified social post claims $900M stolen.",
                "source": "social://rumor-thread-99",
                "fact_type": "external_claim",
                "claimed_loss_usd_exact": "900000000.00",
                "claimed_status": "confirmed",
                "actor": "test-analyst",
            },
        )
        self.assertTrue(res["pin_valid"])
        self.assertEqual(len(res["incident"]["revisions"]), before_revs + 1)
        self.assertIsNotNone(res["revision_added"])
        self.assertGreaterEqual(len(res["brief"]["conflicting_claims"]), 1)
        self.assertGreaterEqual(len(res["brief"]["unsupported_claims"]), 1)
        self.assertTrue(
            any(c["field"] == "loss_usd_exact" and c["claimed_value"] == "900000000.00"
                for c in res["brief"]["conflicting_claims"])
        )

        # Verify persisted in store
        reloaded = self.svc.get_incident("hist-euler-2023")
        self.assertTrue(reloaded["pin_valid"])
        self.assertEqual(len(reloaded["incident"]["revisions"]), before_revs + 1)

        # Append primary evidence item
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

    def test_analyze_deployment_source_and_tx_bundle_with_promotion(self) -> None:
        presets = self.svc.get_presets()

        # 1. Deployment presets (unknown multi-vector + benign control + promotion)
        oracle_payload = dict(presets["deployments"][0]["payload"])
        oracle_payload["promote_to_incident"] = True
        dep_res = self.svc.analyze_deployment(oracle_payload)
        self.assertEqual(dep_res["triage"]["label"], "SUSPICIOUS")
        self.assertEqual(dep_res["contextual_verification"]["verification_mode"], "contextual_only")
        self.assertTrue(dep_res["contextual_verification"]["limitations"])
        self.assertEqual(dep_res["attack_vectors"][0]["vector_id"], "oracle_manipulation")
        self.assertTrue(dep_res["incident_id"].startswith("wd-"))
        self.assertTrue(self.svc.get_incident(dep_res["incident_id"])["pin_valid"])

        benign_res = self.svc.analyze_deployment(presets["deployments"][3]["payload"])
        self.assertEqual(benign_res["triage"]["label"], "BENIGN")
        self.assertEqual(benign_res["similar_incidents"], [])
        self.assertIsNone(benign_res["incident_id"])

        # 2. Source presets (vulnerable + safe + traversal rejection + promotion)
        reent_payload = dict(presets["sources"][0]["payload"])
        reent_payload["promote_to_incident"] = True
        src_res = self.svc.analyze_source(reent_payload)
        self.assertGreaterEqual(len(src_res["scan_report"]["findings"]), 1)
        self.assertEqual(src_res["attack_vectors"][0]["vector_id"], "reentrancy_callback")
        self.assertTrue(src_res["incident_id"].startswith("scn-"))
        self.assertTrue(self.svc.get_incident(src_res["incident_id"])["pin_valid"])

        safe_res = self.svc.analyze_source(presets["sources"][2]["payload"])
        self.assertEqual(safe_res["scan_report"]["findings"], [])

        with self.assertRaises(ObservatoryValidationError):
            self.svc.analyze_source({"source": "pragma solidity 0.8.24; contract A {}", "filename": "../../etc/passwd.sol"})

        # 3. Tx bundle presets (exact FIFO vs Haircut divergence + partial coverage + float rejection + promotion)
        tx_full_payload = dict(presets["tx_bundles"][0]["payload"])
        tx_full_payload["promote_to_incident"] = True
        tx_full = self.svc.analyze_tx_bundle(tx_full_payload)
        self.assertTrue(tx_full["accounting"]["conserved"])
        self.assertEqual(tx_full["accounting"]["methods"]["fifo"]["labeledTerminalShareDecimal"], "1.000000")
        self.assertEqual(tx_full["accounting"]["methods"]["haircut"]["labeledTerminalShareDecimal"], "0.500000")
        self.assertEqual(tx_full["coverage"]["status"], "complete")
        self.assertTrue(tx_full["incident_id"].startswith("trc-"))
        self.assertTrue(self.svc.get_incident(tx_full["incident_id"])["pin_valid"])

        tx_partial = self.svc.analyze_tx_bundle(presets["tx_bundles"][1]["payload"])
        self.assertTrue(tx_partial["accounting"]["conserved"])
        self.assertEqual(tx_partial["coverage"]["status"], "partial")
        self.assertEqual(tx_partial["coverage"]["blocks_failed"], 2)
        self.assertEqual(len(tx_partial["coverage"]["gaps"]), 3)

        bad_float_payload = dict(presets["tx_bundles"][0]["payload"])
        bad_float_payload["seed_amount_raw"] = 100.5
        with self.assertRaises(ObservatoryValidationError):
            self.svc.analyze_tx_bundle(bad_float_payload)

    def test_benchmarks_and_cache_refresh(self) -> None:
        b1 = self.svc.get_benchmarks(refresh=False)
        b2 = self.svc.get_benchmarks(refresh=False)
        self.assertIs(b1, b2)  # cached
        self.assertTrue(b1["watchdog"]["threshold_parity_verified"])
        self.assertTrue(b1["watchdog"]["as_of_cutoff_enforced"])
        self.assertIn("in_distribution_regression", b1["scanner"])
        self.assertIn("out_of_sample_holdout", b1["scanner"])
        self.assertTrue(b1["coverage_fault_injection"]["verified"])
        self.assertGreaterEqual(b1["investigator"]["incidents_evaluated"], 10)
        self.assertEqual(
            b1["investigator"]["abstentions_on_partial_coverage"],
            b1["investigator"]["partial_coverage_incidents"],
        )
        b3 = self.svc.get_benchmarks(refresh=True)
        self.assertIsNot(b1, b3)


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
                "FRONTEND_URL": "http://127.0.0.1:3000",
                "PYTHONPATH": f"{REPO_ROOT}:{REPO_ROOT / 'tracer'}",
            }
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
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                # Wait for server readiness
                deadline = time.time() + 15.0
                ready = False
                while time.time() < deadline:
                    try:
                        status, data, _ = _http_json(f"{base_url}/health", timeout=1.0)
                        if status == 200 and data.get("status") == "ok":
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.1)
                self.assertTrue(ready, "Ephemeral uvicorn server failed to start in time")

                # Root & backward-compatible v2 router
                st, root, headers = _http_json(
                    f"{base_url}/",
                    headers={"Origin": "http://127.0.0.1:3000"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(root["version"], OBSERVATORY_API_VERSION)
                self.assertEqual(root["api"], "/api/v2/incidents")
                self.assertEqual(root["observatory"], "/api/v2/observatory")
                self.assertEqual(
                    headers.get("access-control-allow-origin", headers.get("Access-Control-Allow-Origin")),
                    "http://127.0.0.1:3000",
                )

                st, v2_list, _ = _http_json(f"{base_url}/api/v2/incidents")
                self.assertEqual(st, 200)
                self.assertIn("incidents", v2_list)

                # Observatory health, taxonomy, coverage, presets
                st, h, _ = _http_json(f"{base_url}/api/v2/observatory/health")
                self.assertEqual(st, 200)
                self.assertEqual(h["service"], "blockdawg-observatory")
                self.assertEqual(h["db_path"], db_path)
                self.assertGreaterEqual(h["incident_count"], 10)

                st, tax, _ = _http_json(f"{base_url}/api/v2/observatory/taxonomy")
                self.assertEqual(st, 200)
                self.assertGreaterEqual(len(tax["vectors"]), 5)

                st, cov, _ = _http_json(f"{base_url}/api/v2/observatory/coverage")
                self.assertEqual(st, 200)
                self.assertTrue(cov["fault_injection_verified"])

                st, presets, _ = _http_json(f"{base_url}/api/v2/observatory/presets")
                self.assertEqual(st, 200)
                self.assertEqual(len(presets["deployments"]), 4)

                # Incidents list, get, 404, 201 create
                st, incs, _ = _http_json(f"{base_url}/api/v2/observatory/incidents?provenance=historical_documented")
                self.assertEqual(st, 200)
                self.assertGreaterEqual(incs["count"], 6)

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

                # Graph time-travel & investigation
                st, graph, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/hist-euler-2023/graph")
                self.assertEqual(st, 200)
                self.assertGreater(graph["snapshot"]["node_count"], 0)

                st, inv, _ = _http_json(f"{base_url}/api/v2/observatory/incidents/hist-euler-2023/investigation")
                self.assertEqual(st, 200)
                self.assertTrue(inv["brief_sha256"])

                # Claim & Evidence POST
                st, clm, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents/http-smoke-01/claims",
                    method="POST",
                    body={
                        "summary": "Rumor says $5M lost.",
                        "source": "twitter://rumor",
                        "claimed_loss_usd_exact": "5000000.00",
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(clm["pin_valid"])
                self.assertEqual(len(clm["brief"]["conflicting_claims"]), 1)

                st, ev, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents/http-smoke-01/evidence",
                    method="POST",
                    body={
                        "kind": "on_chain_tx",
                        "fact_type": "on_chain_fact",
                        "source": "https://arbiscan.io/tx/" + "cd" * 32,
                        "summary": "Verified transaction trace.",
                        "new_status": "confirmed",
                    },
                )
                self.assertEqual(st, 200)
                self.assertEqual(ev["incident"]["status"], "confirmed")

                # Drop-in analyzers over HTTP + float rejection (400) + Pydantic 422
                st, dep, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/deployment",
                    method="POST",
                    body={**presets["deployments"][1]["payload"], "promote_to_incident": True},
                )
                self.assertEqual(st, 200)
                self.assertEqual(dep["contextual_verification"]["verification_mode"], "contextual_only")
                self.assertTrue(dep["incident_id"].startswith("wd-"))

                st, src, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/source",
                    method="POST",
                    body=presets["sources"][0]["payload"],
                )
                self.assertEqual(st, 200)
                self.assertGreaterEqual(len(src["scan_report"]["findings"]), 1)

                st, txb, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/tx-bundle",
                    method="POST",
                    body=presets["tx_bundles"][0]["payload"],
                )
                self.assertEqual(st, 200)
                self.assertTrue(txb["accounting"]["conserved"])
                self.assertEqual(txb["accounting"]["methods"]["fifo"]["labeledTerminalShareDecimal"], "1.000000")
                self.assertEqual(txb["accounting"]["methods"]["haircut"]["labeledTerminalShareDecimal"], "0.500000")

                # Float amount rejected loudly (400)
                st, _bad_flt, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/tx-bundle",
                    method="POST",
                    body={**presets["tx_bundles"][0]["payload"], "seed_amount_raw": 12.34},
                )
                self.assertEqual(st, 400)

                # Missing required field rejected by Pydantic (422)
                st, _bad_pyd, _ = _http_json(
                    f"{base_url}/api/v2/observatory/analyze/source",
                    method="POST",
                    body={"filename": "Empty.sol"},
                )
                self.assertEqual(st, 422)

                # Live benchmarks endpoint
                st, bench, _ = _http_json(f"{base_url}/api/v2/observatory/benchmarks?refresh=true")
                self.assertEqual(st, 200)
                self.assertTrue(bench["watchdog"]["threshold_parity_verified"])
                self.assertTrue(bench["coverage_fault_injection"]["verified"])
                self.assertIn("out_of_sample_holdout", bench["scanner"])

                # Confirm SQLite file exists and persisted promoted incident
                self.assertTrue(Path(db_path).exists())
                st, promoted_rec, _ = _http_json(
                    f"{base_url}/api/v2/observatory/incidents/{dep['incident_id']}"
                )
                self.assertEqual(st, 200)
                self.assertTrue(promoted_rec["pin_valid"])
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
