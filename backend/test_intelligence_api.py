"""End-to-end HTTP tests for BlockDawg v0.5 /api/v2/intelligence/* router.

Uses an ephemeral localhost uvicorn server + stdlib urllib (zero httpx dep),
matching backend/test_observatory_api.py conventions.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from typing import Any

from fastapi import FastAPI
import uvicorn

from backend.intelligence_api import IntelligenceAPIService, create_intelligence_router
import backend.main as backend_main
from intelligence.contracts import SemanticMemoryEntry, SignalObservation
from intelligence.pipeline import IntelligencePipeline
from observatory.store import ObservatoryStore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return int(exc.code), parsed


def _make_normal_obs(obs_id: str, ts: int) -> SignalObservation:
    return SignalObservation(
        observation_id=obs_id,
        subject_id=f"proto_{obs_id}",
        chain_id=1,
        event_time=ts,
        observation_time=ts + 10,
        envelope_ids=(f"env-{obs_id}",),
        numeric_features={"tx_count": 5.0, "gas_ratio": 0.4, "call_depth": 2.0},
        categorical_features={"chain": "ethereum"},
        sequence_tokens=("op:call", "op:swap", "op:repay"),
        sequence_timestamps=(ts, ts + 2, ts + 5),
        graph_edges=(
            {
                "source": f"wallet:w_{obs_id}",
                "target": f"proto_{obs_id}",
                "edge_type": "call",
                "src_type": "wallet",
                "dst_type": "pool",
                "timestamp": ts,
            },
        ),
        exact_amounts={"borrowed": "1000", "repaid": "1000"},
        provenance_class="controlled_synthetic_control",
        blind_sanitized=True,
    )


class _RunningServer:
    def __init__(self, app: FastAPI) -> None:
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_RunningServer":
        self.thread.start()
        deadline = time.time() + 10.0
        while not self.server.started and time.time() < deadline:
            time.sleep(0.02)
        if not self.server.started:
            raise RuntimeError("uvicorn test server failed to start")
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


class TestIntelligenceAPI(unittest.TestCase):
    def test_main_app_mounts_intelligence_router(self) -> None:
        paths = set(backend_main.app.openapi()["paths"].keys())
        self.assertIn("/api/v2/intelligence/status", paths)
        self.assertIn("/api/v2/intelligence/assess", paths)
        self.assertIn("/api/v2/intelligence/memory", paths)
        self.assertIn("/api/v2/intelligence/bundles/rollback", paths)

    def test_public_read_only_and_fail_closed_admin_and_end_to_end_loop(self) -> None:
        admin_token = "test-admin-secret-token-v05"
        store = ObservatoryStore(":memory:")
        pipeline = IntelligencePipeline()

        # Fit base champion bundle v0.5.0
        normals = [_make_normal_obs(f"base-{i}", 1000 + i * 20) for i in range(6)]
        b0 = pipeline.fit_initial_baseline(normals, as_of_ts=1200, version="0.5.0", bundle_id="bundle-v0")
        store.save_model_bundle(b0)

        # Register & promote second bundle v0.5.1 so rollback has a valid parent
        b1 = pipeline.registry.register_candidate(
            parent_bundle_id=b0.bundle_id,
            version="0.5.1",
            training_cutoff_ts=1300,
            adjudication_ids=(),
            component_states=pipeline.export_component_states(),
            offline_eval_metrics={
                "invariant_violations": 0,
                "regression_suite_passed": True,
                "benign_fpr": 0.0,
                "brier_score": 0.09,
                "forward_transfer_score": 0.1,
            },
            created_ts=1300,
            bundle_id="bundle-v1",
            actor="admin",
        )
        b1_active, gate_res = pipeline.registry.promote_bundle(
            b1.bundle_id,
            champion_bundle_id=b0.bundle_id,
            actor="admin",
            timestamp=1310,
            reason="Test promotion",
        )
        self.assertTrue(gate_res.passed)
        store.save_model_bundle(b1_active)

        # Inject a quarantined AI hypothesis -> MUST NEVER leak on public GET /memory
        q_mem = SemanticMemoryEntry(
            memory_id="mem-quarantined-secret",
            memory_kind="conceptual",
            text="QUARANTINED_AI_GUESS_DO_NOT_LEAK vault ratio drift",
            provenance="ai_hypothesis",
            observation_time=1100,
            publication_time=1100,
            created_ts=1100,
        )
        pipeline.memory.add_entry(q_mem)

        svc = IntelligenceAPIService(
            store=store,
            pipeline=pipeline,
            admin_token_override=admin_token,
        )
        app = FastAPI()
        router = create_intelligence_router(svc)
        self.assertIsNotNone(router)
        app.include_router(router)

        auth_hdr = {"Authorization": f"Bearer {admin_token}"}
        bad_hdr = {"Authorization": "Bearer wrong-token"}

        with _RunningServer(app) as srv:
            base = f"{srv.base_url}/api/v2/intelligence"

            # 1. Public read-only endpoints succeed without auth
            st, status_body = _http_json(f"{base}/status")
            self.assertEqual(st, 200)
            self.assertEqual(status_body["schema_version"], 5)
            self.assertEqual(status_body["active_bundle_id"], "bundle-v1")
            self.assertIn("frontier", status_body["llm_tiers"])
            self.assertIn("local_open_weight", status_body["llm_tiers"])
            self.assertIn("specialized_small", status_body["llm_tiers"])
            self.assertIn("offline_fallback", status_body["llm_tiers"])
            self.assertFalse(status_body["llm_tiers"]["offline_fallback"]["is_neural_llm"])

            st, bundles_body = _http_json(f"{base}/bundles")
            self.assertEqual(st, 200)
            self.assertGreaterEqual(bundles_body["count"], 2)

            st, b1_body = _http_json(f"{base}/bundles/bundle-v1")
            self.assertEqual(st, 200)
            self.assertEqual(b1_body["version"], "0.5.1")

            st, missing_b = _http_json(f"{base}/bundles/does-not-exist")
            self.assertEqual(st, 404)

            # Public GET /memory NEVER leaks quarantined AI hypotheses
            st, mem_body = _http_json(f"{base}/memory?q=QUARANTINED_AI_GUESS&as_of_ts=5000")
            self.assertEqual(st, 200)
            self.assertFalse(mem_body["include_quarantined"])
            self.assertEqual(mem_body["count"], 0)
            self.assertNotIn("QUARANTINED_AI_GUESS_DO_NOT_LEAK", json.dumps(mem_body))

            # 2. All admin endpoints fail closed (401 without or with bad token)
            sample_obs = _make_normal_obs("eval-1", 1500).to_dict()
            for method, path, payload in (
                ("POST", "/assess", {"observation": sample_obs, "as_of_ts": 1600}),
                ("POST", "/research", {"title": "Note", "content_text": "Text"}),
                ("GET", "/adjudication/queue", None),
                ("POST", "/adjudication/cand-1", {"decision": "approved", "reviewer_id": "r", "rationale": "x"}),
                ("POST", "/bundles/rollback", {"reason": "test"}),
            ):
                s_none, _ = _http_json(f"{base}{path}", method=method, body=payload)
                self.assertEqual(s_none, 401, f"Expected 401 without auth on {method} {path}")
                s_bad, _ = _http_json(f"{base}{path}", method=method, body=payload, headers=bad_hdr)
                self.assertEqual(s_bad, 401, f"Expected 401 with bad token on {method} {path}")

            # 3. Authenticated research ingestion preserves strict publication_time gating
            st, r_undated = _http_json(
                f"{base}/research",
                method="POST",
                body={
                    "doc_id": "res-undated",
                    "title": "Undated advisory",
                    "content_text": "Some invariant violation pattern",
                    "publication_time": None,
                    "acquisition_time": 1600,
                },
                headers=auth_hdr,
            )
            self.assertEqual(st, 200)
            self.assertTrue(r_undated["temporal_gate_blocked"])
            self.assertFalse(r_undated["admitted_to_memory"])

            st, r_dated = _http_json(
                f"{base}/research",
                method="POST",
                body={
                    "doc_id": "res-dated",
                    "title": "Share accounting invariant advisory",
                    "content_text": "Monitor abrupt share-to-asset ratio jumps after large donations.",
                    "publication_time": 1500,
                    "acquisition_time": 1600,
                    "as_of_ts": 1600,
                },
                headers=auth_hdr,
            )
            self.assertEqual(st, 200)
            self.assertFalse(r_dated["temporal_gate_blocked"])
            self.assertTrue(r_dated["admitted_to_memory"])

            # Hidden before publication_time=1500, visible at 1600; undated NEVER visible
            st, vis_early = _http_json(f"{base}/research?as_of_ts=1400")
            self.assertEqual(st, 200)
            self.assertEqual(vis_early["count"], 0)
            st, vis_late = _http_json(f"{base}/research?as_of_ts=1600")
            self.assertEqual(st, 200)
            self.assertEqual([d["doc_id"] for d in vis_late["documents"]], ["res-dated"])

            # Dated research IS retrievable in memory at 1600, NOT at 1400
            st, mem_early = _http_json(f"{base}/memory?q=share+ratio+jumps&as_of_ts=1400")
            self.assertEqual(st, 200)
            self.assertEqual(mem_early["count"], 0)
            st, mem_late = _http_json(f"{base}/memory?q=share+ratio+jumps&as_of_ts=1600")
            self.assertEqual(st, 200)
            self.assertGreaterEqual(mem_late["count"], 1)

            # 4. Authenticated assess -> persist verdict -> queue -> adjudicate -> promote memory
            st, assess_res = _http_json(
                f"{base}/assess",
                method="POST",
                body={
                    "observation": sample_obs,
                    "as_of_ts": 1600,
                    "submit_to_queue": True,
                },
                headers=auth_hdr,
            )
            self.assertEqual(st, 200)
            self.assertTrue(assess_res["submitted_to_queue"])
            self.assertIsNotNone(assess_res["candidate"])
            verdict_id = assess_res["verdict"]["verdict_id"]
            cand_id = assess_res["candidate"]["candidate_id"]

            st, verdicts_list = _http_json(f"{base}/verdicts")
            self.assertEqual(st, 200)
            self.assertTrue(any(v["verdict_id"] == verdict_id for v in verdicts_list["verdicts"]))

            st, queue_res = _http_json(f"{base}/adjudication/queue", headers=auth_hdr)
            self.assertEqual(st, 200)
            self.assertEqual(queue_res["count"], 1)

            st, adj_res = _http_json(
                f"{base}/adjudication/{cand_id}",
                method="POST",
                body={
                    "decision": "approved",
                    "reviewer_id": "sec-lead",
                    "rationale": "Confirmed unique_adj_token_xyz pattern on-chain",
                    "created_ts": 1650,
                    "promote_to_memory": True,
                },
                headers=auth_hdr,
            )
            self.assertEqual(st, 200)
            self.assertEqual(adj_res["status"], "approved_for_learning")
            self.assertIsNotNone(adj_res["memory_entry"])
            self.assertEqual(len(store.list_adjudications(verdict_id=verdict_id)), 1)

            # Promoted adjudicated concept IS visible on public GET /memory at as_of_ts=1700
            st, mem_prom = _http_json(f"{base}/memory?q=unique_adj_token_xyz&as_of_ts=1700")
            self.assertEqual(st, 200)
            self.assertGreaterEqual(mem_prom["count"], 1)

            # 5. Authenticated atomic rollback v1 -> v0 persists to ObservatoryStore v5
            st, rb_res = _http_json(
                f"{base}/bundles/rollback",
                method="POST",
                body={"reason": "Simulated regression rollback", "actor": "admin", "timestamp": 1700},
                headers=auth_hdr,
            )
            self.assertEqual(st, 200)
            self.assertEqual(rb_res["rolled_back_from"], "bundle-v1")
            self.assertEqual(rb_res["restored_bundle"]["bundle_id"], "bundle-v0")
            self.assertEqual(pipeline.active_bundle_id, "bundle-v0")
            self.assertEqual(store.get_active_model_bundle()["bundle_id"], "bundle-v0")
            self.assertEqual(store.get_model_bundle("bundle-v1")["status"], "rolled_back")
            logs = store.list_model_promotion_logs(bundle_id="bundle-v0")
            self.assertEqual(len(logs), 1)
            self.assertEqual(logs[0]["action"], "rollback")

        store.close()

    def test_admin_endpoints_fail_closed_503_when_token_unconfigured(self) -> None:
        old = os.environ.pop("BLOCKDAWG_ADMIN_TOKEN", None)
        store = ObservatoryStore(":memory:")
        try:
            svc = IntelligenceAPIService(store=store, pipeline=IntelligencePipeline(), admin_token_override=None)
            app = FastAPI()
            app.include_router(create_intelligence_router(svc))
            with _RunningServer(app) as srv:
                st, body = _http_json(
                    f"{srv.base_url}/api/v2/intelligence/adjudication/queue",
                    headers={"Authorization": "Bearer anything"},
                )
                self.assertEqual(st, 503)
                self.assertIn("not configured", body["detail"].lower())
        finally:
            if old is not None:
                os.environ["BLOCKDAWG_ADMIN_TOKEN"] = old
            store.close()


if __name__ == "__main__":
    unittest.main()
