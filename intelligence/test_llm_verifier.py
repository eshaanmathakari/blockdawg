"""Unit tests for intelligence.llm_router and intelligence.verifier.

Run with:
    python3 -B -S -m unittest -v intelligence/test_llm_verifier.py
"""

from __future__ import annotations

from decimal import Decimal
import io
import json
import os
import sys
import unittest
from unittest import mock

from intelligence.contracts import (
    ClaimRecord,
    ResearchDocument,
    SignalObservation,
    SubsystemVerdict,
    sha256_canonical,
)
from intelligence.llm_router import (
    FrontierConfig,
    FrontierHTTPAdapter,
    HonestOfflineReasoner,
    LocalOpenWeightAdapter,
    SmallLLMHTTPAdapter,
    SpecializedSmallModel,
    ThreeTierLLMIntelligence,
    validate_http_url,
)
from intelligence.verifier import IndependentReasoningVerifier
from observatory.evidence_envelope import build_evidence_envelope


class _FakeHTTPResponse:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


def _make_obs(
    obs_id: str = "obs-1",
    *,
    obs_ts: int = 1000,
    event_ts: int | None = 900,
    pub_ts: int | None = None,
    envelope_ids: tuple[str, ...] = ("ev-primary-1",),
    numeric_features: dict[str, float] | None = None,
    sequence_tokens: tuple[str, ...] = (),
    sequence_timestamps: tuple[int, ...] = (),
    graph_edges: tuple[dict, ...] = (),
    raw_evidence_texts: tuple[str, ...] = (),
    exact_amounts: dict[str, str] | None = None,
) -> SignalObservation:
    return SignalObservation(
        observation_id=obs_id,
        subject_id="proto_alpha",
        chain_id=1,
        event_time=event_ts,
        observation_time=obs_ts,
        publication_time=pub_ts,
        envelope_ids=envelope_ids,
        numeric_features=numeric_features or {"delta_ratio": 0.1},
        categorical_features={"chain": "ethereum"},
        sequence_tokens=sequence_tokens,
        sequence_timestamps=sequence_timestamps,
        graph_edges=graph_edges,
        raw_evidence_texts=raw_evidence_texts,
        exact_amounts=exact_amounts or {},
    )


def _make_env(
    eid: str = "ev-primary-1",
    *,
    source_type: str = "rpc_receipt_trace",
    event_time: int | None = 900,
    observation_time: int = 1000,
    publication_time: int | None = None,
    verification_status: str = "independently_verified",
    payload: dict | None = None,
):
    return build_evidence_envelope(
        evidence_id=eid,
        source_type=source_type,
        source_reference=f"rpc://1/{eid}",
        chain_id=1,
        event_time=event_time,
        observation_time=observation_time,
        publication_time=publication_time,
        acquisition_time=observation_time,
        payload=payload or {"tx_count": 3, "verified": True},
        verification_status=verification_status,
    )


class TestLLMRouter(unittest.TestCase):
    def test_frontier_disabled_by_default_even_with_key(self) -> None:
        env = {
            "BLOCKDAWG_FRONTIER_PROVIDER": "openai",
            "BLOCKDAWG_FRONTIER_API_KEY": "sk-test-never-used",
            "BLOCKDAWG_FRONTIER_MODEL": "gpt-4o-mini",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("BLOCKDAWG_FRONTIER_ENABLED", None)
            cfg = FrontierConfig.from_env()
            self.assertFalse(cfg.enabled)
            adapter = FrontierHTTPAdapter(cfg)
            avail, reason = adapter.is_available()
            self.assertFalse(avail)
            self.assertEqual(reason, "frontier_disabled_by_default")
            with mock.patch("urllib.request.urlopen") as m_open:
                with self.assertRaises(RuntimeError):
                    adapter.complete_json("hypothesis_generation", {})
                m_open.assert_not_called()

    def test_frontier_openai_anthropic_gemini_mocked_and_exact_cost(self) -> None:
        # OpenAI
        oa = FrontierHTTPAdapter(
            FrontierConfig(
                provider="openai",
                api_key="sk-fake",
                model="gpt-4o-mini",
                enabled=True,
                input_cost_per_million_usd="1.00",
                output_cost_per_million_usd="2.00",
            )
        )
        oa_resp = _FakeHTTPResponse(
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "hypotheses": [
                                        {
                                            "hypothesis_id": "h1",
                                            "kind": "anomalous_mechanism",
                                            "statement": "Unusual state transition sequence.",
                                            "evidence_refs": ["ev-primary-1"],
                                            "confidence": 0.7,
                                        },
                                        {
                                            "hypothesis_id": "h2",
                                            "kind": "benign_alternative",
                                            "statement": "Benign liquidity migration.",
                                            "evidence_refs": ["ev-primary-1"],
                                            "confidence": 0.3,
                                        },
                                    ]
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
            }
        )
        with mock.patch("urllib.request.urlopen", return_value=oa_resp) as m_open:
            out = oa.complete_json("hypothesis_generation", {"visible_evidence_ids": ["ev-primary-1"]})
            req = m_open.call_args.args[0]
            self.assertTrue(req.full_url.endswith("/v1/chat/completions"))
            self.assertEqual(len(out["hypotheses"]), 2)
            # (1000 * 1.00 + 500 * 2.00) / 1_000_000 = 0.002000
            self.assertEqual(oa.total_cost_usd_exact, Decimal("0.002"))
            self.assertEqual(out["_call_meta"]["usd_cost_exact"], "0.002000")

        # Anthropic
        ant = FrontierHTTPAdapter(
            FrontierConfig(
                provider="anthropic",
                api_key="ant-fake",
                enabled=True,
                input_cost_per_million_usd="3.00",
                output_cost_per_million_usd="15.00",
            )
        )
        ant_resp = _FakeHTTPResponse(
            {
                "content": [{"text": json.dumps({"mechanics": ["m1"], "testable_observables": ["o1"]})}],
                "usage": {"input_tokens": 200, "output_tokens": 100},
            }
        )
        with mock.patch("urllib.request.urlopen", return_value=ant_resp) as m_open:
            out = ant.complete_json("research_interpretation", {"content_text": "test"})
            req = m_open.call_args.args[0]
            self.assertTrue(req.full_url.endswith("/v1/messages"))
            self.assertEqual(out["mechanics"], ["m1"])
            self.assertEqual(ant.total_cost_usd_exact, Decimal("0.0021"))

        # Gemini
        gem = FrontierHTTPAdapter(
            FrontierConfig(
                provider="gemini",
                api_key="gem-fake",
                model="gemini-2.0-flash",
                enabled=True,
                input_cost_per_million_usd="0.50",
                output_cost_per_million_usd="1.00",
            )
        )
        gem_resp = _FakeHTTPResponse(
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "leading_hypothesis": "anom",
                                            "steelmanned_dissent": "could be benign",
                                            "next_best_evidence": ["check pool invariant"],
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ],
                "usageMetadata": {"promptTokenCount": 400, "candidatesTokenCount": 200},
            }
        )
        with mock.patch("urllib.request.urlopen", return_value=gem_resp) as m_open:
            out = gem.complete_json("challenge_assumptions", {})
            req = m_open.call_args.args[0]
            self.assertIn(":generateContent", req.full_url)
            self.assertEqual(out["steelmanned_dissent"], "could be benign")
            self.assertEqual(gem.total_cost_usd_exact, Decimal("0.0004"))

    def test_loopback_ssrf_guard_blocks_non_loopback(self) -> None:
        for bad_url in (
            "http://example.com:11434",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5:8080",
            "http://127.0.0.1.evil.com:11434",
            "file:///etc/passwd",
            "http://0.0.0.0:11434",
        ):
            ok, reason = validate_http_url(bad_url, require_loopback=True)
            self.assertFalse(ok, f"Should have blocked {bad_url}")
            local = LocalOpenWeightAdapter(base_url=bad_url, probe_on_check=False)
            avail, l_reason = local.is_available()
            self.assertFalse(avail, f"LocalOpenWeightAdapter should block {bad_url}")
            self.assertTrue("non_loopback_host_blocked" in l_reason or "unsupported_url_scheme" in l_reason)
            small = SmallLLMHTTPAdapter(base_url=bad_url, probe_on_check=False)
            s_avail, _ = small.is_available()
            self.assertFalse(s_avail)

        for good_url in ("http://127.0.0.1:11434", "http://localhost:8080", "http://[::1]:11434"):
            ok, _ = validate_http_url(good_url, require_loopback=True)
            self.assertTrue(ok, f"Should have allowed loopback {good_url}")

    def test_local_open_weight_mocked_loopback_http_and_mlx(self) -> None:
        local = LocalOpenWeightAdapter(base_url="http://127.0.0.1:11434", probe_on_check=True)
        tags_resp = _FakeHTTPResponse({"models": [{"name": "llama3.2"}]})
        chat_resp = _FakeHTTPResponse(
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "hypotheses": [
                                        {
                                            "hypothesis_id": "loc-h1",
                                            "kind": "anomalous_mechanism",
                                            "statement": "Sequence shows abrupt state divergence.",
                                            "evidence_refs": ["ev-primary-1"],
                                            "confidence": 0.65,
                                        },
                                        {
                                            "hypothesis_id": "loc-h2",
                                            "kind": "benign_alternative",
                                            "statement": "Benign alternative: scheduled migration.",
                                            "evidence_refs": ["ev-primary-1"],
                                            "confidence": 0.35,
                                        },
                                    ]
                                }
                            )
                        }
                    }
                ]
            }
        )
        fake_opener = mock.Mock()
        fake_opener.open.side_effect = [tags_resp, tags_resp, chat_resp]
        with mock.patch("intelligence.llm_router._build_no_redirect_opener", return_value=fake_opener):
            avail, _ = local.is_available()
            self.assertTrue(avail)
            res = local.complete_json("hypothesis_generation", {"visible_evidence_ids": ["ev-primary-1"]})
            self.assertEqual(len(res["hypotheses"]), 2)
            prov = local.build_provenance(available=True, reason="ok")
            self.assertTrue(prov["local_model_available"])
            self.assertTrue(prov["is_neural_llm"])
            self.assertFalse(prov["paid_api_used"])

        # Injected fake MLX module path (stays lazy on Linux)
        fake_mlx = mock.Mock()
        fake_mlx.load.return_value = ("model", "tok")
        fake_mlx.generate.return_value = json.dumps({"hypotheses": []})
        mlx_local = LocalOpenWeightAdapter(mlx_module=fake_mlx)
        avail, reason = mlx_local.is_available()
        self.assertTrue(avail)
        self.assertEqual(reason, "injected_mlx_lm_module")
        out = mlx_local.complete_json("investigate", {"x": 1})
        self.assertIn("hypotheses", out)

    def test_honest_offline_fallback_provenance(self) -> None:
        router = ThreeTierLLMIntelligence()
        obs = _make_obs(
            numeric_features={"spike_z": 4.2, "entropy": 0.8},
            sequence_tokens=("step_a", "step_b", "step_c"),
            sequence_timestamps=(800, 850, 900),
            raw_evidence_texts=("contract 0x1234abcd changed state balance by 50000",),
        )
        verdict, claims = router.assess_with_claims(obs, as_of_ts=1000)
        prov = verdict.backend_provenance
        self.assertFalse(prov["is_neural_llm"])
        self.assertFalse(prov["local_model_available"])
        self.assertFalse(prov["paid_api_used"])
        self.assertEqual(prov["backend_mode"], "offline_structured_reasoner")
        self.assertIn("honesty_notice", prov)
        self.assertTrue(prov["honesty_notice"])
        self.assertGreaterEqual(len(claims), 2)
        self.assertTrue(any("benign" in c.statement.lower() for c in claims))
        # Every claim cites real visible evidence and asserts neither money nor actor
        for c in claims:
            self.assertEqual(c.financial_fields, {})
            self.assertFalse(c.attributes_actor)
            self.assertIn("ev-primary-1", c.evidence_refs)

    def test_three_tier_routing_policy(self) -> None:
        frontier_cfg = FrontierConfig(provider="openai", api_key="sk-fake", enabled=True)
        frontier = FrontierHTTPAdapter(frontier_cfg)
        fake_mlx = mock.Mock()
        fake_mlx.load.return_value = ("m", "t")
        fake_mlx.generate.return_value = json.dumps({"hypotheses": []})
        local = LocalOpenWeightAdapter(mlx_module=fake_mlx)
        small = SpecializedSmallModel()

        router = ThreeTierLLMIntelligence(
            frontier=frontier,
            local=local,
            small_model=small,
            disagreement_threshold=0.40,
            complexity_threshold=0.70,
        )

        # Repetitive classify/extract -> Tier 3
        a3, r3 = router.route_task("classify")
        self.assertIs(a3, small)
        self.assertTrue(r3.startswith("tier3_"))

        # Standard investigation -> Tier 2
        a2, r2 = router.route_task("investigate", disagreement_score=0.1, complexity_score=0.2)
        self.assertIs(a2, local)
        self.assertTrue(r2.startswith("tier2_"))

        # High disagreement / novel research / challenge_assumptions -> Tier 1
        a1_d, r1_d = router.route_task("investigate", disagreement_score=0.65)
        self.assertIs(a1_d, frontier)
        self.assertTrue(r1_d.startswith("tier1_"))

        a1_r, _ = router.route_task("research_interpretation", novel_research=True)
        self.assertIs(a1_r, frontier)

        a1_c, _ = router.route_task("challenge_assumptions")
        self.assertIs(a1_c, frontier)

        # When frontier disabled -> Tier 2 fallback for complex tasks
        router_no_frontier = ThreeTierLLMIntelligence(
            frontier=FrontierHTTPAdapter(FrontierConfig(enabled=False)),
            local=local,
            small_model=small,
        )
        af, rf = router_no_frontier.route_task("challenge_assumptions")
        self.assertIs(af, local)
        self.assertTrue(rf.startswith("tier2_fallback_from_tier1"))

    def test_specialized_small_model_learns_and_ewc_serialization(self) -> None:
        model = SpecializedSmallModel(dim=512)
        # Generic synthetic patterns A vs B (zero hardcoded attack vocabulary!)
        pos_samples = [
            (
                _make_obs(
                    f"p-{i}",
                    numeric_features={"feat_alpha": 10.0 + i, "feat_beta": 0.05},
                    sequence_tokens=("tok_x", "tok_y", "tok_z"),
                    sequence_timestamps=(800, 810, 820),
                    raw_evidence_texts=(f"pattern delta_{i} alpha spike beta dip 0xaaaa000{i}",),
                ),
                1,
            )
            for i in range(8)
        ]
        neg_samples = [
            (
                _make_obs(
                    f"n-{i}",
                    numeric_features={"feat_alpha": 0.1 + 0.01 * i, "feat_beta": 5.0},
                    sequence_tokens=("tok_m", "tok_n"),
                    sequence_timestamps=(800, 850),
                    raw_evidence_texts=(f"steady baseline rho_{i} balanced flow 0xbbbb000{i}",),
                ),
                0,
            )
            for i in range(8)
        ]
        train_set = pos_samples[:6] + neg_samples[:6]
        stats = model.train_step(train_set, epochs=12, learning_rate=0.6)
        self.assertGreater(stats["accuracy"], 0.9)
        self.assertEqual(model.trained_samples, 12)

        # Predict on held-out observations
        p_pos = model.predict_proba(pos_samples[7][0])
        p_neg = model.predict_proba(neg_samples[7][0])
        self.assertGreater(p_pos["probability"], 0.7)
        self.assertLess(p_neg["probability"], 0.3)
        self.assertGreater(len(p_pos["top_attributions"]), 0)
        self.assertTrue(any(s["kind"] == "hex_identifier" for s in p_pos["observable_spans"]))
        self.assertFalse(p_pos["is_neural_llm"])

        # Compute EWC diagonal Fisher anchor & round-trip state dict
        fisher = model.compute_fisher_diagonal(train_set)
        self.assertGreater(len(fisher), 0)
        anchor = model.get_ewc_anchor()
        state = model.to_state_dict()
        restored = SpecializedSmallModel.from_state_dict(state)
        self.assertEqual(restored.trained_samples, model.trained_samples)
        self.assertEqual(set(restored.fisher_diag.keys()), set(model.fisher_diag.keys()))
        for k, v in model.fisher_diag.items():
            self.assertAlmostEqual(restored.fisher_diag[k], v, places=10)
        self.assertAlmostEqual(
            restored.predict_proba(pos_samples[7][0])["probability"],
            p_pos["probability"],
            places=6,
        )

        # Tampered state must fail SHA-256 verification
        tampered = dict(state)
        tampered["bias"] = 99.0
        with self.assertRaises(ValueError):
            SpecializedSmallModel.from_state_dict(tampered)

        # EWC penalty keeps weights closer to anchor than unanchored flipped update
        unanchored = SpecializedSmallModel.from_state_dict(state)
        anchored = SpecializedSmallModel.from_state_dict(state)
        flipped = [(pos_samples[0][0], 0), (neg_samples[0][0], 1)]
        unanchored.train_step(flipped, epochs=8, learning_rate=0.5, ewc_lambda=0.0)
        ewc_stats = anchored.train_step(
            flipped,
            epochs=8,
            learning_rate=0.5,
            fisher_anchor=anchor,
            ewc_lambda=50.0,
        )
        self.assertGreater(ewc_stats["ewc_penalty"], 0.0)
        drift_unanchored = sum(
            (unanchored.weights.get(k, 0.0) - v) ** 2 for k, v in model.anchor_weights.items()
        )
        drift_anchored = sum(
            (anchored.weights.get(k, 0.0) - v) ** 2 for k, v in model.anchor_weights.items()
        )
        self.assertLess(drift_anchored, drift_unanchored)

    def test_research_interpretation_temporal_gating_and_assumption_challenge(self) -> None:
        router = ThreeTierLLMIntelligence()
        blocked_doc = ResearchDocument(
            doc_id="doc-no-pub",
            title="Undated note",
            source_url="https://example.org/undated",
            source_type="public_disclosure",
            publication_time=None,
            acquisition_time=1000,
            content_text="Contains unverified mechanics that must not leak.",
        )
        res_blocked = router.interpret_research(blocked_doc, as_of_ts=2000)
        self.assertTrue(res_blocked["temporal_gate_blocked"])
        self.assertEqual(res_blocked["mechanics"], [])

        future_doc = ResearchDocument(
            doc_id="doc-future",
            title="Future paper",
            source_url="https://example.org/future",
            source_type="public_disclosure",
            publication_time=3000,
            acquisition_time=3001,
            content_text="Future mechanics published after cutoff.",
        )
        res_future = router.interpret_research(future_doc, as_of_ts=2000)
        self.assertTrue(res_future["temporal_gate_blocked"])

        vis_doc = ResearchDocument(
            doc_id="doc-ok",
            title="Invariant check paper",
            source_url="https://example.org/paper",
            source_type="public_disclosure",
            publication_time=900,
            acquisition_time=950,
            content_text="Checking state ratio before external call prevents unexpected balance divergence 0xdeadbeef.",
        )
        res_ok = router.interpret_research(vis_doc, as_of_ts=1000)
        self.assertFalse(res_ok["temporal_gate_blocked"])
        self.assertEqual(res_ok["publication_time"], 900)
        self.assertGreater(len(res_ok["mechanics"]), 0)
        self.assertTrue(any("0xdeadbeef" in o for o in res_ok["testable_observables"]))

        # Assumption challenging with conflicting peer verdicts
        obs = _make_obs()
        v_high = SubsystemVerdict(
            modality="statistical",
            risk_score=0.92,
            confidence=0.85,
            epistemic_uncertainty=0.15,
            aleatoric_uncertainty=0.1,
            label="critical",
            evidence_refs=("ev-primary-1",),
        )
        v_low = SubsystemVerdict(
            modality="graph",
            risk_score=0.12,
            confidence=0.80,
            epistemic_uncertainty=0.20,
            aleatoric_uncertainty=0.1,
            label="normal",
            evidence_refs=("ev-primary-1",),
        )
        challenge = router.challenge_assumptions(obs, [v_high, v_low], as_of_ts=1000)
        self.assertGreater(challenge["disagreement_score"], 0.7)
        self.assertTrue(challenge["steelmanned_dissent"])
        self.assertGreaterEqual(len(challenge["next_best_evidence"]), 1)


class TestIndependentReasoningVerifier(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = IndependentReasoningVerifier()
        self.env_primary = _make_env("ev-primary-1", event_time=900, observation_time=1000)
        self.env_primary_2 = _make_env("ev-primary-2", event_time=950, observation_time=1000)
        self.obs = _make_obs(
            envelope_ids=("ev-primary-1", "ev-primary-2"),
            exact_amounts={
                "confirmed_loss_usd_exact": "1000.00",
                "recovered_usd_exact": "250.00",
                "net_loss_usd_exact": "750.00",
            },
        )

    def test_valid_claims_and_conservation_pass(self) -> None:
        c1 = ClaimRecord(
            claim_id="c1",
            statement="Primary trace confirms event ordering at t=900.",
            source_modality="deterministic",
            evidence_refs=("ev-primary-1",),
            claimed_timestamp=900,
            financial_fields={"confirmed_loss_usd_exact": "1000.00"},
        )
        c2 = ClaimRecord(
            claim_id="c2",
            statement="Secondary inference builds on verified primary event.",
            source_modality="llm",
            evidence_refs=("ev-primary-2",),
            depends_on_claims=("c1",),
            claimed_timestamp=960,
            causal_predecessor_refs=("c1", "ev-primary-1"),
        )
        report = self.verifier.verify(
            self.obs,
            [c1, c2],
            as_of_ts=1000,
            envelopes=[self.env_primary, self.env_primary_2],
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.verified_claims, ("c1", "c2"))
        self.assertEqual(report.rejected_claims, ())
        self.assertTrue(report.invariant_checks["gross_minus_recovered_equals_net"]["ok"])
        self.assertEqual(len(report.verification_sha256), 64)

    def test_missing_citation_rejected(self) -> None:
        c_missing = ClaimRecord(
            claim_id="c-miss",
            statement="Cites a fabricated evidence ID.",
            source_modality="llm",
            evidence_refs=("ev-does-not-exist",),
        )
        report = self.verifier.verify(
            self.obs,
            [c_missing],
            as_of_ts=1000,
            envelopes=[self.env_primary],
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.rejected_claims[0]["reason"], "missing_evidence_ref")

    def test_tampered_envelope_hash_rejected(self) -> None:
        tampered_dict = self.env_primary.to_dict()
        tampered_dict["payload"] = {"tx_count": 999, "verified": False}
        c = ClaimRecord(
            claim_id="c-tamper",
            statement="Relies on tampered envelope.",
            source_modality="statistical",
            evidence_refs=("ev-primary-1",),
        )
        report = self.verifier.verify(
            self.obs,
            [c],
            as_of_ts=1000,
            envelopes=[tampered_dict],
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.rejected_claims[0]["reason"], "envelope_hash_mismatch")

    def test_temporal_leakage_future_envelope_and_timestamp_rejected(self) -> None:
        env_future = _make_env("ev-future", event_time=1500, observation_time=1600)
        c_env_future = ClaimRecord(
            claim_id="c-env-fut",
            statement="Cites future envelope.",
            source_modality="llm",
            evidence_refs=("ev-future",),
        )
        c_ts_future = ClaimRecord(
            claim_id="c-ts-fut",
            statement="Claims timestamp after cutoff.",
            source_modality="temporal",
            evidence_refs=("ev-primary-1",),
            claimed_timestamp=1200,
        )
        report = self.verifier.verify(
            self.obs,
            [c_env_future, c_ts_future],
            as_of_ts=1000,
            envelopes=[self.env_primary, env_future],
        )
        self.assertFalse(report.passed)
        reasons = {r["claim_id"]: r["reason"] for r in report.rejected_claims}
        self.assertEqual(reasons["c-env-fut"], "temporal_leakage")
        self.assertEqual(reasons["c-ts-fut"], "temporal_leakage")

    def test_causal_inversion_rejected(self) -> None:
        c_late = ClaimRecord(
            claim_id="c-late",
            statement="Later event.",
            source_modality="temporal",
            evidence_refs=("ev-primary-2",),
            claimed_timestamp=950,
        )
        c_inverted = ClaimRecord(
            claim_id="c-inv",
            statement="Claims earlier event was caused by later event.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
            claimed_timestamp=900,
            causal_predecessor_refs=("c-late",),
        )
        report = self.verifier.verify(
            self.obs,
            [c_late, c_inverted],
            as_of_ts=1000,
            envelopes=[self.env_primary, self.env_primary_2],
        )
        self.assertFalse(report.passed)
        reasons = {r["claim_id"]: r["reason"] for r in report.rejected_claims}
        self.assertEqual(reasons["c-inv"], "causal_inversion")
        self.assertIn("c-late", report.verified_claims)

    def test_circular_reasoning_self_2node_3node_and_ungrounded_chain_rejected(self) -> None:
        # Self-citation
        c_self = ClaimRecord(
            claim_id="c-self",
            statement="Self-citing claim.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
            depends_on_claims=("c-self",),
        )
        # 2-node cycle
        c_a = ClaimRecord(
            claim_id="c-a",
            statement="Depends on B.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
            depends_on_claims=("c-b",),
        )
        c_b = ClaimRecord(
            claim_id="c-b",
            statement="Depends on A.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
            depends_on_claims=("c-a",),
        )
        # 3-node cycle
        c_x = ClaimRecord(
            claim_id="c-x",
            statement="Depends on Y.",
            source_modality="graph",
            depends_on_claims=("c-y",),
        )
        c_y = ClaimRecord(
            claim_id="c-y",
            statement="Depends on Z.",
            source_modality="temporal",
            depends_on_claims=("c-z",),
        )
        c_z = ClaimRecord(
            claim_id="c-z",
            statement="Depends on X.",
            source_modality="llm",
            depends_on_claims=("c-x",),
        )
        # Downstream claim depending on cycle
        c_down = ClaimRecord(
            claim_id="c-down",
            statement="Builds on cyclic claim A.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
            depends_on_claims=("c-a",),
        )
        # Ungrounded external-claim-only chain (no primary leaf!)
        env_ext = _make_env(
            "ev-ext",
            source_type="external_claim",
            event_time=900,
            observation_time=950,
            publication_time=960,
            verification_status="unreviewed",
        )
        c_ungr_1 = ClaimRecord(
            claim_id="c-u1",
            statement="Cites only unverified external claim.",
            source_modality="llm",
            evidence_refs=("ev-ext",),
        )
        c_ungr_2 = ClaimRecord(
            claim_id="c-u2",
            statement="Builds only on ungrounded claim u1.",
            source_modality="llm",
            depends_on_claims=("c-u1",),
        )

        report = self.verifier.verify(
            self.obs,
            [c_self, c_a, c_b, c_x, c_y, c_z, c_down, c_ungr_1, c_ungr_2],
            as_of_ts=1000,
            envelopes=[self.env_primary, env_ext],
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.verified_claims, ())
        reasons = {r["claim_id"]: r["reason"] for r in report.rejected_claims}
        for cid in ("c-self", "c-a", "c-b", "c-x", "c-y", "c-z", "c-down", "c-u1", "c-u2"):
            self.assertEqual(reasons[cid], "circular_or_ungrounded_reasoning", f"Failed on {cid}")

    def test_financial_non_authority_rejects_llm_dollar_figures(self) -> None:
        c_fin_field = ClaimRecord(
            claim_id="c-llm-fin",
            statement="Estimated loss figure.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
            financial_fields={"confirmed_loss_usd_exact": "1000.00"},
        )
        c_fin_prose = ClaimRecord(
            claim_id="c-llm-prose-usd",
            statement="The protocol lost $42 million in this event.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
        )
        c_stat_fin = ClaimRecord(
            claim_id="c-stat-fin",
            statement="Statistical loss estimate.",
            source_modality="statistical",
            evidence_refs=("ev-primary-1",),
            financial_fields={"net_loss_usd_exact": "750.00"},
        )
        report = self.verifier.verify(
            self.obs,
            [c_fin_field, c_fin_prose, c_stat_fin],
            as_of_ts=1000,
            envelopes=[self.env_primary],
        )
        self.assertFalse(report.passed)
        reasons = {r["claim_id"]: r["reason"] for r in report.rejected_claims}
        self.assertEqual(reasons["c-llm-fin"], "financial_non_authority")
        self.assertEqual(reasons["c-llm-prose-usd"], "financial_non_authority")
        self.assertEqual(reasons["c-stat-fin"], "financial_non_authority")

    def test_float_financial_value_rejected_if_bypassed(self) -> None:
        c_det = ClaimRecord(
            claim_id="c-float-bypass",
            statement="Bypassed dataclass validation with float.",
            source_modality="deterministic",
            evidence_refs=("ev-primary-1",),
        )
        object.__setattr__(c_det, "financial_fields", {"confirmed_loss_usd_exact": 1000.0})
        report = self.verifier.verify(
            self.obs,
            [c_det],
            as_of_ts=1000,
            envelopes=[self.env_primary],
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.rejected_claims[0]["reason"], "financial_non_authority")

    def test_unsupported_attribution_rejected_and_verified_attribution_accepted(self) -> None:
        c_bad_flag = ClaimRecord(
            claim_id="c-attr-flag",
            statement="Actor linked to wallet 0xabc123.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
            attributes_actor=True,
        )
        c_bad_prose = ClaimRecord(
            claim_id="c-attr-prose",
            statement="This event was carried out by Lazarus Group.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
        )
        report_bad = self.verifier.verify(
            self.obs,
            [c_bad_flag, c_bad_prose],
            as_of_ts=1000,
            envelopes=[self.env_primary],
            confirmed_attribution_entities=("entity_confirmed",),
        )
        self.assertFalse(report_bad.passed)
        reasons = {r["claim_id"]: r["reason"] for r in report_bad.rejected_claims}
        self.assertEqual(reasons["c-attr-flag"], "unsupported_attribution")
        self.assertEqual(reasons["c-attr-prose"], "unsupported_attribution")

        # Valid attribution with explicit verified primary attribution evidence + matching confirmed entity
        c_good_attr = ClaimRecord(
            claim_id="c-attr-ok",
            statement="Primary verified disclosure confirms attribution to entity_confirmed.",
            source_modality="deterministic",
            evidence_refs=("ev-primary-1",),
            attributes_actor=True,
        )
        report_good = self.verifier.verify(
            self.obs,
            [c_good_attr],
            as_of_ts=1000,
            envelopes=[self.env_primary],
            attribution_evidence_ids=("ev-primary-1",),
            confirmed_attribution_entities=("entity_confirmed",),
        )
        self.assertTrue(report_good.passed)
        self.assertEqual(report_good.verified_claims, ("c-attr-ok",))

    def test_conservation_mismatch_and_flash_loan_shortfall(self) -> None:
        bad_obs = _make_obs(
            envelope_ids=("ev-primary-1",),
            exact_amounts={
                "confirmed_loss_usd_exact": "1000.00",
                "recovered_usd_exact": "250.00",
                "net_loss_usd_exact": "800.00",  # should be 750.00!
            },
        )
        c = ClaimRecord(
            claim_id="c-ok",
            statement="Grounded statement.",
            source_modality="deterministic",
            evidence_refs=("ev-primary-1",),
        )
        report = self.verifier.verify(bad_obs, [c], as_of_ts=1000, envelopes=[self.env_primary])
        self.assertFalse(report.passed)
        self.assertFalse(report.invariant_checks["gross_minus_recovered_equals_net"]["ok"])
        self.assertTrue(any(ct["category"] == "conservation_mismatch" for ct in report.contradictions))

        # Flash-loan shortfall is recorded without failing a well-grounded claim
        fl_obs = _make_obs(
            envelope_ids=("ev-primary-1",),
            exact_amounts={
                "borrowed_amount_raw": "1000000",
                "flash_fee_raw": "900",
                "repaid_amount_raw": "500000",
            },
        )
        fl_report = self.verifier.verify(fl_obs, [c], as_of_ts=1000, envelopes=[self.env_primary])
        self.assertTrue(fl_report.passed)
        self.assertEqual(fl_report.invariant_checks["atomic_repayment_conservation"]["status"], "shortfall")


class TestAdversarialRegressions(unittest.TestCase):
    """Regression tests for every finding in adversarial audit #29 / #33."""

    def test_small_model_from_state_dict_requires_state_sha256(self) -> None:
        m = SpecializedSmallModel(dim=64)
        state = m.to_state_dict()

        missing = {k: v for k, v in state.items() if k != "state_sha256"}
        with self.assertRaises(ValueError):
            SpecializedSmallModel.from_state_dict(missing)

        blank = dict(state)
        blank["state_sha256"] = ""
        with self.assertRaises(ValueError):
            SpecializedSmallModel.from_state_dict(blank)

        short = dict(state)
        short["state_sha256"] = "deadbeef"
        with self.assertRaises(ValueError):
            SpecializedSmallModel.from_state_dict(short)

        tampered = dict(state)
        tampered["trained_samples"] = 999
        with self.assertRaises(ValueError):
            SpecializedSmallModel.from_state_dict(tampered)

    def test_frontier_rejects_plaintext_http_by_default(self) -> None:
        cfg_insecure = FrontierConfig(
            provider="openai",
            api_key="sk-secret",
            base_url="http://api.openai.com",
            enabled=True,
        )
        adapter_insecure = FrontierHTTPAdapter(cfg_insecure)
        avail, reason = adapter_insecure.is_available()
        self.assertFalse(avail)
        self.assertIn("insecure_http_blocked", reason)

        cfg_explicit = FrontierConfig(
            provider="openai",
            api_key="sk-secret",
            base_url="http://127.0.0.1:9999",
            enabled=True,
            allow_insecure_http=True,
        )
        adapter_explicit = FrontierHTTPAdapter(cfg_explicit)
        avail_ok, _ = adapter_explicit.is_available()
        self.assertTrue(avail_ok)

    def test_loopback_adapters_block_http_302_redirects(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        target_hits: list[str] = []

        class _TargetHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                target_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"models": []}')

            def log_message(self, format, *args):
                return

        target_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        target_port = target_srv.server_address[1]
        target_url = f"http://127.0.0.1:{target_port}/secret_redirected"

        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", target_url)
                self.end_headers()

            def do_POST(self):
                self.send_response(302)
                self.send_header("Location", target_url)
                self.end_headers()

            def log_message(self, format, *args):
                return

        redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        redir_port = redir_srv.server_address[1]
        redir_base = f"http://127.0.0.1:{redir_port}"

        t1 = threading.Thread(target=target_srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            small = SmallLLMHTTPAdapter(redir_base, probe_on_check=True, timeout_sec=2.0)
            s_avail, s_reason = small.is_available()
            self.assertFalse(s_avail)
            self.assertEqual(s_reason, "http_redirect_blocked_on_loopback_adapter")
            with self.assertRaises(RuntimeError) as ctx_s:
                small.complete_json("classify", {"x": 1})
            self.assertIn("http_redirect_blocked_on_loopback_adapter", str(ctx_s.exception))

            local = LocalOpenWeightAdapter(base_url=redir_base, probe_on_check=True, timeout_sec=2.0)
            l_avail, l_reason = local.is_available()
            self.assertFalse(l_avail)
            self.assertIn("http_redirect_blocked_on_loopback_adapter", l_reason)

            self.assertEqual(target_hits, [], "Redirect target MUST NEVER be contacted!")
        finally:
            redir_srv.shutdown()
            target_srv.shutdown()
            redir_srv.server_close()
            target_srv.server_close()

    def test_verifier_attribution_bypass_variants_blocked(self) -> None:
        verifier = IndependentReasoningVerifier()
        env = _make_env("ev-primary-1", verification_status="independently_verified")
        obs = _make_obs(envelope_ids=("ev-primary-1",))

        c_suffix = ClaimRecord(
            claim_id="c-suffix",
            statement="Exploit was attributed to Lazarus Group (note: unknown attribution).",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
        )
        c_unnamed = ClaimRecord(
            claim_id="c-unnamed",
            statement="Alice Smith stole the treasury funds from the vault.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
        )
        c_empty_confirmed = ClaimRecord(
            claim_id="c-empty-conf",
            statement="The event was attributed to Lazarus Group.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
        )
        # Neutral abstention statement must STILL pass
        c_abstain = ClaimRecord(
            claim_id="c-abstain",
            statement="No confirmed attribution for this event; actor remains unidentified.",
            source_modality="llm",
            evidence_refs=("ev-primary-1",),
        )

        # Even with empty confirmed_attribution_entities and independently_verified envelope!
        report = verifier.verify(
            obs,
            [c_suffix, c_unnamed, c_empty_confirmed, c_abstain],
            as_of_ts=1000,
            envelopes=[env],
        )
        self.assertFalse(report.passed)
        reasons = {r["claim_id"]: r["reason"] for r in report.rejected_claims}
        self.assertEqual(reasons["c-suffix"], "unsupported_attribution")
        self.assertEqual(reasons["c-unnamed"], "unsupported_attribution")
        self.assertEqual(reasons["c-empty-conf"], "unsupported_attribution")
        self.assertEqual(report.verified_claims, ("c-abstain",))

    def test_verifier_monetary_prose_bypass_variants_blocked(self) -> None:
        verifier = IndependentReasoningVerifier()
        env = _make_env("ev-primary-1")
        obs = _make_obs(envelope_ids=("ev-primary-1",))

        phrases = [
            "Total loss was 5,000,000 USD in funds.",
            "Estimated impact is 12.5 million dollars overall.",
            "Approximately USD 500k moved out of the pool.",
            "Outflow exceeded $5M within one block.",
            "Transfer size reached 5M USD in value.",
            "Vault balance fell by 100,000 USDC.",
            "Swap transferred 100,000 USDT to the receiver.",
            "Fee totaled 50 ETH on mainnet.",
        ]
        claims = [
            ClaimRecord(
                claim_id=f"c-mon-{idx}",
                statement=phrase,
                source_modality="llm",
                evidence_refs=("ev-primary-1",),
            )
            for idx, phrase in enumerate(phrases)
        ]
        report = verifier.verify(obs, claims, as_of_ts=1000, envelopes=[env])
        self.assertFalse(report.passed)
        self.assertEqual(report.verified_claims, ())
        reasons = {r["claim_id"]: r["reason"] for r in report.rejected_claims}
        for idx in range(len(phrases)):
            self.assertEqual(reasons[f"c-mon-{idx}"], "financial_non_authority", phrases[idx])

    def test_verifier_research_doc_non_primary_source_type_rejected(self) -> None:
        verifier = IndependentReasoningVerifier()
        obs = _make_obs(envelope_ids=())
        blog = ResearchDocument(
            doc_id="doc-blog-1",
            title="Opinion Blog",
            source_url="https://blog.example/post",
            source_type="blog_post",
            publication_time=500,
            acquisition_time=600,
            content_text="Speculative writeup.",
        )
        social = ResearchDocument(
            doc_id="doc-social-1",
            title="Social Post",
            source_url="https://social.example/post",
            source_type="social_media",
            publication_time=500,
            acquisition_time=600,
            content_text="Rumor thread.",
        )
        c_blog = ClaimRecord(
            claim_id="c-blog",
            statement="Claim supported only by a blog post.",
            source_modality="llm",
            evidence_refs=("doc-blog-1",),
        )
        c_social = ClaimRecord(
            claim_id="c-social",
            statement="Claim supported only by social media.",
            source_modality="llm",
            evidence_refs=("doc-social-1",),
        )
        report = verifier.verify(
            obs,
            [c_blog, c_social],
            as_of_ts=1000,
            research_docs=[blog, social],
        )
        self.assertFalse(report.passed)
        reasons = {r["claim_id"]: r["reason"] for r in report.rejected_claims}
        self.assertEqual(reasons["c-blog"], "circular_or_ungrounded_reasoning")
        self.assertEqual(reasons["c-social"], "circular_or_ungrounded_reasoning")

    def test_verifier_epoch_zero_causal_predecessor_not_falsy(self) -> None:
        verifier = IndependentReasoningVerifier()
        env_epoch0 = _make_env("ev-epoch0", event_time=0, observation_time=500)
        obs = _make_obs(envelope_ids=("ev-epoch0",), event_ts=0, obs_ts=500)
        c = ClaimRecord(
            claim_id="c-after-epoch0",
            statement="Follow-on observation strictly after epoch-0 event.",
            source_modality="temporal",
            evidence_refs=("ev-epoch0",),
            claimed_timestamp=100,
            causal_predecessor_refs=("ev-epoch0",),
        )
        report = verifier.verify(obs, [c], as_of_ts=1000, envelopes=[env_epoch0])
        self.assertTrue(report.passed)
        self.assertEqual(report.verified_claims, ("c-after-epoch0",))


if __name__ == "__main__":
    unittest.main()
