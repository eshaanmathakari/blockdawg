"""Unit tests for BlockDawg v0.5 Intelligence CLI (intelligence/cli.py).

Run with:
    python3 -B -S -m unittest -v intelligence/test_cli.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

from intelligence.cli import main
from intelligence.contracts import SignalObservation, sha256_canonical
from intelligence.eval_metrics import pin_scorecard, verify_scorecard_pin
from intelligence.model_registry import ModelRegistry, StratifiedReplayBuffer


def _make_obs_dict(obs_id: str, *, obs_ts: int = 1_700_000_000, spike: float = 1.0) -> dict:
    return SignalObservation(
        observation_id=obs_id,
        subject_id=f"proto_{obs_id}",
        chain_id=1,
        event_time=obs_ts - 5,
        observation_time=obs_ts,
        publication_time=obs_ts,
        envelope_ids=(f"env_{obs_id}",),
        numeric_features={"tx_spike": spike, "code_size": 1200.0},
        sequence_tokens=("deployment:observed", "call:transfer"),
        sequence_timestamps=(obs_ts - 5, obs_ts),
        cohort_id="chain:ethereum",
        provenance_class="controlled_synthetic_control",
        blind_sanitized=True,
    ).to_dict()


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        code = main(argv)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestIntelligenceCLI(unittest.TestCase):
    def test_assess_prints_canonical_verdict_with_all_5_modalities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            obs_path = Path(tmp) / "obs.json"
            base_path = Path(tmp) / "baseline.json"
            obs_path.write_text(json.dumps(_make_obs_dict("target", obs_ts=1_700_000_100, spike=25.0)), encoding="utf-8")
            base_path.write_text(
                json.dumps([_make_obs_dict(f"n_{i}", obs_ts=1_700_000_000 + i, spike=1.0 + i * 0.05) for i in range(6)]),
                encoding="utf-8",
            )

            code, out, err = _run_cli(
                [
                    "assess",
                    "--input",
                    str(obs_path),
                    "--baseline",
                    str(base_path),
                    "--as-of",
                    "1700000100",
                ]
            )
            self.assertEqual(code, 0, msg=err)
            verdict = json.loads(out)
            self.assertEqual(
                set(verdict["subsystem_verdicts"].keys()),
                {"statistical", "graph", "temporal", "llm", "deterministic"},
            )
            self.assertIn("disagreement", verdict)
            self.assertIn("verification", verdict)
            self.assertEqual(len(verdict["verdict_sha256"]), 64)
            llm_prov = verdict["subsystem_verdicts"]["llm"]["backend_provenance"]
            self.assertFalse(llm_prov.get("paid_api_used", True))
            self.assertFalse(llm_prov.get("is_neural_llm", True))

    def test_assess_loads_clean_bundle_and_rejects_tampered_bundle(self) -> None:
        from intelligence.pipeline import IntelligencePipeline

        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "bundles"
            reg = ModelRegistry(storage_dir=bdir)
            seed_pipe = IntelligencePipeline(registry=reg)
            baseline_obs = [
                SignalObservation.from_dict(_make_obs_dict(f"b_{i}", obs_ts=1_700_000_000 + i, spike=1.0 + 0.1 * i))
                for i in range(4)
            ]
            seed_pipe.fit_initial_baseline(
                baseline_obs,
                as_of_ts=1_700_000_010,
                version="0.5.0",
                bundle_id="bundle-clean",
                offline_eval_metrics={"retention_score": 0.9, "benign_fpr": 0.02, "brier_score": 0.08, "forward_transfer_score": 0.7},
            )

            obs_path = Path(tmp) / "obs.json"
            obs_path.write_text(json.dumps(_make_obs_dict("t1", obs_ts=1_700_000_050)), encoding="utf-8")

            code_ok, out_ok, err_ok = _run_cli(
                ["assess", "--input", str(obs_path), "--as-of", "1700000050", "--bundle-dir", str(bdir)]
            )
            self.assertEqual(code_ok, 0, msg=err_ok)
            self.assertEqual(json.loads(out_ok)["model_bundle_id"], "bundle-clean")

            # Tamper a persisted component file -> assess must fail closed!
            cpath = bdir / "bundles" / "bundle-clean" / "components" / "small_model.json"
            cpath.write_text(json.dumps({"tampered": True}), encoding="utf-8")
            code_bad, _out_bad, err_bad = _run_cli(
                ["assess", "--input", str(obs_path), "--as-of", "1700000050", "--bundle-dir", str(bdir)]
            )
            self.assertNotEqual(code_bad, 0)
            self.assertIn("tampered", err_bad.lower())

    def test_ingest_research_dated_and_undated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc_path = Path(tmp) / "advisory.txt"
            doc_path.write_text(
                "A vault accounting mismatch allowed inflated shares when liquidity was donated directly.",
                encoding="utf-8",
            )

            # Dated publication_time -> NOT temporally blocked
            code_d, out_d, err_d = _run_cli(
                [
                    "ingest-research",
                    "--title",
                    "Vault Share Advisory",
                    "--source-type",
                    "public_disclosure",
                    "--content-file",
                    str(doc_path),
                    "--publication-time",
                    "1700000000",
                    "--acquisition-time",
                    "1700000100",
                    "--source-url",
                    "https://example.org/advisory",
                ]
            )
            self.assertEqual(code_d, 0, msg=err_d)
            data_d = json.loads(out_d)
            self.assertFalse(data_d["temporal_gate_blocked"])
            self.assertEqual(len(data_d["envelope_sha256"]), 64)
            self.assertEqual(len(data_d["content_sha256"]), 64)
            self.assertEqual(data_d["document"]["publication_time"], 1_700_000_000)

            # Undated -> MUST fail closed with temporal_gate_blocked=True
            code_u, out_u, err_u = _run_cli(
                [
                    "ingest-research",
                    "--title",
                    "Undated Writeup",
                    "--source-type",
                    "public_disclosure",
                    "--content-file",
                    str(doc_path),
                    "--acquisition-time",
                    "1700000100",
                ]
            )
            self.assertEqual(code_u, 0, msg=err_u)
            data_u = json.loads(out_u)
            self.assertTrue(data_u["temporal_gate_blocked"])
            self.assertIsNone(data_u["document"]["publication_time"])

    def test_verify_bundle_clean_and_tampered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "reg"
            reg = ModelRegistry(storage_dir=bdir)
            m = reg.register_candidate(
                parent_bundle_id=None,
                version="0.5.0",
                training_cutoff_ts=100,
                adjudication_ids=("adj-1",),
                component_states={"statistical": {"mu": 1.0}, "small_model": {"w": [0.1]}},
                offline_eval_metrics={"retention_score": 0.9, "benign_fpr": 0.02, "brier_score": 0.08, "forward_transfer_score": 0.7},
                created_ts=101,
                bundle_id="b-verify",
            )

            # Clean -> exit 0
            c0, out0, err0 = _run_cli(["verify-bundle", "--bundle-dir", str(bdir), "--bundle-id", "b-verify"])
            self.assertEqual(c0, 0, msg=err0)
            res0 = json.loads(out0)
            self.assertTrue(res0["valid"])
            self.assertTrue(res0["audit_chain_valid"])
            self.assertEqual(res0["bundle_sha256"], m.bundle_sha256)

            # Missing bundle -> non-zero exit
            cm, outm, _ = _run_cli(["verify-bundle", "--bundle-dir", str(bdir), "--bundle-id", "does-not-exist"])
            self.assertNotEqual(cm, 0)
            self.assertFalse(json.loads(outm)["valid"])

            # Tampered component -> non-zero exit
            comp_file = bdir / "bundles" / "b-verify" / "components" / "statistical.json"
            comp_file.write_text(json.dumps({"mu": 999.0}), encoding="utf-8")
            ct, outt, _ = _run_cli(["verify-bundle", "--bundle-dir", str(bdir), "--bundle-id", "b-verify"])
            self.assertNotEqual(ct, 0)
            rest = json.loads(outt)
            self.assertFalse(rest["valid"])
            self.assertIn("statistical", rest["integrity"]["mismatched_components"])

            # Stripped manifest bundle_sha256 -> reload fails closed -> non-zero exit
            mfile = bdir / "bundles" / "b-verify" / "manifest.json"
            mdata = json.loads(mfile.read_text(encoding="utf-8"))
            mdata.pop("bundle_sha256", None)
            mfile.write_text(json.dumps(mdata), encoding="utf-8")
            cs, outs, _ = _run_cli(["verify-bundle", "--bundle-dir", str(bdir), "--bundle-id", "b-verify"])
            self.assertNotEqual(cs, 0)
            self.assertFalse(json.loads(outs)["valid"])

    def test_llm_status_zero_outbound_calls_and_honest_provenance(self) -> None:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("BLOCKDAWG_FRONTIER_") and not k.startswith("BLOCKDAWG_LOCAL_") and not k.startswith("BLOCKDAWG_SMALL_")
        }
        with mock.patch.dict(os.environ, env, clear=True), mock.patch(
            "urllib.request.urlopen", side_effect=AssertionError("No outbound HTTP allowed!")
        ):
            code, out, err = _run_cli(["llm-status"])
        self.assertEqual(code, 0, msg=err)
        data = json.loads(out)
        self.assertEqual(data["paid_api_calls_made"], 0)
        self.assertFalse(data["outbound_network_probed"])
        self.assertFalse(data["tier1_frontier"]["available"])
        self.assertFalse(data["tier1_frontier"]["enabled"])
        self.assertFalse(data["tier1_frontier"]["api_key_present"])
        self.assertFalse(data["tier3_specialized_small"]["statistical_model"]["is_neural_llm"])
        self.assertFalse(data["offline_fallback"]["is_neural_llm"])
        self.assertTrue(data["offline_fallback"]["available"])

    def test_mac_studio_guide_prints_actionable_sections(self) -> None:
        code, out, err = _run_cli(["mac-studio-guide"])
        self.assertEqual(code, 0, msg=err)
        for marker in ("MLX", "Ollama", "127.0.0.1:11434", "SpecializedSmallModel", "verify-bundle", "quarantined"):
            self.assertIn(marker, out)

    def test_verifier_rejects_invalid_inputs_before_replaying(self) -> None:
        from intelligence.continual_benchmark import BENCHMARK_VERSION

        card = pin_scorecard({
            "benchmark_version": BENCHMARK_VERSION,
            "seed": 42,
            "fast_mode": False,
            "runtime_ms": 10.0,
            "metrics": {"runtime_ms": 1},
        })
        self.assertTrue(verify_scorecard_pin(dict(card, runtime_ms=80)))
        with tempfile.TemporaryDirectory() as tmp, mock.patch(
            "intelligence.continual_benchmark.run_v05_continual_evaluation"
        ) as run:
            path = Path(tmp) / "scorecard.json"
            argv = ["verify-scorecard", "--input", str(path)]
            for raw, message in [
                ('{"seed":1,"seed":2}', "Duplicate"),
                ('[]', "scorecard"),
                (json.dumps(dict(card, seed=True)), "seed"),
                (json.dumps(dict(card, runtime_ms=-1)), "runtime_ms"),
                (json.dumps(dict(card, metrics={"runtime_ms": 2})), "SHA-256"),
            ]:
                with self.subTest(raw=raw):
                    path.write_text(raw, encoding="utf-8")
                    code, _, err = _run_cli(argv)
                    self.assertEqual(code, 1)
                    self.assertIn(message, json.loads(err)["error"])
            path.write_text(json.dumps(card), encoding="utf-8")
            self.assertEqual(_run_cli(argv + ["--expected-sha256", "0" * 64])[0], 1)
            run.assert_not_called()
            run.return_value = pin_scorecard(dict(card, metrics={"runtime_ms": 3}))
            code, _, err = _run_cli(argv)
            self.assertEqual(code, 1)
            self.assertIn("Local replay differs", err)
            run.assert_called_once_with(seed=42, fast_mode=False)

    def test_evaluate_lazy_import_writes_json_and_markdown(self) -> None:
        fake_mod = types.ModuleType("intelligence.continual_benchmark")

        class _FakeScorecard:
            def __init__(self, seed: int | None, fast: bool) -> None:
                self.seed = seed
                self.fast = fast

            def to_dict(self) -> dict:
                return {"seed": self.seed, "fast": self.fast, "status": "ok"}

        def _fake_run(*, seed: int = 42, fast_mode: bool = False) -> _FakeScorecard:
            return _FakeScorecard(seed=seed, fast=fast_mode)

        def _fake_md(scorecard: _FakeScorecard) -> str:
            return f"# Scorecard\n- seed: {scorecard.seed}\n- fast: {scorecard.fast}\n"

        fake_mod.run_v05_continual_evaluation = _fake_run  # type: ignore[attr-defined]
        fake_mod.format_scorecard_markdown = _fake_md  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory() as tmp:
            json_out = Path(tmp) / "scorecard.json"
            md_out = Path(tmp) / "scorecard.md"
            with mock.patch.dict(sys.modules, {"intelligence.continual_benchmark": fake_mod}):
                code, out, err = _run_cli(
                    [
                        "evaluate",
                        "--output",
                        str(json_out),
                        "--markdown",
                        str(md_out),
                        "--seed",
                        "7",
                        "--fast",
                    ]
                )
            self.assertEqual(code, 0, msg=err)
            res = json.loads(out)
            self.assertTrue(res["ok"])
            self.assertEqual(res["scorecard"]["seed"], 7)
            self.assertTrue(res["scorecard"]["fast"])
            self.assertEqual(json.loads(json_out.read_text(encoding="utf-8"))["seed"], 7)
            self.assertIn("- fast: True", md_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
