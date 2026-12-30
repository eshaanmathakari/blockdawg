"""Unit & anti-shortcut tests for the v0.5 blind & continual learning eval dataset."""

from __future__ import annotations

from collections import Counter
import re
import unittest

from intelligence.eval_dataset import (
    ATTACK_FAMILIES,
    BALANCED_CHAIN_IDS,
    DATASET_MANIFEST_VERSION,
    REGIME_SHIFT_TYPES,
    SHARED_NUMERIC_FEATURE_KEYS,
    WAVE_WINDOWS,
    build_v05_eval_dataset,
    load_blind_corpus_chronological_splits,
    verify_dataset_anti_leakage,
)
from intelligence.eval_metrics import compute_auroc
from intelligence.features import assert_blind_observation_clean

_OPAQUE_OBS_RE = re.compile(r"^obs_[0-9a-f]{12}$")
_OPAQUE_SUBJ_RE = re.compile(r"^subj_[0-9a-f]{10}$")
_OPAQUE_ENV_RE = re.compile(r"^env_[0-9a-f]{12}$")
_OPAQUE_NODE_RE = re.compile(r"^node_[0-9a-f]{8}$")

_FORBIDDEN_GIVEAWAY_TOKENS = {
    "invar:deficit",
    "invar:conserved",
    "egress:fresh_wallet",
    "egress:mixer_hop",
    "egress:known_treasury",
}


class TestV05EvalDataset(unittest.TestCase):
    def test_deterministic_manifest_sha256(self) -> None:
        d1 = build_v05_eval_dataset()
        d2 = build_v05_eval_dataset()
        self.assertEqual(d1.schema_version, DATASET_MANIFEST_VERSION)
        self.assertEqual(d1.manifest_sha256, d2.manifest_sha256)
        self.assertEqual(len(d1.manifest_sha256), 64)

    def test_zero_leakage_across_all_observations(self) -> None:
        ds = build_v05_eval_dataset()
        audit = verify_dataset_anti_leakage(ds)
        self.assertTrue(audit["ok"], f"Leakage audit failed: {audit['errors']}")
        self.assertTrue(audit["disjoint_splits_ok"])
        self.assertEqual(
            audit["observations_audited"],
            len(ds.all_blind_cases()) + len(ds.corpus_blind_cases),
        )
        for case in ds.behavioral_cases:
            self.assertEqual(
                set(case.observation.numeric_features.keys()),
                set(SHARED_NUMERIC_FEATURE_KEYS),
            )
            assert_blind_observation_clean(case.observation)

    def test_opaque_ids_and_neutral_tokens_and_edges(self) -> None:
        ds = build_v05_eval_dataset()
        for case in ds.all_blind_cases():
            obs = case.observation
            self.assertRegex(obs.observation_id, _OPAQUE_OBS_RE, f"Non-opaque obs_id: {obs.observation_id}")
            self.assertRegex(obs.subject_id, _OPAQUE_SUBJ_RE, f"Non-opaque subject_id: {obs.subject_id}")
            for eid in obs.envelope_ids:
                self.assertRegex(eid, _OPAQUE_ENV_RE, f"Non-opaque env_id: {eid}")
            for tok in obs.sequence_tokens:
                self.assertNotIn(tok, _FORBIDDEN_GIVEAWAY_TOKENS)
                self.assertTrue(tok.startswith("op:"), f"Unexpected non-neutral token: {tok}")
            for edge in obs.graph_edges:
                for end in (edge["source"], edge["target"]):
                    if end != obs.subject_id:
                        self.assertRegex(end, _OPAQUE_NODE_RE, f"Non-opaque graph node: {end}")

    def test_no_single_feature_shortcut_and_balanced_chains(self) -> None:
        ds = build_v05_eval_dataset()
        y_true = [1 if c.is_attack else 0 for c in ds.behavioral_cases]
        max_sep = 0.0
        max_feat = ""
        for fk in SHARED_NUMERIC_FEATURE_KEYS:
            vals = [c.observation.numeric_features[fk] for c in ds.behavioral_cases]
            auc = compute_auroc(y_true, vals)
            self.assertIsNotNone(auc)
            assert auc is not None
            sep = max(auc, 1.0 - auc)
            if sep > max_sep:
                max_sep = sep
                max_feat = fk
        self.assertLess(
            max_sep,
            0.97,
            f"Single feature {max_feat!r} too separable (max(AUROC, 1-AUROC)={max_sep:.4f})",
        )

        # Balanced chain_id across {1, 42161, 56} for BOTH attacks and benign/regime-shift
        atk_chains = Counter(c.observation.chain_id for c in ds.behavioral_cases if c.is_attack)
        ben_chains = Counter(c.observation.chain_id for c in ds.behavioral_cases if not c.is_attack)
        self.assertEqual(set(atk_chains.keys()), set(BALANCED_CHAIN_IDS))
        self.assertEqual(set(ben_chains.keys()), set(BALANCED_CHAIN_IDS))

        # No reported_delta_base_units == "0" shortcut
        ben_nonzero_delta = sum(
            1 for c in ds.behavioral_cases
            if not c.is_attack and c.observation.exact_amounts.get("reported_delta_base_units", "0") != "0"
        )
        self.assertGreater(ben_nonzero_delta, 15)

        # Contradiction cases carry identical neutral sequences for both classes
        ctr_seqs = {c.observation.sequence_tokens for c in ds.contradiction_cases}
        self.assertEqual(len(ctr_seqs), 1)

    def test_balanced_classes_regime_shifts_and_abstention(self) -> None:
        ds = build_v05_eval_dataset()
        ps = ds.provenance_summary
        self.assertEqual(ps["behavioral_attacks"], 77)
        self.assertEqual(ps["behavioral_benign_normal"], 84)
        self.assertEqual(ps["behavioral_benign_regime_shifts"], 32)
        self.assertEqual(ps["abstention_true"], 12)
        self.assertEqual(ps["abstention_false"], 12)
        self.assertEqual(ps["contradiction_true"], 4)
        self.assertEqual(ps["contradiction_total"], 8)
        self.assertEqual(ps["live_mainnet_observed_count"], 0)
        self.assertFalse(ps["demonstrates_real_world_mainnet_accuracy"])

        shift_types = {c.regime_shift_type for c in ds.behavioral_cases if c.is_regime_shift}
        self.assertEqual(shift_types, set(REGIME_SHIFT_TYPES))

    def test_lofo_splits_exclude_held_out_family_from_train(self) -> None:
        ds = build_v05_eval_dataset()
        for fam in ATTACK_FAMILIES:
            split = ds.get_lofo_split(fam)
            self.assertTrue(split["eval_novel"])
            self.assertTrue(split["eval_benign"])
            self.assertTrue(split["eval_regime_shift"])
            train_fams = {c.attack_family for c in split["train"] if c.attack_family}
            self.assertNotIn(fam, train_fams)
            self.assertTrue(all(not c.is_regime_shift for c in split["train"]))
            self.assertTrue(all(c.attack_family == fam for c in split["eval_novel"]))

    def test_four_chronological_waves_and_research_gating(self) -> None:
        ds = build_v05_eval_dataset()
        for wid, (w_start, w_end) in WAVE_WINDOWS.items():
            ws = ds.get_wave_split(wid)
            self.assertTrue(ws["train"], f"{wid} missing train")
            self.assertTrue(ws["retention"], f"{wid} missing retention")
            self.assertTrue(ws["probe"], f"{wid} missing probe")
            for cases in ws.values():
                for c in cases:
                    self.assertGreaterEqual(c.observation.observation_time, w_start)
                    self.assertLessEqual(c.observation.observation_time, w_end)

        w0_end = WAVE_WINDOWS["W0"][1]
        w3_end = WAVE_WINDOWS["W3"][1]
        docs_w0 = ds.get_research_as_of(w0_end)
        docs_w3 = ds.get_research_as_of(w3_end)
        self.assertEqual(len(docs_w0), 2)
        self.assertEqual(len(docs_w3), 8)
        self.assertTrue(all(d.publication_time is not None and d.publication_time <= w0_end for d in docs_w0))
        self.assertTrue(all(not d.temporal_gate_blocked for d in docs_w3))
        docs_far = ds.get_research_as_of(2_000_000_000)
        self.assertEqual(len(docs_far), 8)

    def test_chronological_splits_monotonic(self) -> None:
        ds = build_v05_eval_dataset()
        cs = ds.get_chronological_splits()
        max_train = max(c.observation.observation_time for c in cs["train_W0_W1"])
        min_val = min(c.observation.observation_time for c in cs["val_W2"])
        max_val = max(c.observation.observation_time for c in cs["val_W2"])
        min_test = min(c.observation.observation_time for c in cs["test_W3"])
        self.assertLess(max_train, min_val)
        self.assertLess(max_val, min_test)

    def test_real_corpus_blind_chronological_splits(self) -> None:
        cases = load_blind_corpus_chronological_splits(anonymize_protocol=True)
        self.assertEqual(len(cases), 100)
        by_split: dict[str, int] = {}
        for c in cases:
            by_split[c.split] = by_split.get(c.split, 0) + 1
            assert_blind_observation_clean(c.observation)
            self.assertEqual(c.provenance_class, "historical_behavioral_reconstruction")
        self.assertEqual(by_split["train_le_2022"], 48)
        self.assertEqual(by_split["val_2023"], 18)
        self.assertEqual(by_split["test_2024_2025"], 34)
        self.assertEqual(sum(1 for c in cases if c.has_onchain_pointers), 9)

    def test_provenance_tamper_fails_verification(self) -> None:
        ds = build_v05_eval_dataset()
        tampered = type(ds)(**{**ds.__dict__, "manifest_sha256": "0" * 64})
        audit = verify_dataset_anti_leakage(tampered)
        self.assertFalse(audit["ok"])
        self.assertTrue(any("manifest_sha256" in e for e in audit["errors"]))


if __name__ == "__main__":
    unittest.main()
