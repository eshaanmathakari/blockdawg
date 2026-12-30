"""Comprehensive unit tests for BlockDawg Phase 2 Historical Incident Corpus."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from corpus.loader import (
    DEFAULT_DATA_DIR,
    DEFAULT_MANIFEST_PATH,
    convert_to_observatory_dict,
    get_incident,
    load_corpus,
    load_manifest,
)
from corpus.schema import (
    CANONICAL_VECTOR_IDS,
    CORPUS_MANIFEST_VERSION,
    CORPUS_RECORD_VERSION,
    TIER_EXPECTED_COUNTS,
    TIERS,
    compute_content_sha256,
    validate_record,
)
from corpus.validator import (
    build_manifest_dict,
    check_duplicates,
    validate_corpus,
    write_manifest,
)


def _resign(record: dict) -> dict:
    out = copy.deepcopy(record)
    out["content_sha256"] = compute_content_sha256(out)
    return out


class TestCorpusIntegrity(unittest.TestCase):
    def test_full_corpus_valid_and_zero_synthetic(self) -> None:
        report = validate_corpus()
        self.assertTrue(report.ok, f"Unexpected issues: {[i.to_dict() for i in report.issues]}")
        self.assertEqual(report.total_incidents, 100)
        self.assertEqual(report.synthetic_incidents, 0)
        self.assertEqual(report.duplicate_count, 0)
        self.assertTrue(report.manifest_ok)
        self.assertTrue(report.reproducibility_ok)
        self.assertEqual(report.stats["tier_counts"], TIER_EXPECTED_COUNTS)

    def test_load_corpus_tier_filtering_and_lookup(self) -> None:
        all_recs = load_corpus()
        self.assertEqual(len(all_recs), 100)
        for tier in TIERS:
            tier_recs = load_corpus(tier=tier)
            self.assertEqual(len(tier_recs), TIER_EXPECTED_COUNTS[tier])
            self.assertTrue(all(r["tier"] == tier for r in tier_recs))
        with self.assertRaises(ValueError):
            load_corpus(tier="tier_999")

        euler = get_incident("hist-euler-2023")
        self.assertIsNotNone(euler)
        assert euler is not None
        self.assertEqual(euler["protocol"], "Euler Finance")
        self.assertEqual(euler["protocol_family"], "euler")
        self.assertGreaterEqual(len(euler["revisions"]), 3)
        self.assertIsNone(get_incident("hist-does-not-exist-9999"))

    def test_canonical_vectors_match_observatory_taxonomy(self) -> None:
        from observatory.taxonomy import CANONICAL_VECTOR_IDS as OBS_VECTORS

        self.assertEqual(CANONICAL_VECTOR_IDS, OBS_VECTORS)

    def test_manifest_structure_and_reproducibility(self) -> None:
        manifest = load_manifest()
        rebuilt = build_manifest_dict()
        self.assertEqual(manifest["manifest_version"], CORPUS_MANIFEST_VERSION)
        self.assertEqual(manifest["schema_version"], CORPUS_RECORD_VERSION)
        self.assertEqual(manifest["total_incidents"], 100)
        self.assertEqual(manifest["synthetic_incidents"], 0)
        self.assertEqual(manifest["tier_counts"], TIER_EXPECTED_COUNTS)
        self.assertEqual(len(manifest["records"]), 100)
        self.assertEqual(manifest, rebuilt)
        self.assertEqual(manifest["manifest_sha256"], rebuilt["manifest_sha256"])

    def test_no_floats_in_any_monetary_field(self) -> None:
        for rec in load_corpus():
            for cl in rec["original_reported_claims"]:
                self.assertNotIsInstance(cl["amount_usd_exact"], float)
            rec_amt = rec["independently_reconciled_amounts"]
            self.assertNotIsInstance(rec_amt["confirmed_loss_usd_exact"], float)
            self.assertNotIsInstance(rec["recovery_info"]["recovered_usd_exact"], float)

    def test_tamper_detection_record_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            tmp_data = tmp_root / "data"
            shutil.copytree(DEFAULT_DATA_DIR, tmp_data)
            tmp_manifest = tmp_root / "manifest.json"
            shutil.copy2(DEFAULT_MANIFEST_PATH, tmp_manifest)

            t10_path = tmp_data / "tier_10_flagship.json"
            recs = json.loads(t10_path.read_text(encoding="utf-8"))
            # Mutate 1 field without updating content_sha256
            recs[0]["title"] = "Tampered title"
            t10_path.write_text(json.dumps(recs, indent=2) + "\n", encoding="utf-8")

            report = validate_corpus(data_dir=tmp_data, manifest_path=tmp_manifest)
            self.assertFalse(report.ok)
            codes = {i.code for i in report.issues}
            self.assertIn("schema_violation", codes)
            self.assertIn("manifest_drift", codes)
            self.assertTrue(any("content_sha256 mismatch" in i.message for i in report.issues))

    def test_tamper_detection_manifest_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            tmp_data = tmp_root / "data"
            shutil.copytree(DEFAULT_DATA_DIR, tmp_data)
            tmp_manifest = tmp_root / "manifest.json"
            m = write_manifest(data_dir=tmp_data, manifest_path=tmp_manifest)
            m["manifest_sha256"] = "0" * 64
            tmp_manifest.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")

            report = validate_corpus(data_dir=tmp_data, manifest_path=tmp_manifest)
            self.assertFalse(report.ok)
            self.assertFalse(report.manifest_ok)
            self.assertIn("manifest_sha256_mismatch", {i.code for i in report.issues})

    def test_duplicate_detection_id_proto_date_and_tx(self) -> None:
        base = get_incident("hist-euler-2023")
        assert base is not None
        dup_id = copy.deepcopy(base)
        issues = check_duplicates([base, dup_id])
        codes = {i.code for i in issues}
        self.assertIn("duplicate_incident_id", codes)
        self.assertIn("duplicate_protocol_date", codes)

        other_id_same_tx = _resign(
            {
                **copy.deepcopy(base),
                "incident_id": "hist-euler-copy-2023",
                "event_chronology": {**base["event_chronology"], "event_date": "2023-03-14"},
            }
        )
        tx_issues = check_duplicates([base, other_id_same_tx])
        self.assertIn("duplicate_tx_hash", {i.code for i in tx_issues})

    def test_retrospective_reference_rejection_rules(self) -> None:
        base = get_incident("hist-euler-2023")
        assert base is not None

        # Case 1: is_retrospective=False with publication_time=None
        bad1 = copy.deepcopy(base)
        bad1["primary_references"][0]["is_retrospective"] = False
        bad1["primary_references"][0]["publication_time"] = None
        bad1 = _resign(bad1)
        errs1 = validate_record(bad1)
        self.assertTrue(any("requires non-null publication_time" in e for e in errs1), errs1)

        # Case 2: is_retrospective=False with publication_time BEFORE event_time
        bad2 = copy.deepcopy(base)
        bad2["primary_references"][0]["is_retrospective"] = False
        bad2["primary_references"][0]["publication_time"] = "2023-03-13T08:00:00Z"
        bad2 = _resign(bad2)
        errs2 = validate_record(bad2)
        self.assertTrue(any("precedes event_time" in e for e in errs2), errs2)

        # Case 3: inherently retrospective source_kind masquerading as contemporaneous
        bad3 = copy.deepcopy(base)
        bad3["primary_references"][0]["source_kind"] = "rekt_article"
        bad3["primary_references"][0]["is_retrospective"] = False
        bad3["primary_references"][0]["publication_time"] = "2023-03-14T00:00:00Z"
        bad3 = _resign(bad3)
        errs3 = validate_record(bad3)
        self.assertTrue(any("cannot have is_retrospective=false" in e for e in errs3), errs3)

    def test_float_bool_int_rejection_on_monetary_fields(self) -> None:
        base = get_incident("hist-euler-2023")
        assert base is not None

        for bad_val in (197000000.0, 197000000, True):
            mut = copy.deepcopy(base)
            mut["original_reported_claims"][0]["amount_usd_exact"] = bad_val
            mut = _resign(mut)
            errs = validate_record(mut)
            self.assertTrue(any("forbidden for monetary amounts" in e for e in errs), (bad_val, errs))

        mut_rec = copy.deepcopy(base)
        mut_rec["independently_reconciled_amounts"]["confirmed_loss_usd_exact"] = 123.45
        mut_rec = _resign(mut_rec)
        self.assertTrue(any("float values are forbidden" in e for e in validate_record(mut_rec)))

        mut_cov = copy.deepcopy(base)
        mut_cov["recovery_info"]["recovered_usd_exact"] = 100.0
        mut_cov = _resign(mut_cov)
        self.assertTrue(any("float values are forbidden" in e for e in validate_record(mut_cov)))

    def test_null_without_gap_rejection(self) -> None:
        base = get_incident("hist-wormhole-2022")
        assert base is not None

        for required_gap in (
            "event_time_unverified",
            "observation_time_unverified",
            "earliest_verifiable_disclosure_time_unverified",
            "contemporaneous_disclosure_missing",
            "independent_onchain_reconciliation_pending",
            "onchain_evidence_unpinned",
        ):
            mut = copy.deepcopy(base)
            mut["evidence_gaps"] = [g for g in mut["evidence_gaps"] if g != required_gap]
            mut = _resign(mut)
            errs = validate_record(mut)
            self.assertTrue(any(required_gap in e for e in errs), (required_gap, errs))

    def test_historical_verified_gate_and_synthetic_rejection(self) -> None:
        base = get_incident("hist-euler-2023")
        assert base is not None

        # Cannot claim historical_verified without contemporaneous disclosure
        bad_ver = copy.deepcopy(base)
        bad_ver["provenance"] = "historical_verified"
        bad_ver = _resign(bad_ver)
        errs = validate_record(bad_ver)
        self.assertTrue(any("is_retrospective=false" in e for e in errs), errs)

        # Cannot use synthetic provenance
        bad_syn = copy.deepcopy(base)
        bad_syn["provenance"] = "synthetic_fixture"
        bad_syn = _resign(bad_syn)
        errs_syn = validate_record(bad_syn)
        self.assertTrue(any("synthetic provenance is strictly forbidden" in e for e in errs_syn), errs_syn)

        # Valid historical_verified record passes when BOTH gates satisfied
        good_ver = copy.deepcopy(base)
        good_ver["provenance"] = "historical_verified"
        good_ver["primary_references"][0]["is_retrospective"] = False
        good_ver["primary_references"][0]["publication_time"] = "2023-03-13T10:00:00Z"
        good_ver["evidence_gaps"] = [
            g for g in good_ver["evidence_gaps"] if g != "contemporaneous_disclosure_missing"
        ]
        good_ver = _resign(good_ver)
        self.assertEqual(validate_record(good_ver), [])

    def test_convert_to_observatory_dict_roundtrip(self) -> None:
        from observatory.incident_model import IncidentRecord, verify_record_pin

        for iid in ("hist-euler-2023", "hist-bybit-2025", "hist-cetus-2025"):
            rec = get_incident(iid)
            assert rec is not None
            obs_dict = convert_to_observatory_dict(rec)
            self.assertEqual(obs_dict["schema_version"], "incident-record/2")
            self.assertEqual(obs_dict["financial_impact"]["confirmed_loss_usd_exact"], "0.00")
            self.assertEqual(obs_dict["coverage"]["status"], "partial")
            self.assertTrue(verify_record_pin(obs_dict))
            parsed = IncidentRecord.from_dict(obs_dict)
            self.assertEqual(parsed.incident_id, iid)
            self.assertEqual(parsed.metadata["protocol_family"], rec["protocol_family"])
            self.assertTrue(verify_record_pin(parsed))

    def test_cli_commands_succeed(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        for subcmd in ("validate", "stats", "check-duplicates"):
            proc = subprocess.run(
                [sys.executable, "-B", "-S", "-m", "corpus.cli", subcmd],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{subcmd} failed: {proc.stderr}\n{proc.stdout}")


if __name__ == "__main__":
    unittest.main()
