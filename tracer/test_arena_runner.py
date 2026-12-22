"""Offline unit tests for tracer/arena_runner.py."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

try:
    from arena_runner import (
        ARENA_SCORECARD_VERSION,
        render_arena_markdown,
        run_arena,
        verify_arena_pin,
    )
    from real_scorecard import (
        ANSWER_KEY_VERSION,
        REPORT_VERSION,
        canonical_json,
        sha256_hex,
    )
except ModuleNotFoundError:
    from tracer.arena_runner import (
        ARENA_SCORECARD_VERSION,
        render_arena_markdown,
        run_arena,
        verify_arena_pin,
    )
    from tracer.real_scorecard import (
        ANSWER_KEY_VERSION,
        REPORT_VERSION,
        canonical_json,
        sha256_hex,
    )


def _addr(n: int) -> str:
    return "0x" + format(n, "040x")


def _tx(n: int) -> str:
    return "0x" + format(n, "064x")


def _pin(doc: dict, field: str) -> dict:
    out = dict(doc)
    out.pop(field, None)
    out[field] = sha256_hex(canonical_json(out))
    return out


class ArenaRunnerTests(unittest.TestCase):
    def _build_fixture(self, root: Path):
        keys_dir = root / "keys"
        reports_dir = root / "reports"
        keys_dir.mkdir()
        reports_dir.mkdir()

        secret_term = _addr(0xBEEF)
        secret_inter = _addr(0xDEAD)
        key = _pin({
            "version": ANSWER_KEY_VERSION,
            "incidentId": "demo-inc",
            "keySetId": "heldout-key-set",
            "frozenAt": "2026-12-22T00:00:00Z",
            "chainId": 1,
            "asset": "ETH",
            "seedPrincipalRaw": "1000",
            "sources": ["https://example.org/heldout"],
            "groundTruthTerminals": [{
                "address": secret_term,
                "category": "mixer",
                "label": "Secret Mixer",
                "source": "https://example.org/heldout-term",
                "date": "2025-01-01",
            }],
            "groundTruthIntermediates": [{
                "address": secret_inter,
                "label": "Secret Hop",
                "source": "https://example.org/heldout-inter",
                "date": "2025-01-01",
            }],
            "externalSanityCheck": None,
        }, "answerKeySha256")
        (keys_dir / "demo-inc.key.json").write_text(json.dumps(key), encoding="utf-8")

        report = _pin({
            "version": REPORT_VERSION,
            "sliceSha256": "c" * 64,
            "chainId": 1,
            "asset": "ETH",
            "seedBlock": 100,
            "seedPrincipalRaw": "1000",
            "outOfCoverageChains": ["BTC", "TRON"],
            "labelSetIds": ["independent-public-v1"],
            "labelSources": ["https://public-docs.example/mixer"],
            "methods": {
                "fifo": {
                    "conserved": True,
                    "terminals": [{
                        "address": secret_term,
                        "label": "Public Mixer",
                        "category": "mixer",
                        "source": "https://public-docs.example/mixer",
                        "date": "2025-01-01",
                        "labelSetId": "independent-public-v1",
                        "amountRaw": "800",
                        "firstBlock": 112,
                    }],
                    "coverageGaps": {
                        "unserved_by_rpc": {"totalRaw": "200", "accounts": []},
                    },
                    "edges": [{
                        "tx": _tx(1), "block": 105, "location": "outer",
                        "from": _addr(1), "to": secret_inter, "asset": "ETH",
                        "raw": "800", "fifoTaintedRaw": "800", "haircutTaintedFraction": "800", "hop": 1,
                    }],
                },
                "haircut": {
                    "conserved": True,
                    "terminals": [{
                        "address": secret_term,
                        "label": "Public Mixer",
                        "category": "mixer",
                        "source": "https://public-docs.example/mixer",
                        "date": "2025-01-01",
                        "labelSetId": "independent-public-v1",
                        "amountRaw": "750",
                        "firstBlock": 112,
                    }],
                    "coverageGaps": {
                        "unserved_by_rpc": {"totalRaw": "250", "accounts": []},
                    },
                    "edges": [],
                },
            },
        }, "reportSha256")
        rpath = reports_dir / "demo-48h.json"
        rpath.write_text(json.dumps(report), encoding="utf-8")

        manifest = {
            "entries": [{
                "incident_id": "demo-inc",
                "window": "48h",
                "report_path": str(rpath),
                "key_file": "demo-inc.key.json",
            }]
        }
        return keys_dir, manifest, secret_term, secret_inter

    def test_arena_scores_redacts_addresses_and_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            keys_dir, manifest, secret_term, secret_inter = self._build_fixture(Path(tmp))
            doc = run_arena(manifest, keys_dir)

            self.assertEqual(doc["version"], ARENA_SCORECARD_VERSION)
            self.assertTrue(verify_arena_pin(doc))
            self.assertTrue(doc["passedIntegrityGates"])
            self.assertTrue(doc["withinBudget"])

            row = doc["entries"][0]
            self.assertEqual(row["fifoCoveragePct"], "80.0000%")
            self.assertEqual(row["haircutCoveragePct"], "75.0000%")
            self.assertEqual(row["nonCircularGtRecallPct"], "100.0000%")
            self.assertEqual(row["clusterRecallPct"], "100.0000%")
            self.assertEqual(row["firstTerminalBlockDelta"], 12)
            self.assertEqual(row["outOfCoverageChains"], ["BTC", "TRON"])
            self.assertFalse(row["circularLabelsDetected"])
            self.assertEqual(row["falseAttributionCount"], 0)

            # ZERO raw answer-key addresses in emitted JSON or Markdown!
            json_text = json.dumps(doc).lower()
            md_text = render_arena_markdown(doc).lower()
            self.assertNotIn(secret_term, json_text)
            self.assertNotIn(secret_inter, json_text)
            self.assertNotIn(secret_term, md_text)
            self.assertNotIn(secret_inter, md_text)

            # Tampering invalidates pin.
            bad = dict(doc, totalFalseAttributions=5)
            self.assertFalse(verify_arena_pin(bad))

    def test_arena_rejects_key_traversal_and_enforces_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keys_dir, manifest, _, _ = self._build_fixture(root)
            outside = root / "secret.key.json"
            outside.write_text("{}", encoding="utf-8")

            bad_manifest = {"entries": [dict(manifest["entries"][0], key_file="../secret.key.json")]}
            with self.assertRaises(ValueError):
                run_arena(bad_manifest, keys_dir)

            mpath = root / "arena.json"
            opath = root / "scorecard.json"
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable, "-B", "-S", "-m", "tracer.arena_runner",
                    "--manifest", str(mpath),
                    "--keys-dir", str(keys_dir),
                    "--out", str(opath),
                    "--markdown",
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("80.0000%", proc.stdout)
            saved = json.loads(opath.read_text(encoding="utf-8"))
            self.assertTrue(verify_arena_pin(saved))


if __name__ == "__main__":
    unittest.main()
