"""Deterministic offline unit tests for tracer/real_scorecard.py."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

try:
    from real_scorecard import (
        ANSWER_KEY_VERSION,
        REPORT_VERSION,
        SCORECARD_VERSION,
        build_ronin_ground_truth,
        canonical_json,
        render_markdown,
        score_report,
        sha256_hex,
        validate_answer_key,
        verify_scorecard_pin,
    )
except ModuleNotFoundError:
    from tracer.real_scorecard import (
        ANSWER_KEY_VERSION,
        REPORT_VERSION,
        SCORECARD_VERSION,
        build_ronin_ground_truth,
        canonical_json,
        render_markdown,
        score_report,
        sha256_hex,
        validate_answer_key,
        verify_scorecard_pin,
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


def _sample_key() -> dict:
    key = {
        "version": ANSWER_KEY_VERSION,
        "incidentId": "sample-hack-2022",
        "keySetId": "heldout-key-1",
        "frozenAt": "2026-12-22T00:00:00Z",
        "chainId": 1,
        "asset": "ETH",
        "seedPrincipalRaw": "1000",
        "sources": ["https://example.org/answer-key"],
        "groundTruthTerminals": [
            {
                "address": _addr(10),
                "category": "mixer",
                "label": "Mixer A",
                "source": "https://example.org/mixer-a",
                "date": "2022-03-23",
            },
            {
                "address": _addr(20),
                "category": "exchange",
                "label": "Exchange B",
                "source": "https://example.org/exchange-b",
                "date": "2022-03-23",
            },
        ],
        "groundTruthIntermediates": [
            {
                "address": _addr(1),
                "label": "Exploiter",
                "source": "https://ofac.treasury.gov/recent-actions/20220422",
                "date": "2022-04-22",
            },
            {
                "address": _addr(2),
                "label": "Hop Wallet",
                "source": "https://ofac.treasury.gov/recent-actions/20220422",
                "date": "2022-04-22",
            },
        ],
        "externalSanityCheck": {
            "source": "External Dataset",
            "url": "https://example.org/dataset",
            "totalOutflowRawOrUsd": None,
            "unit": "count",
            "addressCount": 10,
            "transferCount": 40,
            "tolerancePct": 20,
        },
    }
    return _pin(key, "answerKeySha256")


def _sample_report(
    *,
    label_set_ids: list[str] | None = None,
    label_sources: list[str] | None = None,
    term_source: str = "https://independent.example/labels",
    term_category: str = "mixer",
    edge_count: int = 35,
) -> dict:
    edges = [
        {
            "tx": _tx(i + 1),
            "block": 100 + i,
            "location": "outer",
            "from": _addr(1 if i == 0 else 2),
            "to": _addr(2 if i == 0 else 10),
            "asset": "ETH",
            "raw": "20",
            "fifoTaintedRaw": "20",
            "haircutTaintedFraction": "20",
            "hop": 1 if i == 0 else 2,
        }
        for i in range(edge_count)
    ]
    report = {
        "version": REPORT_VERSION,
        "sliceSha256": "a" * 64,
        "chainId": 1,
        "asset": "ETH",
        "seedPrincipalRaw": "1000",
        "labelSetIds": label_set_ids if label_set_ids is not None else ["independent-labels-v1"],
        "labelSources": label_sources if label_sources is not None else [term_source],
        "methods": {
            "fifo": {
                "conserved": True,
                "terminals": [
                    {
                        "address": _addr(10),
                        "label": "Mixer A",
                        "category": term_category,
                        "source": term_source,
                        "date": "2022-03-23",
                        "labelSetId": (label_set_ids or ["independent-labels-v1"])[0],
                        "amountRaw": "600",
                    }
                ],
                "coverageGaps": {
                    "unserved_by_rpc": {"totalRaw": "200", "accounts": [{"address": _addr(9), "amountRaw": "200"}]},
                    "unknown_service": {"totalRaw": "0", "accounts": []},
                    "still_in_wallet": {"totalRaw": "150", "accounts": [{"address": _addr(2), "amountRaw": "150"}]},
                    "hop_limit": {"totalRaw": "0", "accounts": []},
                    "gas_fees": {"totalRaw": "50"},
                    "out_of_coverage_chain": {"totalRaw": "0", "accounts": []},
                },
                "edges": edges,
            },
            "haircut": {
                "conserved": True,
                "terminals": [
                    {
                        "address": _addr(10),
                        "label": "Mixer A",
                        "category": term_category,
                        "source": term_source,
                        "date": "2022-03-23",
                        "labelSetId": (label_set_ids or ["independent-labels-v1"])[0],
                        "amountRaw": "450",
                    }
                ],
                "coverageGaps": {
                    "unserved_by_rpc": {"totalRaw": "200", "accounts": [{"address": _addr(9), "amountRaw": "200"}]},
                    "unknown_service": {"totalRaw": "0", "accounts": []},
                    "still_in_wallet": {"totalRaw": "300", "accounts": [{"address": _addr(2), "amountRaw": "300"}]},
                    "hop_limit": {"totalRaw": "0", "accounts": []},
                    "gas_fees": {"totalRaw": "50"},
                    "out_of_coverage_chain": {"totalRaw": "0", "accounts": []},
                },
                "edges": edges,
            },
        },
    }
    return _pin(report, "reportSha256")


class RealScorecardTests(unittest.TestCase):
    def test_fifo_and_haircut_exact_metrics_and_audit_sample(self) -> None:
        key = _sample_key()
        report = _sample_report()
        card = score_report(report, key)

        self.assertEqual(card["version"], SCORECARD_VERSION)
        self.assertTrue(verify_scorecard_pin(card))
        self.assertFalse(card["circularity"]["circularLabelsDetected"])
        self.assertEqual(card["falseAttributionCount"], 0)

        # FIFO: 600/1000 = 3/5 (60.0000%) >= 50% milestone
        fifo = card["methods"]["fifo"]
        self.assertEqual(fifo["valueWeightedTerminalCoverage"]["fraction"], "3/5")
        self.assertEqual(fifo["valueWeightedTerminalCoverage"]["percent"], "60.0000%")
        self.assertTrue(fifo["valueWeightedTerminalCoverage"]["meets50PctMilestone"])
        self.assertEqual(fifo["groundTruthTerminalCoverage"]["nonCircular"]["fraction"], "3/5")
        self.assertEqual(fifo["endpointRecall"]["nonCircular"]["fraction"], "1/2")
        self.assertEqual(fifo["intermediateClusterRecall"]["fraction"], "1/1")
        self.assertTrue(fifo["accountingCheck"])

        # Haircut: 450/1000 = 9/20 (45.0000%) < 50% milestone
        hc = card["methods"]["haircut"]
        self.assertEqual(hc["valueWeightedTerminalCoverage"]["fraction"], "9/20")
        self.assertFalse(hc["valueWeightedTerminalCoverage"]["meets50PctMilestone"])
        self.assertTrue(hc["accountingCheck"])

        # Sanity check flags >20% addressCount gap (4 vs 10 = 60%) while transferCount (35 vs 40 = 12.5%) passes.
        sanity = card["externalSanity"]
        self.assertTrue(sanity["needsExplanation"])
        by_metric = {c["metric"]: c for c in sanity["checks"]}
        self.assertFalse(by_metric["addressCount"]["withinTolerance"])
        self.assertTrue(by_metric["transferCount"]["withinTolerance"])

        # Deterministic 30-edge audit sample.
        self.assertEqual(len(card["sampleAuditEdges"]), 30)
        card2 = score_report(report, key)
        self.assertEqual(card["sampleAuditEdges"], card2["sampleAuditEdges"])
        self.assertEqual(card["scorecardSha256"], card2["scorecardSha256"])

        # Tamper invalidates scorecard pin.
        bad = dict(card, falseAttributionCount=99)
        self.assertFalse(verify_scorecard_pin(bad))

        md = render_markdown(card)
        self.assertIn("60.0000%", md)
        self.assertIn("45.0000%", md)

    def test_anti_circularity_splits_overall_vs_non_circular(self) -> None:
        key = _sample_key()
        report = _sample_report(
            label_set_ids=["heldout-key-1"],
            label_sources=["https://example.org/mixer-a/"],
            term_source="https://example.org/mixer-a/",
        )
        card = score_report(report, key)
        self.assertTrue(card["circularity"]["circularLabelsDetected"])
        self.assertEqual(card["circularity"]["overlappingKeySetIds"], ["heldout-key-1"])
        self.assertEqual(len(card["circularity"]["overlappingSources"]), 1)

        fifo = card["methods"]["fifo"]
        self.assertEqual(fifo["groundTruthTerminalCoverage"]["overall"]["fraction"], "3/5")
        self.assertEqual(fifo["groundTruthTerminalCoverage"]["nonCircular"]["fraction"], "0/1")
        self.assertEqual(fifo["endpointRecall"]["overall"]["fraction"], "1/2")
        self.assertEqual(fifo["endpointRecall"]["nonCircular"]["fraction"], "0/1")
        self.assertEqual(fifo["endpointRecall"]["circularTerminals"], [_addr(10)])

    def test_false_attribution_detection(self) -> None:
        key = _sample_key()
        # Unsourced terminal flagged across both FIFO and Haircut.
        unsourced = _sample_report(term_source="http://insecure.invalid")
        c1 = score_report(unsourced, key)
        self.assertEqual(c1["falseAttributionCount"], 2)
        self.assertEqual(c1["falseAttributions"][0]["reason"], "unsourced_terminal")

        # Category contradiction flagged across both FIFO and Haircut.
        contradict = _sample_report(term_category="exchange")
        c2 = score_report(contradict, key)
        self.assertEqual(c2["falseAttributionCount"], 2)
        self.assertEqual(c2["falseAttributions"][0]["reason"], "category_contradiction")

    def test_ronin_key_generator_and_cli(self) -> None:
        principal_wei = str(173600 * 10**18)
        key = build_ronin_ground_truth(principal_wei)
        norm, digest = validate_answer_key(key)
        self.assertEqual(digest, key["answerKeySha256"])
        self.assertEqual(norm["chainId"], 1)
        self.assertEqual(len(norm["groundTruthTerminals"]), 7)
        self.assertEqual(len(norm["groundTruthIntermediates"]), 8)

        with tempfile.TemporaryDirectory() as tmp:
            kpath = Path(tmp) / "ronin-key.json"
            rpath = Path(tmp) / "report.json"
            spath = Path(tmp) / "scorecard.json"

            p1 = subprocess.run(
                [
                    sys.executable, "-B", "-S", "-m", "tracer.real_scorecard",
                    "--write-ronin-key", str(kpath),
                    "--seed-principal-raw", principal_wei,
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            loaded = json.loads(kpath.read_text(encoding="utf-8"))
            self.assertEqual(loaded["answerKeySha256"], key["answerKeySha256"])

            # Score a minimal Ronin-matching report via CLI.
            report = {
                "version": REPORT_VERSION,
                "sliceSha256": "b" * 64,
                "chainId": 1,
                "asset": "ETH",
                "seedPrincipalRaw": principal_wei,
                "labelSetIds": ["indep-tc-labels"],
                "labelSources": ["https://github.com/dawsbot/eth-labels"],
                "methods": {
                    "fifo": {
                        "conserved": True,
                        "terminals": [{
                            "address": "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b",
                            "label": "Tornado Cash: Router",
                            "category": "mixer",
                            "source": "https://github.com/dawsbot/eth-labels",
                            "date": "2022-03-23",
                            "labelSetId": "indep-tc-labels",
                            "amountRaw": str(100000 * 10**18),
                        }],
                        "coverageGaps": {
                            "unserved_by_rpc": {"totalRaw": str(73600 * 10**18), "accounts": []},
                        },
                        "edges": [],
                    },
                    "haircut": {
                        "conserved": True,
                        "terminals": [{
                            "address": "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b",
                            "label": "Tornado Cash: Router",
                            "category": "mixer",
                            "source": "https://github.com/dawsbot/eth-labels",
                            "date": "2022-03-23",
                            "labelSetId": "indep-tc-labels",
                            "amountRaw": str(100000 * 10**18),
                        }],
                        "coverageGaps": {
                            "unserved_by_rpc": {"totalRaw": str(73600 * 10**18), "accounts": []},
                        },
                        "edges": [],
                    },
                },
            }
            rpath.write_text(json.dumps(_pin(report, "reportSha256")), encoding="utf-8")
            p2 = subprocess.run(
                [
                    sys.executable, "-B", "-S", "-m", "tracer.real_scorecard",
                    "score", "--report", str(rpath), "--key", str(kpath), "--out", str(spath),
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            scored = json.loads(spath.read_text(encoding="utf-8"))
            self.assertTrue(verify_scorecard_pin(scored))
            self.assertTrue(scored["methods"]["fifo"]["valueWeightedTerminalCoverage"]["meets50PctMilestone"])
            self.assertEqual(scored["methods"]["fifo"]["endpointRecall"]["nonCircular"]["fraction"], "1/7")

    def test_path_independent_scorecard_pin(self) -> None:
        key = _sample_key()
        report = _sample_report()
        c1 = score_report(report, key, report_path="/tmp/dir-a/r.json", key_path="/tmp/dir-a/k.json")
        c2 = score_report(report, key, report_path="/var/other/rep.json", key_path="/opt/keys/key.json")
        self.assertEqual(c1["scorecardSha256"], c2["scorecardSha256"])
        self.assertNotEqual(c1["reproduceCommand"], c2["reproduceCommand"])
        self.assertTrue(verify_scorecard_pin(c1))
        self.assertTrue(verify_scorecard_pin(c2))


if __name__ == "__main__":
    unittest.main()
