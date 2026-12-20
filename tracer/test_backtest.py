"""CLI controls for the offline historical backtest. Synthetic inputs only."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from backtest import batch
from benchmark import reference_control
from reporting import WARNING
from test_benchmark import case, tx


class HistoricalSuite(unittest.TestCase):
    def setUp(self):
        d = TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name).resolve()
        (self.root/"sample").mkdir()
        self.address = a = case()
        self.event = e = dict(id="sample", chainId=1, split="development", seedTx=tx(1), start=9,
                              cutoff=12, cutoffUtc="2022-01-01T00:00:00Z", source=a["source"],
                              publicationDate="2022-01-02", support="published-tx",
                              publishedHashes=[tx(2)], negatives=[],
                              events=[dict(a["movements"][0], location="log:1",
                                           terminal=a["movements"][0]["to"])])
        self.report = dict(deepcopy(reference_control(a)), notice=WARNING, version="first-pass-1",
                           terminalEvents=[dict(e["events"][0], confidence="Confirmed", allocated="10")])
        credit = {k: a["seed"][k] for k in ("tx", "location", "raw", "asset", "block")}
        self.entry = dict(id="sample", chainId=1, scope="selected", source=a["source"],
                          credits=[credit], cohort="development", cutoff=12, bridge=False,
                          checker="unsupported", evidence=None)
        self.suite = dict(version="historical-suite/1", cases=[self.entry], reservedCount=3)

    def write(self, name, data):
        b = json.dumps(data, sort_keys=True).encode()
        (self.root/name).write_bytes(b)
        return sha256(b).hexdigest()

    def pin(self):
        self.entry["report"] = self.write("sample/report.json", self.report)
        self.suite["addresses"] = self.write("addresses.json", dict(cases=[self.address]))
        self.suite["events"] = self.write("events.json", dict(version="terminal-events/1", cases=[self.event]))
        return self.write("suite.json", self.suite)

    def run_batch(self):
        return batch(self.root, self.pin())

    def cli(self, pin):
        return subprocess.run([sys.executable, "-B", Path(__file__).with_name("backtest.py"),
                               "--root", self.root, "--pin", pin], capture_output=True, timeout=15)

    def test_full_score_still_unsupported_accounting(self):
        p = self.cli(self.pin())
        self.assertEqual(p.returncode, 2)
        d = json.loads(p.stdout)
        m = d["cases"]["sample"]["metrics"]
        self.assertEqual(m["address"]["endpointRecall"]["fraction"], "1")
        self.assertEqual(m["event"]["material"]["1/ETH"]["fraction"], "1")
        self.assertEqual(m["eventByEvidence"]["published-tx"]["tiers"], {"Confirmed": 1})
        self.assertEqual(d["cases"]["sample"]["accounting"]["status"], "unsupported")
        self.assertEqual(len(d["cohorts"]["development"]["chains"]), 5)
        self.assertEqual(d["reservedCount"], 3)
        self.assertEqual(d["cases"]["sample"]["references"]["events"]["publicationVsCutoffDay"], "later")
        split = d["cohorts"]["development"]["recallByAccounting"]
        self.assertEqual(split["unsupported"]["event"]["fraction"], "1")

    def test_blank(self):
        self.report.update(movements=[], endpoints=[], terminalEvents=[])
        m = self.run_batch()["cohorts"]["development"]["metrics"]
        self.assertEqual(m["address"]["endpointRecall"]["fraction"], "0")
        self.assertEqual(m["event"]["recall"]["fraction"], "0")

    def test_partial_material(self):
        self.report["terminalEvents"][0]["allocated"] = "3"
        e = self.run_batch()["cases"]["sample"]["metrics"]["event"]
        self.assertEqual(e["recall"]["fraction"], "1")
        self.assertEqual(e["material"]["1/ETH"]["fraction"], "3/10")

    def test_missing_checker_manifest_retains_prediction(self):
        self.entry.update(checker="graph", evidence="0"*64)
        c = self.run_batch()["cases"]["sample"]
        self.assertEqual(c["accounting"]["status"], "held")
        self.assertEqual(c["metrics"]["event"]["recall"]["fraction"], "1")

    def test_changed_or_missing_report_preserves_denominator(self):
        pin = self.pin()
        self.write("sample/report.json", {})
        d = batch(self.root, pin)["cohorts"]["development"]
        self.assertEqual(d["reports"], {"invalid-report": 1})
        self.assertEqual(d["metrics"]["event"]["recall"]["fraction"], "0")
        self.entry["report"] = None
        d = batch(self.root, self.write("suite.json", self.suite))["cases"]["sample"]
        self.assertEqual(d["report"], "missing-report")
        self.assertEqual(d["metrics"]["address"]["endpointRecall"]["denominator"], "1")

    def test_mismatched_units(self):
        self.event["events"][0]["asset"] = "BNB"
        with self.assertRaises(ValueError):
            self.run_batch()
        self.event["events"][0]["asset"] = "ETH"
        self.entry["credits"].append(dict(self.entry["credits"][0], tx=tx(7), asset="0x"+"a"*40))
        with self.assertRaises(ValueError):
            self.run_batch()

    def test_later_payment_and_reference(self):
        self.report["movements"][0]["block"] = 13
        self.assertEqual(self.run_batch()["cases"]["sample"]["report"], "invalid-report")
        self.event["events"][0]["block"] = 13
        with self.assertRaises(ValueError):
            self.run_batch()

    def test_reordered_suite_and_null_coverage(self):
        other = deepcopy(self.entry)
        other.update(id="other", chainId=8453, report=None)
        self.suite["cases"].append(other)
        a = self.run_batch()
        self.suite["cases"].reverse()
        b = self.run_batch()
        self.assertNotEqual(a.pop("suiteSHA256"), b.pop("suiteSHA256"))
        self.assertEqual(a, b)
        g = a["cohorts"]["development"]
        self.assertEqual(g["coverage"]["event"]["referencedCases"]["fraction"], "1/2")
        self.assertIsNone(g["chains"]["8453"]["metrics"]["event"]["recall"]["fraction"])

    def test_duplicate_principal_across_groups(self):
        self.suite["cases"].append(dict(self.entry, id="extra", cohort="supplemental", report=None))
        with self.assertRaises(ValueError):
            self.run_batch()

    def test_incident_needs_separate_citation(self):
        self.entry["scope"] = "incident"
        with self.assertRaises(ValueError):
            self.run_batch()

    def test_reserve_and_path_rejected(self):
        self.entry["cohort"] = "reserved"
        with self.assertRaises(ValueError):
            self.run_batch()
        self.entry.update(cohort="development", id="../other")
        with self.assertRaises(ValueError):
            self.run_batch()

    def test_missing_or_invalid_suite_is_deterministic(self):
        a = self.cli("0"*64)
        self.pin()
        b = self.cli("0"*64)
        self.assertEqual((a.returncode, a.stdout, a.stderr), (1, b"", b.stderr))
        self.assertNotIn(str(self.root).encode(), b.stderr)

    def test_symlink_is_not_a_report(self):
        pin = self.pin()
        p = self.root/"sample/report.json"
        q = p.rename(self.root/"foreign.json")
        p.symlink_to(q)
        self.assertEqual(batch(self.root, pin)["cases"]["sample"]["report"], "invalid-report")

    def test_missing_panel_cannot_shrink_reference_set(self):
        pin = self.pin()
        (self.root/"events.json").rename(self.root/"unused")
        with self.assertRaises(ValueError):
            batch(self.root, pin)

    def test_duplicate_event_and_altered_principal(self):
        self.event["events"] *= 2
        with self.assertRaises(ValueError):
            self.run_batch()
        self.event["events"] = self.event["events"][:1]
        self.report["seed"]["raw"] = "31"
        self.assertEqual(self.run_batch()["cases"]["sample"]["report"], "invalid-report")
