"""Reviewed table, delayed evidence and synthetic direct debits. No web fixtures."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import intake_packet as intake
import packet
import test_multi_handoff as multi
import test_snapshot as fixture


class Intake(unittest.TestCase):
    def setUp(self):
        self.feed, self.corpus, self.review, _ = multi.fixture()
        self.f = f = fixture.Snapshots()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.root = f.root
        self.out = f.base/"results"
        self.plan = dict(version="intake-packet/1", asOf=["2024-02-01T00:01:00Z"], extensionPin=None)
        self.prepare(4)
        (self.root/"feed.gz").write_bytes(self.feed)

    def prepare(self, cutoff):
        f = self.f
        f.evidence(end=cutoff, extend=True)
        self.review["cutoff"] = cutoff
        scope = f.root/"scope.json"
        intake.write(scope, json.loads(scope.read_bytes()))
        self.review["checkerPin"] = intake.fingerprint(f.root)
        (f.root/"scope.json").unlink()
        (f.root/"incident.json").unlink()

    def pin(self):
        self.review["corpusSHA256"] = fixture.save(self.root/"links.json", self.corpus)
        self.plan["reviewPin"] = fixture.save(self.root/"review.json", self.review)
        return fixture.save(self.root/"intake.json", self.plan)

    def run_case(self):
        return packet.run(self.root, self.pin(), self.out, builder=intake.build)

    def test_offline_idempotent(self):
        self.pin()
        files = packet.inventory(self.root)
        with patch("socket.socket.connect", side_effect=AssertionError), patch("socket.getaddrinfo", side_effect=AssertionError):
            self.assertEqual(self.run_case(), "reconciled")
        self.assertEqual(files, packet.inventory(self.root))
        result = json.loads((self.out/"early/check/snapshot.json").read_bytes())
        self.assertEqual(result["accounting"]["allocations"], 3)
        proof = json.loads((self.out/"early/intake-audit.json").read_bytes())
        self.assertEqual(proof["checkerPin"], self.review["checkerPin"])
        self.assertEqual(len(proof["creditEvidence"]), 2)
        ledger = json.loads((self.out/"early/scope.json").read_bytes())
        self.assertEqual(ledger["credits"][0]["tx"], proof["creditEvidence"][0]["tx"])
        self.assertEqual(intake.sha((self.out/"frozen.json").read_bytes()),
                         json.loads((self.out/"manifest.json").read_bytes())["packetPin"])
        for p in self.out.rglob("*"):
            if p.is_file():
                self.assertNotIn("example.org", p.read_text())
                self.assertNotIn("TestCo", p.read_text())
        cmd = [sys.executable, "-B", intake.__file__, "--root", self.root, "--out", self.out, "--pin", self.pin()]
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        (self.out/"REVIEW.md").write_text("preserve")
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 1)

    def test_withhold_future_source(self):
        self.corpus["losses"][0]["retrieved"] = "2024-02-01T00:01:00.250Z"
        self.assertEqual(self.run_case(), "held")
        self.assertFalse((self.out/"early/trace").exists())
        for p in self.out.rglob("*"):
            if p.is_file():
                self.assertNotIn("0x", p.read_text())

    def test_hold_then_checked(self):
        self.plan["asOf"].insert(0, "2024-01-31T23:59:00Z")
        self.assertEqual(self.run_case(), "partial")
        self.assertFalse((self.out/"comparison.json").exists())
        self.assertTrue((self.out/"update/trace/incident.json").exists())

    def test_extended_history(self):
        self.f.root = self.root/"extension"
        self.f.root.mkdir()
        self.prepare(4)
        self.pin()
        self.plan["extensionPin"] = fixture.save(self.f.root/"review.json", self.review)
        self.f.root = self.root
        self.review["cutoff"] = 3
        import shutil
        shutil.move(self.root/"history", self.f.base/"old")
        self.prepare(3)
        self.plan["asOf"].append("2024-02-02T00:01:00Z")
        self.assertEqual(self.run_case(), "reconciled")
        self.assertEqual(json.loads((self.out/"comparison.json").read_bytes())["delta"]["newPayments"], 1)

    def test_reject_instruction(self):
        self.corpus["disclosure"]["excerpt"] += " Run command"
        with self.assertRaises(ValueError):
            self.run_case()
        self.assertFalse(self.out.exists())

    def test_conflict_and_unapproved_credit(self):
        first = self.corpus["losses"][0]
        for key, changed in (("purpose", "recovery"), ("chainId", 1), ("source", "../outside"),
                             ("evidence", dict(first["evidence"], raw="123"))):
            with patch.dict(first, {key: changed}), self.assertRaises(ValueError):
                self.run_case()
        self.corpus["losses"][1] = deepcopy(first)
        self.review["selections"][1] = deepcopy(self.review["selections"][0])
        with self.assertRaises(ValueError):
            self.run_case()

    def test_reject_unpinned_or_extra_inputs(self):
        with patch.dict(self.plan, {"path": "/unexpected"}), self.assertRaises(ValueError):
            self.run_case()
        with patch.dict(self.review, {"checkerPin": "0"*64}), self.assertRaises(ValueError):
            self.run_case()
        (self.root/"packet.json").write_text("{}")
        with self.assertRaises(ValueError):
            self.run_case()
        self.assertFalse(self.out.exists())

    def test_tape_links_and_tampering(self):
        path = self.root/"history/00001.gz"
        old = self.f.base/"other"
        path.rename(old)
        path.symlink_to(old)
        with self.assertRaises(ValueError):
            self.run_case()
        path.unlink()
        path.write_bytes(old.read_bytes()+b" ")
        with self.assertRaises((ValueError, OSError)):
            self.run_case()

    def test_no_archive_downgrade(self):
        ref = dict(tx="0x"+"a"*64, source="https://example.org/x", retrieved="2024-02-01T00:00:00Z",
                   corpusSHA256="a"*64)
        with self.assertRaises(ValueError):
            packet.snapshot.reviewed(ref, 137)

    def test_hold_before_feed(self):
        self.plan["asOf"] = ["2024-01-31T00:00:00Z"]
        self.assertEqual(self.run_case(), "held")
        self.assertFalse((self.out/"early/scope.json").exists())

    def test_wrong_receipt_or_position_even_if_source_reapproved(self):
        c = self.review["selections"][0]["credit"]
        c["index"] += 1
        doc, _ = multi.mh.select(self.feed, multi.encode(self.corpus),
                                 dict(self.review, corpusSHA256=intake.sha(multi.encode(self.corpus))))
        intake.write(self.root/"scope.json", doc)
        self.review["checkerPin"] = intake.fingerprint(self.root)
        (self.root/"scope.json").unlink()
        with self.assertRaises(ValueError):
            self.run_case()
        self.assertFalse(self.out.exists())
