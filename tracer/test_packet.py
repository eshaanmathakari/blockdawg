"""Only synthetic local captures. Refuse to contact providers or publish."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import packet
import test_snapshot


class Packets(unittest.TestCase):
    def setUp(self):
        f = test_snapshot.Snapshots()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.evidence()
        self.base = f.base
        self.root = self.base/"frozen"
        self.root.mkdir()
        self.out = self.base/"packet"
        self.early = self.root/"early"
        (f.root/"incident.json").unlink()
        f.root.rename(self.early)
        self.selection = f.p["selection"]
        self.selection.pop("reportSHA256")
        self.row = dict(asOf="2024-01-01T00:01:01Z", selection=self.selection)
        self.plan = dict(version="historical-packet/1", caseId="synthetic", chainId=137,
                         marker=f.p["marker"], windowSeconds=5, observations=[self.row],
                         registryPin=None, materialBps=10)

    def pin(self):
        return test_snapshot.save(self.root/"packet.json", self.plan)

    def build(self):
        return packet.run(self.root, self.pin(), self.out)

    def cli(self):
        return subprocess.run([sys.executable, "-B", str(Path(packet.__file__)), "--root", self.root,
                               "--pin", self.pin(), "--out", self.out], capture_output=True, text=True)

    def test_fresh_and_repeat(self):
        before = self.pin()
        frozen = packet.inventory(self.root)
        with patch("socket.socket.connect", side_effect=AssertionError("unexpected network")):
            self.assertEqual(packet.run(self.root, before, self.out), "reconciled")
        self.assertEqual(frozen, packet.inventory(self.root))
        manifest = self.out/"manifest.json"
        m = json.loads(manifest.read_bytes())
        self.assertEqual(m["packetPin"], before)
        for p, digest in m["outputs"].items():
            if digest:
                self.assertEqual(hashlib.sha256((self.out/p).read_bytes()).hexdigest(), digest)
        self.assertFalse(list(self.out.rglob("*.gz")))
        a = json.loads((self.out/"early/check/snapshot.json").read_bytes())["accounting"]
        self.assertEqual((len(a["credits"]), a["payments"], a["allocations"]), (2, 2, 3))
        stamp = manifest.stat().st_mtime_ns
        again = self.cli()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(manifest.stat().st_mtime_ns, stamp)
        manifest.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.build()
        self.assertEqual(manifest.read_bytes(), b"{}")

    def test_late_source_withheld(self):
        self.row["asOf"] = "2024-01-01T00:00:59Z"
        with patch.object(packet, "execute", side_effect=AssertionError("unexpected trace")):
            self.assertEqual(self.build(), "held")
        self.assertFalse((self.out/"early/trace").exists())
        for p in self.out.rglob("*"):
            if p.is_file():
                self.assertNotIn("example.org", p.read_text())
        self.assertEqual(self.cli().returncode, 2)

    def test_held_to_checked(self):
        self.early.rename(self.root/"update")
        self.plan["observations"].insert(0, dict(asOf="2024-01-01T00:00:55Z", selection=None))
        self.assertEqual(self.build(), "partial")
        self.assertTrue((self.out/"update/trace/incident.json").is_file())
        self.assertFalse((self.out/"comparison.json").exists())
        self.assertEqual(self.cli().returncode, 2)

    def test_pins_and_scope_changes(self):
        self.pin()
        with self.assertRaisesRegex(ValueError, "packet pin"):
            packet.run(self.root, "0"*64, self.out)
        p = self.early/"scope.json"
        p.write_bytes(p.read_bytes()+b" ")
        self.assertEqual(self.cli().returncode, 1)
        self.assertFalse(self.out.exists())

    def test_no_overwrite_or_overlap(self):
        self.out.mkdir()
        with self.assertRaisesRegex(ValueError, "occupied"):
            self.build()
        with self.assertRaisesRegex(ValueError, "separate"):
            packet.run(self.root, self.pin(), self.early/"output")
        self.assertFalse(list(self.out.iterdir()))

    def test_fault_and_restart(self):
        with patch.object(packet.snapshot, "run", side_effect=ValueError("missing receipt")):
            with self.assertRaisesRegex(ValueError, "missing receipt"):
                self.build()
        self.assertFalse(self.out.exists())
        self.assertEqual(self.build(), "reconciled")

    def test_reject_export_to_repository(self):
        (self.base/".git").mkdir()
        with self.assertRaisesRegex(ValueError, "checkout"):
            self.build()

    def test_reject_links_and_unexpected_files(self):
        self.out.symlink_to(self.base/"missing")
        with self.assertRaises(ValueError):
            self.build()
        self.out.unlink()
        (self.early/"incident.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.build()
        (self.early/"incident.json").unlink()
        f = self.early/"history/00001.gz"
        dest = self.base/"record"
        f.rename(dest)
        f.symlink_to(dest)
        with self.assertRaises(ValueError):
            self.build()

    def test_bad_registry_and_profile(self):
        self.plan["registryPin"] = "0"*64
        (self.root/"registry.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "registry pin"):
            self.build()
        self.plan["chainId"] = 56
        with self.assertRaisesRegex(ValueError, "unsupported"):
            self.build()

    def test_forbid_unreviewed_flags(self):
        for key in ("live", "url", "publish", "hook", "command"):
            self.plan[key] = True
            with self.assertRaisesRegex(ValueError, "packet fields"):
                self.build()
            del self.plan[key]
        self.selection["references"][0]["purpose"] = "recovery"
        with self.assertRaises(ValueError):
            self.build()
