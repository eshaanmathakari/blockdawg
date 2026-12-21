"""Offline user entry point, accounting, hold and integrity checks."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import demo


class FirstRun(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-I", "-B", "-S", demo.__file__, *args],
                              cwd=self.work, text=True, capture_output=True, timeout=30)

    def test_no_install_or_retained_evidence(self):
        r = self.cli()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith(demo.NOTICE))
        self.assertIn("8 observed, 3 selected, 5 outside", r.stdout)
        self.assertFalse(list(self.work.iterdir()))

    def test_synthetic_file_and_no_overwrite(self):
        file = self.work/"demo.json"
        r = self.cli("--view", file)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = file.read_bytes()
        self.assertIn(hashlib.sha256(data).hexdigest(), r.stdout)
        v = json.loads(data)
        self.assertEqual(v["version"], "synthetic-revision/1")
        self.assertTrue(v["notice"].startswith(demo.NOTICE))
        self.assertNotIn(b"https://", data)
        self.assertEqual(v["update"]["previous"], v["early"]["pin"])
        self.assertEqual([p["allocated"] for p in v["update"]["data"]["payments"]], ["9", "3"])
        self.assertNotEqual(self.cli("--view", file).returncode, 0)
        self.assertEqual(file.read_bytes(), data)

    def test_does_not_take_real_inputs(self):
        self.assertNotEqual(self.cli("--acquire", "anything").returncode, 0)
        self.assertNotEqual(self.cli("--view", self.work/"out.html").returncode, 0)
        self.assertFalse(list(self.work.iterdir()))

    def test_guard(self):
        for event in ["socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"]:
            with self.assertRaises(RuntimeError):
                demo.offline(event, ())

    def test_missing_corroboration_is_held(self):
        with patch("acquire_history.PublicTape.read", side_effect=AssertionError("network")):
            with self.assertRaisesRegex(ValueError, "revision held"):
                demo.run(self.work, corroborate=False)
        result = demo.update.load(self.work/"second/review/result.json")
        self.assertIsNone(result["comparison"])
        self.assertEqual(result["reason"], "packet-hold")

    def test_reject_corrupted_record(self):
        source = self.work/"source"
        pin = demo.initial(source)
        (source/"history/00001.gz").write_bytes(b"edited")
        with self.assertRaises((ValueError, OSError)):
            demo.prepare.run(source, self.work/"dest", pin, online=False)
        self.assertFalse((self.work/"dest").exists())

    def test_reject_altered_original_before_update(self):
        source = self.work/"source"
        pin = demo.initial(source)
        demo.prepare.run(source, self.work/"first", pin, online=False)
        prior = self.work/"first/review"
        demo.shutil.copytree(source, prior/"evidence")
        delta = self.work/"delta"
        more = demo.extension(delta, prior)
        (prior/"packet/early/check/snapshot.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "original packet"):
            demo.update.run(prior, delta, more, self.work/"update", online=False)
        self.assertFalse((self.work/"update").exists())
