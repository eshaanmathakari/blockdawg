"""Synthetic two-observation checks for the local browser projection."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import packet
import revision_view as view
import test_packet_tokens


class RevisionExport(unittest.TestCase):
    def setUp(self):
        self.f = test_packet_tokens.TokenPacket()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.root = self.f.p.out
        self.out = self.f.p.base/"comparison-view.json"

    def pin(self):
        return view.sha((self.root/"manifest.json").read_bytes())

    def sample(self):
        self.assertEqual(self.f.extended([], [self.f.first, self.f.second]), "partial")
        return self.pin()

    def test_pinned_repeated_offline(self):
        pin = self.sample()
        original = packet.inventory(self.root)
        with patch("socket.socket.connect", side_effect=AssertionError("network")):
            digest = view.run(self.root, pin, self.out)
            raw = view.export(self.root, pin)
        self.assertEqual(view.sha(raw), digest)
        self.assertEqual(raw, self.out.read_bytes())
        self.assertEqual(original, packet.inventory(self.root))
        self.assertNotIn(b"https", raw)
        self.assertNotIn(b"example", raw)
        pair = json.loads(raw)
        self.assertEqual(pair["status"], "partial")
        early = pair["early"]["data"]["payments"]
        update = pair["update"]["data"]["payments"]
        self.assertEqual([len(early), len(update)], [1, 2])
        self.assertEqual([early[0]["event"], update[0]["event"]], ["missing", "match"])
        self.assertEqual(sum(p["parts"] for p in update), 3)
        with self.assertRaises(FileExistsError):
            view.run(self.root, pin, self.out)

    def test_conflicting_revision(self):
        bad = deepcopy(self.f.first)
        bad["value"][0]["transactions"][0]["status"] = 0
        self.assertEqual(self.f.extended([self.f.first], [bad, self.f.second]), "held")
        pair = json.loads(view.export(self.root, self.pin()))
        self.assertEqual(pair["status"], "held")
        self.assertEqual(pair["update"]["data"]["payments"][0]["event"], "conflict")

    def test_changed_or_linked_inputs(self):
        pin = self.sample()
        with self.assertRaises(ValueError):
            view.export(self.root, "a"*64)
        with self.assertRaises(ValueError):
            view.run(self.root, pin, self.root/"out.json")
        report = self.root/"REVIEW.md"
        report.write_text("changed")
        with self.assertRaises(ValueError):
            view.export(self.root, pin)
        report.unlink()
        report.symlink_to(self.root/"manifest.json")
        with self.assertRaises(ValueError):
            view.export(self.root, pin)

    def test_renewed_inventory_cannot_break_lineage(self):
        self.sample()
        path = self.root/"update/check/snapshot.json"
        snapshot = json.loads(path.read_bytes())
        snapshot["previous"] = "f"*64
        path.write_bytes(view.encode(snapshot))
        manifest = self.root/"manifest.json"
        m = json.loads(manifest.read_bytes())
        m["outputs"]["update/check/snapshot.json"] = view.sha(path.read_bytes())
        manifest.write_bytes(view.encode(m))
        with self.assertRaises(ValueError):
            view.export(self.root, self.pin())
