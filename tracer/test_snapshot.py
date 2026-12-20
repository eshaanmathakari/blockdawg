"""Synthetic two-step review. No public incident inputs."""
import argparse
import gzip
import json
import tempfile
import unittest
from pathlib import Path

from fetch import encode
from snapshot import load, run, sha
from test_multi_handoff import fixture, ledger
from test_reconcile import B, sample, ident


def save(path, obj):
    raw = json.dumps(obj).encode()
    path.write_bytes(raw)
    return sha(raw)


class Snapshots(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base/"input"
        self.root.mkdir()
        self.previous = None
        self.p = dict(version="snapshot-review/1", caseId="test", chainId=137,
                      marker="2024-01-01T00:00:00Z", asOf="2024-01-01T00:00:59Z",
                      windowSeconds=5, selection=None, previous=None)

    def evidence(self, end=4, extend=False):
        data = fixture()[-1]
        if end == 3:
            rows = data["history"]
            rows[:] = [r for r in rows if r["payload"].get("params") != [ident(4)]]
            q = rows[-1]
            q["payload"]["params"][0]["toBlock"] = end
            q["value"].pop()
        item = data["history"][0]
        data["history"].append(dict(item, payload=dict(method="eth_getBlockByNumber", params=["0x5", False]),
                                    value=dict(hash=ident(15), number=5)))
        tape = self.root/"history"
        ledger(tape, data)
        for f in tape.iterdir():
            row = json.loads(gzip.decompress(f.read_bytes()))
            if isinstance(row["value"], dict) and row["value"].get("number") in (4, 5):
                row["value"]["timestamp"] += ({4: 60, 5: 85} if extend else {4: 0, 5: 10})[row["value"]["number"]]
                f.write_bytes(gzip.compress(encode(row)))
        doc = data["manifest"]
        doc["cutoff"] = end
        scope = self.root/"scope.json"
        save(scope, doc)
        pin, _ = load(argparse.Namespace(manifest=scope, tape=tape, registry=None, events=None, labels=None))
        self.report = sample()[0]
        self.report.update(attempts=len(data["history"]), providers={"dRPC": len(data["history"])-2, "SQD": 2})
        if end == 3:
            r = self.report
            r["cutoff"] = end
            r["movements"].pop()
            ep = r["endpoints"]
            ep.insert(1, dict(ep.pop(), address=B, hop=0))
            edge = r["edges"][0]
            edge.update(count=1, total=9, last=ident(3))
            edge["hashes"].pop()
            edge["movementIds"].pop()
        refs = [dict(purpose="initial-loss", source=c["source"], pageSHA256="a"*64,
                     archive="https://web.archive.org/web/20240101000100/"+c["source"],
                     link="https://polygonscan.com/tx/"+c["tx"]) for c in doc["credits"]]
        self.p["selection"] = dict(evidencePin=pin, references=refs,
                                   reportSHA256=save(self.root/"incident.json", self.report))

    def emit(self, name):
        pin = save(self.root/"review.json", self.p)
        out = self.base/name
        run(self.root, pin, out, self.previous)
        return json.loads((out/"snapshot.json").read_bytes())

    def update(self, name, at="2024-01-01T00:01:00Z"):
        self.previous = self.base/name/"snapshot.json"
        self.p.update(previous=sha(self.previous.read_bytes()), asOf=at)

    def test_future_never_disclosed(self):
        early = self.emit("first")
        self.evidence()
        self.assertEqual(early, self.emit("again"))
        self.assertIsNone(early["accounting"])
        self.assertNotIn("example.org", (self.base/"again"/"snapshot.md").read_text())
        self.update("first")
        later = self.emit("second")
        self.assertEqual(later["change"], "Newly reconciled")
        self.assertEqual(later["accounting"]["payments"], 2)
        self.assertEqual(later["accounting"]["allocations"], 3)
        self.assertEqual(list(later["accounting"]["endings"].values()), ["12"])

    def test_extended_history(self):
        self.evidence(end=3, extend=True)
        self.p.update(asOf="2024-01-01T00:01:00Z", windowSeconds=80)
        first = self.emit("first")
        self.assertEqual(first["accounting"]["totals"]["retained"], "3")
        self.update("first", "2024-01-01T00:02:00Z")
        self.root = self.base/"expanded"
        self.root.mkdir()
        self.evidence(extend=True)
        later = self.emit("later")
        self.assertEqual(later["change"], "1 additional payment")
        self.assertEqual(later["accounting"]["totals"]["retained"], "0")
        self.assertEqual(later["accounting"]["counts"], {"Probable": 2})
        first["accounting"]["movements"][0]["amount"] = 1
        self.p["previous"] = save(self.previous, first)
        with self.assertRaisesRegex(ValueError, "allocation changed"):
            self.emit("retroactive")

    def test_unknown_marker(self):
        self.p.update(marker=None, asOf=None)
        self.assertEqual(self.emit("first")["status"], "held")
        self.update("first", None)
        self.assertEqual(self.emit("second")["change"], "Hold unchanged")

    def test_changed_credit_or_boundary(self):
        self.evidence()
        self.p.update(asOf="2024-01-01T00:01:00Z")
        self.emit("first")
        self.update("first", "2024-01-02T00:00:00Z")
        self.assertEqual(self.emit("second")["change"], "0 additional payments")
        self.p["selection"]["references"][0]["pageSHA256"] = "b"*64
        with self.assertRaisesRegex(ValueError, "selection changed"):
            self.emit("changed")
        self.p["selection"] = None
        with self.assertRaises(ValueError):
            self.emit("disappeared")

    def test_reordered_or_changed_revision(self):
        self.emit("first")
        self.update("first", self.p["asOf"])
        with self.assertRaises(ValueError):
            self.emit("equal")
        self.update("first")
        self.p["marker"] = "2024-01-01T00:00:02Z"
        with self.assertRaises(ValueError):
            self.emit("shift")
        self.previous.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "pin"):
            self.emit("changed")

    def test_unbracketed_window(self):
        self.evidence()
        self.p.update(asOf="2024-01-01T00:01:00Z", windowSeconds=10)
        with self.assertRaisesRegex(ValueError, "bracket"):
            self.emit("late")

    def test_wrong_chain_future_source_or_alias(self):
        self.evidence()
        ref = self.p["selection"]["references"][0]
        for k, v in (("link", "https://etherscan.io/tx/"+ident(1)), ("archive", ref["archive"]+"?q"),
                     ("purpose", "recovery"), ("source", "https://example.org/../bad")):
            old, ref[k] = ref[k], v
            with self.assertRaises(ValueError):
                self.emit("invalid")
            ref[k] = old

    def test_mutation_even_after_repin(self):
        self.evidence()
        self.p.update(asOf="2024-01-01T00:01:00Z")
        self.report["movements"][0]["amount"] += 1
        h = save(self.root/"incident.json", self.report)
        with self.assertRaisesRegex(ValueError, "pin"):
            self.emit("failed")
        self.p["selection"]["reportSHA256"] = h
        with self.assertRaisesRegex(ValueError, "movements"):
            self.emit("failed")
        self.assertFalse((self.base/"failed").exists())

    def test_unpinned_history(self):
        self.evidence()
        self.p.update(asOf="2024-01-01T00:01:00Z")
        (self.root/"history"/"00001.gz").unlink()
        with self.assertRaises(ValueError):
            self.emit("fail")
