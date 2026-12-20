"""Offline paired reviews. All addresses and histories are synthetic."""
import gzip
import json
import unittest
from copy import deepcopy

import intake_packet
import packet
import packet_tokens
import reconcile
import test_intake_packet
import test_packet
import test_snapshot
import test_token_evidence
import token_evidence
from fetch import digest, encode
from test_handoff import AT
from test_reconcile import B, TOKEN, ident


def read(path):
    return json.loads(path.read_bytes())


def indexed():
    sample = test_token_evidence.Paired()
    sample.setUp()
    return sample


def append(root, records):
    tape = root/"history"
    for i, rec in enumerate(records, 1 + len(list(tape.glob("*.gz")))):
        row = dict(rec, at=AT, key=digest(encode([rec["url"], rec["payload"]])))
        (tape/f"{i:05d}.gz").write_bytes(gzip.compress(encode(row)))
    return intake_packet.fingerprint(root)


class TokenPacket(unittest.TestCase):
    def setUp(self):
        p = self.p = test_packet.Packets()
        self.addCleanup(p.doCleanups)
        p.setUp()
        p.plan.update(version="historical-packet/2")
        self.first, self.second = indexed().records

    def add(self, *records):
        self.p.selection["evidencePin"] = append(self.p.early, records)

    def test_replay_match_and_shared_allocations(self):
        self.add(self.first, self.second)
        self.assertEqual(self.p.build(), "reconciled")
        base = self.p.out
        self.assertEqual(read(base/"manifest.json")["version"], "review-manifest/2")
        a = read(base/"early/check/snapshot.json")["accounting"]
        self.assertEqual(a["counts"], {"Probable": 2})
        self.assertEqual(a["allocations"], 3)
        self.assertEqual(a["tokenEvidence"]["counts"]["match"], 2)
        self.assertIn("2 matched", (base/"early/trace/incident.md").read_text())
        original = packet.inventory(base)
        self.assertEqual(self.p.cli().returncode, 0)
        self.assertEqual(original, packet.inventory(base))

    def test_missing_keeps_accounting(self):
        self.add(self.first)
        self.assertEqual(self.p.cli().returncode, 2)
        obs = read(self.p.out/"early/decision.json")
        self.assertEqual((obs["status"], obs["accountingStatus"]), ("held", "reconciled"))
        self.assertEqual(obs["tokenReview"]["counts"]["missing"], 1)

    def test_bad_record_cannot_be_outvoted(self):
        alt = deepcopy(self.first)
        alt["value"][0]["logs"][0]["data"] = ident(11)
        self.add(self.first, alt, self.second)
        self.assertEqual(self.p.build(), "held")
        s = read(self.p.out/"early/check/snapshot.json")
        event = s["accounting"]["tokenEvidence"]["payments"][0]
        self.assertEqual(event["state"], "conflict")
        self.assertEqual(len(event["observations"]), 2)
        self.assertIn("conflict · raw", (self.p.out/"early/check/snapshot.md").read_text())

    def test_version_and_chain_are_pinned(self):
        self.add(self.first, self.second)
        pin = self.p.pin()
        self.p.plan["version"] = "historical-packet/1"
        self.p.pin()
        with self.assertRaisesRegex(ValueError, "packet pin"):
            packet.run(self.p.root, pin, self.p.out)
        self.p.plan.update(version="historical-packet/2", chainId=1)
        with self.assertRaisesRegex(ValueError, "requires Polygon"):
            self.p.build()

    def test_no_projection_of_late_sources(self):
        self.p.row["asOf"] = "2024-01-01T00:00:59Z"
        self.assertEqual(self.p.build(), "held")
        for p in self.p.out.rglob("*"):
            if p.is_file():
                self.assertNotIn(ident(1), p.read_text())
        self.assertFalse((self.p.out/"early/trace").exists())

    def test_intake_selects_paired_plan(self):
        c = test_intake_packet.Intake()
        self.addCleanup(c.doCleanups)
        c.setUp()
        c.plan["version"] = "intake-packet/2"
        self.assertEqual(c.run_case(), "held")
        self.assertEqual(read(c.out/"frozen.json")["version"], "historical-packet/2")
        self.assertEqual(read(c.out/"early/decision.json")["tokenReview"]["counts"]["missing"], 2)

    def extended(self, first, later):
        p = self.p
        p.plan.update(observations=[], windowSeconds=80)
        p.root = p.base/"pair"
        p.root.mkdir()
        for n, name, stamp, records in [(3, "early", "00:01:00", first), (4, "update", "00:02:00", later)]:
            f = test_snapshot.Snapshots()
            self.addCleanup(f.doCleanups)
            f.setUp()
            f.evidence(end=n, extend=True)
            (f.root/"incident.json").unlink()
            selection = f.p["selection"]
            selection.pop("reportSHA256")
            selection["evidencePin"] = append(f.root, records)
            f.root.rename(p.root/name)
            p.plan["observations"].append(dict(selection=selection, asOf="2024-01-01T"+stamp+"Z"))
        return p.build()

    def test_prior_missing_to_match_is_not_a_new_payment(self):
        self.assertEqual(self.extended([], [self.first, self.second]), "partial")
        c = read(self.p.out/"comparison.json")
        self.assertEqual(c["delta"]["newPayments"], 1)
        self.assertEqual(c["tokenReview"]["newEvents"], {"match": 1})
        self.assertEqual(c["tokenReview"]["changed"], 1)
        self.assertIn("missing → match", (self.p.out/"comparison.md").read_text())

    def test_earlier_match_cannot_hide_later_conflict(self):
        bad = deepcopy(self.first)
        bad["value"][0]["transactions"][0]["status"] = 0
        self.assertEqual(self.extended([self.first], [bad, self.second]), "held")
        self.assertIn("match → conflict", (self.p.out/"comparison.md").read_text())


class LogIdentity(unittest.TestCase):
    def setUp(self):
        self.sample = s = indexed()
        self.history = s.data["history"]
        self.receipt = next(r["value"] for r in self.history
                            if r["payload"].get("method") == "eth_getTransactionReceipt"
                            and r["payload"]["params"] == [ident(3)])
        self.event = s.records[0]["value"][0]["logs"][0]
        self.history[-1]["value"].append(dict(self.event, logIndex=7))
        self.receipt["logs"].append(dict(self.receipt["logs"][0], logIndex=7))
        self.logs = s.records[0]["value"][0]["logs"]
        self.logs.append(dict(self.event, logIndex=7))
        self.logs.append(dict(self.event, logIndex=6, address=B))
        tape = reconcile.Tape(self.history, 137)
        self.used = [(p, p["raw"]) for p in reconcile.debits(tape, B, 1, 4, TOKEN) if p["tx"] == ident(3)]

    def audit(self):
        return token_evidence.compare(self.history+self.sample.records, 137, self.used)

    def test_equal_logs_and_unrelated_event(self):
        check = self.audit()
        self.assertEqual(check["counts"]["match"], 2)
        self.assertEqual([r["logIndex"] for r in check["payments"]], [3, 7])
        self.assertEqual([r["raw"] for r in check["payments"]], ["9", "9"])
        self.assertEqual(len(packet_tokens.by_event(check)), 2)

    def test_conflict_is_local_to_one_log(self):
        prior = self.audit()
        self.logs[1]["data"] = ident(10)
        later = self.audit()
        d = packet_tokens.revision(prior, later)
        self.assertEqual(d["changed"], 1)
        self.assertEqual([p["after"] for p in d["events"]], ["match", "conflict"])
        self.assertEqual(d["newEvents"], {})

    def test_repetition_cannot_replace_another_log(self):
        self.logs[1] = deepcopy(self.event)
        self.assertEqual(self.audit()["counts"], {"conflict": 1, "missing": 1, "match": 0})
        self.used.append(self.used[0])
        with self.assertRaisesRegex(ValueError, "reused payment"):
            self.audit()

    def test_full_accounting_still_refuses_unvalidated_multi_debit(self):
        with self.assertRaisesRegex(ValueError, "multiple payments"):
            reconcile.reconcile(self.sample.report, self.sample.data, token_evidence=True)
