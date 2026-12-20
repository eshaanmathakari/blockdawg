"""All transfers are synthetic. Only the independent checker is invoked."""
from copy import deepcopy
import unittest
import sys
import subprocess
import json
import gzip
import tempfile
from pathlib import Path

import reconcile
from test_reconcile import A, B, C, ident, sample


class Paired(unittest.TestCase):
    def setUp(self):
        self.report, self.data = sample()
        self.records = []
        for log in self.data["history"][-1]["value"]:
            h = log["blockNumber"]
            top = dict(hash=log["transactionHash"], transactionIndex=0, status=1)
            block = dict(header=dict(number=h, hash=log["blockHash"]),
                         transactions=[top], logs=[deepcopy(log)])
            self.records.append(dict(provider="SQD", status=200,
                url="https://portal.sqd.dev/datasets/polygon-mainnet/stream",
                payload=dict(type="evm", fromBlock=h, toBlock=h, transactions=[{}]), value=[block]))

    def assess(self, *extra):
        data, report = deepcopy(self.data), deepcopy(self.report)
        for rec in extra:
            data["history"].append(rec)
            report["attempts"] += 1
            name = rec["provider"]
            report["providers"][name] = report["providers"].get(name, 0) + 1
        return reconcile.reconcile(report, data, token_evidence=True)

    def test_optional_does_not_upgrade_shared_lots(self):
        r = self.assess(*self.records)
        self.assertEqual(r["status"], "reconciled")
        self.assertEqual(r["confidence"], {"Probable": 2})
        self.assertEqual(r["shared"], 1)
        evidence = r.pop("tokenEvidence")
        self.assertEqual(r, reconcile.reconcile(self.report, self.data))
        self.assertEqual(evidence["counts"], dict(match=2, missing=0, conflict=0))
        self.assertEqual([p["raw"] for p in evidence["payments"]], ["9", "8"])
        self.assertEqual(r["paymentDetails"][1]["allocated"], "3")

    def test_missing_and_partial(self):
        self.assertEqual(self.assess()["tokenEvidence"]["counts"]["missing"], 2)
        r = self.assess(self.records[0])
        self.assertEqual((r["status"], r["accountingStatus"]), ("held", "reconciled"))
        self.assertEqual(r["tokenEvidence"]["counts"], dict(match=1, missing=1, conflict=0))

    def test_same_gateway_wrong_chain_and_failure_do_not_count(self):
        for attrs in (dict(provider="dRPC"), dict(url="https://polygon.drpc.org"),
                      dict(url="https://portal.sqd.dev/datasets/ethereum-mainnet/stream"),
                      dict(url=self.records[0]["url"]+"?proxy=1"), dict(status=529)):
            with self.subTest(attrs=attrs):
                e = self.assess(dict(self.records[0], **attrs))["tokenEvidence"]
                self.assertEqual(e["counts"]["match"], 0)

    def test_repeated_records_have_one_vote(self):
        a, b = self.records
        p = self.assess(a, b, deepcopy(a))["tokenEvidence"]["payments"][0]
        self.assertEqual(p["interfaces"], ["dRPC", "SQD"])
        self.assertEqual(len(p["observations"]), 2)
        self.assertEqual(p["state"], "match")

    def test_disagreement_cannot_be_outvoted(self):
        a, b = self.records
        other = deepcopy(a)
        other["value"][0]["logs"][0]["data"] = ident(10)
        for records in ([a, b, other], [other, a, b]):
            r = self.assess(*records)
            self.assertEqual(r["status"], "held")
            e = r["tokenEvidence"]
            self.assertEqual(e["status"], "conflict")
            details = e["payments"][0]["observations"]
            self.assertEqual({d["state"] for d in details}, {"match", "conflict"})
            self.assertIn(["raw"], [d["differences"] for d in details])

    def test_canonical_slot_and_integer_fields(self):
        for key, value in (("transactionHash", ident(100)), ("transactionIndex", True),
                           ("address", A), ("removed", True), ("removed", 0),
                           ("data", ident(9+2**200)), ("data", "0x9"),
                           ("blockHash", ident(999)), ("chainId", 1),
                           ("topics", [reconcile.TRANSFER, reconcile.topic(C), reconcile.topic(B)])):
            with self.subTest(key=key):
                a = deepcopy(self.records[0])
                a["value"][0]["logs"][0][key] = value
                self.assertEqual(self.assess(a)["tokenEvidence"]["status"], "conflict")

    def test_misplaced_or_unsuccessful(self):
        for section, key, value in (("header", "hash", ident(90)), ("header", "number", 9),
                                    ("header", "chainId", 56), ("transactions", "status", 0),
                                    ("transactions", "transactionIndex", 4)):
            a = deepcopy(self.records[0])
            item = a["value"][0][section]
            (item[0] if isinstance(item, list) else item)[key] = value
            self.assertEqual(self.assess(a)["tokenEvidence"]["status"], "conflict")

    def test_no_splicing_or_proximity(self):
        a, b = (deepcopy(self.records[0]) for _ in range(2))
        a["value"][0]["logs"][0]["logIndex"] = 99
        b["value"][0]["transactions"] = []
        self.assertEqual(self.assess(a, b)["tokenEvidence"]["counts"]["missing"], 2)

    def test_ambiguous_slot(self):
        a = self.records[0]
        a["value"][0]["logs"] *= 2
        self.assertEqual(self.assess(a)["tokenEvidence"]["status"], "conflict")

    def test_cannot_repair_bad_primary_or_inflate_claims(self):
        self.report["movements"][0]["confidence"] = "Confirmed"
        with self.assertRaises(ValueError):
            self.assess(*self.records)
        self.report, self.data = sample()
        self.data["history"][-1]["value"][0]["data"] = ident(10)
        with self.assertRaises(ValueError):
            self.assess(*self.records)

    def test_forged_scope(self):
        a = self.records[0]
        a["payload"]["fromBlock"] = 8
        self.assertEqual(self.assess(a)["tokenEvidence"]["status"], "conflict")

    def test_occupied_transaction_position_conflicts(self):
        a = self.records[0]
        a["value"][0]["transactions"].append(dict(hash=ident(50), transactionIndex=0, status=1))
        self.assertEqual(self.assess(a)["tokenEvidence"]["status"], "conflict")

    def test_partial_or_unrelated_record_cannot_supply_status(self):
        a, b = deepcopy(self.records[0]), deepcopy(self.records[0])
        del a["value"][0]["transactions"][0]["status"]
        del b["value"][0]["logs"]
        self.assertEqual(self.assess(a, b)["tokenEvidence"]["status"], "missing")

    def test_mismatched_primary_identity(self):
        for rec in self.data["history"]:
            q = rec["payload"]
            if q.get("method") == "eth_getTransactionReceipt" and q["params"] == [ident(3)]:
                rec["value"]["logs"][0]["transactionHash"] = ident(9)
        with self.assertRaisesRegex(ValueError, "receipt log identity"):
            self.assess(*self.records)

    def test_cli_conflict_keeps_both_records(self):
        extra = deepcopy(self.records[1])
        extra["value"][0]["logs"][0]["address"] = B
        self.data["history"].extend([*self.records, extra])
        self.report["attempts"] += 3
        self.report["providers"]["SQD"] += 3
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for i, rec in enumerate(self.data["history"], 1):
                (folder/f"{i:05d}.gz").write_bytes(gzip.compress(json.dumps(rec).encode()))
            (folder/"scope").write_text(json.dumps(self.data["manifest"]))
            (folder/"report").write_text(json.dumps(self.report))
            cmd = [sys.executable, "-B", reconcile.__file__, "--manifest", folder/"scope", "--tape", tmp]
            pin = subprocess.check_output(cmd+["--fingerprint"], text=True).strip()
            args = cmd+["--report", folder/"report", "--pin", pin, "--token-evidence"]
            checked = subprocess.run(args, capture_output=True)
            self.assertEqual(checked.returncode, 3)
            result = json.loads(checked.stdout)
            self.assertEqual(result["status"], "held")
            self.assertEqual(result["pin"], pin)
            last = result["tokenEvidence"]["payments"][-1]
            self.assertEqual([o["record"] for o in last["observations"]], [18, 19])
            self.assertEqual(last["state"], "conflict")
