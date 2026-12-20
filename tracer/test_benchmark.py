"""Synthetic scoring controls. No external records or network access."""
import unittest
from copy import deepcopy

from benchmark import reference_control, score


def tx(n):
    return "0x" + format(n, "064x")


def addr(n):
    return "0x" + format(n, "040x")


def case():
    a = {"tx": tx(2), "location": "outer", "asset": "ETH", "raw": "10",
         "source": "https://example.invalid/service", "block": 10, "index": 1,
         "from": addr(1), "to": addr(2), "category": "bridge", "evidence": "published"}
    return dict(id="sample", chainId=1, split="development", cutoff=12,
                source="https://example.invalid/post", seed=dict(
                    tx=tx(1), block=9, raw="30", asset="ETH", location="outer", to=addr(1)),
                movements=[a, dict(a, tx=tx(3), block=11, raw="20", evidence="ledger")])


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.c = case()
        self.r = reference_control(self.c)
        self.panel = {"cases": [self.c]}

    def run_score(self):
        return score(self.panel, {"sample": self.r})

    def test_blank(self):
        result = score(self.panel, {})
        self.assertEqual(result["missingReports"], ["sample"])
        self.assertEqual(result["scoped"]["overall"]["endpointRecall"]["fraction"], "0")
        self.assertEqual(result["scoped"]["overall"]["outcomes"], {"missing_report": 2})

    def test_exact_and_empty_bucket(self):
        result = self.run_score()
        self.assertEqual(result["scoped"]["overall"]["endpointRecall"]["denominator"], "1")
        self.assertEqual(result["published"]["overall"]["movementRecall"]["denominator"], "1")
        self.assertEqual(result["scoped"]["overall"]["movementRecall"]["fraction"], "1")
        self.assertIsNone(result["scoped"]["splits"]["holdout"]["endpointRecall"]["fraction"])

    def test_no_exact_publication_is_unknown(self):
        self.c["movements"][0]["evidence"] = "ledger"
        result = self.run_score()["published"]
        self.assertEqual(result["withoutReferences"], ["sample"])
        self.assertIsNone(result["overall"]["endpointRecall"]["fraction"])

    def test_separate_endpoint_and_value(self):
        self.r["movements"].pop()
        self.r["movements"][0]["amount"] = "3"
        result = self.run_score()["scoped"]["overall"]
        self.assertEqual(result["endpointRecall"]["fraction"], "1")
        self.assertEqual(result["movementRecall"]["fraction"], "1/2")
        self.assertEqual(result["material"]["1/ETH"]["credited"]["fraction"], "1/10")
        self.assertEqual(result["outcomes"], {"partial": 1, "absent_movement": 1})

    def test_partial_lots(self):
        a = self.r["movements"][0]
        a.update(amount=6, confidence="Confirmed")
        self.r["movements"].append(dict(a, amount=4, confidence="Probable"))
        result = self.run_score()["scoped"]["overall"]
        self.assertEqual(result["finalTiers"], {"Probable": 2})
        self.assertEqual(result["material"]["1/ETH"]["credited"]["numerator"], "30")

    def test_amount_limits(self):
        for amount in (0, -1, 11, 1.5, True, "10.0", "1e2"):
            self.r["movements"][0]["amount"] = amount
            with self.assertRaises(ValueError):
                self.run_score()

    def test_no_double_count(self):
        self.r["movements"] *= 2
        with self.assertRaisesRegex(ValueError, "exceeds movement"):
            self.run_score()
        self.c["movements"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicate reference"):
            self.run_score()

    def test_endpoint_amount_cap(self):
        self.r["endpoints"][1]["raw"] = 19
        with self.assertRaisesRegex(ValueError, "terminal balance"):
            self.run_score()

    def test_chain_seed_scope(self):
        for field in ("chainId", "cutoff"):
            self.r = reference_control(self.c)
            self.r[field] += 1
            with self.assertRaises(ValueError):
                self.run_score()
        self.r = deepcopy(reference_control(self.c))
        self.r["seed"]["tx"] = tx(4)
        with self.assertRaises(ValueError):
            self.run_score()

    def test_mismatched_or_unverified_edge(self):
        for key, value, reason in [
                ("from", addr(4), "fact_mismatch"), ("asset", addr(7), "fact_mismatch"),
                ("to", addr(4), "fact_mismatch"), ("block", 12, "fact_mismatch"),
                ("index", 2, "fact_mismatch"), ("raw", 11, "fact_mismatch"),
                ("location", "log:2", "absent_movement"), ("tx", tx(9), "absent_movement"),
                ("confidence", "Disputed", "unverified"), ("ok", False, "unverified"),
                ("swapOutput", addr(5), "conversion")]:
            self.r = reference_control(self.c)
            self.r["movements"][0][key] = value
            self.assertEqual(self.run_score()["rows"][0]["outcome"], reason)

    def test_unsupported_terminal(self):
        for end in self.r["endpoints"]:
            end["ending"] = end["label"]["category"] = "exchange"
        result = self.run_score()
        self.assertEqual(result["scoped"]["overall"]["outcomes"], {"wrong_category": 2})
        self.assertEqual(len(result["unlistedTerminals"]["sample"]), 1)
        for end in self.r["endpoints"]:
            end["label"]["source"] = ""
        overall = self.run_score()["scoped"]["overall"]
        self.assertEqual(overall["outcomes"], {"no_sourced_terminal": 2})
        self.assertEqual(overall["material"]["1/ETH"]["beforeClassification"]["fraction"], "1")
        self.assertEqual(overall["material"]["1/ETH"]["credited"]["fraction"], "0")

    def test_different_chains_assets_and_positions(self):
        self.c["movements"].append(dict(self.c["movements"][0], location="log:2",
                                         asset=addr(8), raw=str(2**180)))
        other = dict(self.c, id="second", chainId=8453, split="pilot")
        result = score({"cases": [self.c, other]}, {c["id"]: reference_control(c)
                                                   for c in [self.c, other]})
        overall = result["scoped"]["overall"]
        self.assertEqual(overall["endpointRecall"]["denominator"], "4")
        self.assertEqual(len(overall["material"]), 4)
        self.assertEqual(overall["material"]["8453/" + addr(8)]["credited"]["numerator"], str(2**180))

    def test_out_of_window_or_ambiguous(self):
        for field, value in (("location", "log:unindexed"), ("block", 13), ("source", "")):
            self.c = case()
            self.c["movements"][0][field] = value
            with self.assertRaises(ValueError):
                score({"cases": [self.c]}, {})


if __name__ == "__main__":
    unittest.main()
