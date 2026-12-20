"""Offline review controls using only synthesized records."""
import argparse
from copy import deepcopy
import gzip
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from feed import project_feed
from fetch import digest, encode
import multi_handoff as mh
from test_handoff import AT, DAY
from test_reconcile import sample


def fixture():
    _, data = sample()
    doc = data["manifest"]
    feed = gzip.compress(encode(dict(provider="Llama", status=200, url=mh.SOURCE, payload=None,
        at=AT, value=project_feed([dict(name="TestCo", date=DAY, amount=1000000, chain="Polygon")]))))
    fields = dict(project="TestCo", day="2024-01-01")
    base = dict(fields, published="2024-01-03", lookupStarted=AT, retrieved=AT)
    disclosure = dict(base, source="https://project.example.org/notice", purpose="incident-confirmation",
                      excerpt="TestCo reported a loss")
    corpus = dict(version="incident-links/2", disclosure=disclosure, losses=[])
    review = dict(fields, version="historical-review/2", chainId=137, cutoff=4, sourceIndex=0,
                  feedSHA256=mh.sha(feed), checkerPin="", disclosure=disclosure["source"], selections=[])
    for c in reversed(doc["credits"]):
        c["raw"] = str(c["raw"])
        evidence = dict(transaction=c["tx"], asset=c["asset"], recipient=c["recipient"], raw=c["raw"])
        corpus["losses"].append(dict(base, purpose="initial-loss", source=c["source"],
                                     chainId=137, format="published-table", evidence=evidence))
        credit = {k: v for k, v in c.items() if k not in ("tx", "support", "source")}
        review["selections"].append(dict(credit=credit, source=c["source"], publisherType="security-publisher"))
    return feed, corpus, review, data


def ledger(folder, data):
    rows = data["history"]
    rows.append(dict(rows[0], payload=dict(method="eth_blockNumber", params=[]), value=100))
    folder.mkdir()
    for i, row in enumerate(rows, 1):
        q = row["payload"]
        if row["provider"] == "SQD":
            block = row["value"][0]
            block["header"].update(timestamp=DAY+10)
            block["transactions"][0].update(gasUsed=1, effectiveGasPrice=1)
        else:
            q.update(jsonrpc="2.0", id=1)
            if q["method"] == "eth_getBlockByNumber":
                row["value"].update(timestamp=DAY+10)
            if q["method"] == "eth_getTransactionReceipt":
                row["value"].update(gasUsed=1, effectiveGasPrice=1)
            if q["method"] == "eth_getLogs":
                row.update(payload=[q], value=[row["value"]])
        row.update(at=AT, key=digest(encode([row["url"], row["payload"]])))
        (folder/f"{i:05d}.gz").write_bytes(gzip.compress(encode(row)))


class Review(unittest.TestCase):
    def setUp(self):
        self.feed, self.doc, self.review, self.data = fixture()
        self.row = self.doc["losses"][0]

    def select(self):
        raw = encode(self.doc)
        return mh.select(self.feed, raw, dict(self.review, corpusSHA256=mh.sha(raw)))

    def test_canonical_order(self):
        manifest, audit = self.select()
        self.assertEqual(manifest, self.data["manifest"])
        self.assertEqual(len(audit["transactionReferences"]), 2)

    def test_link_and_table(self):
        tx = self.row["evidence"]["transaction"]
        self.row.update(format="explorer-link", evidence="Loss: https://polygonscan.com/tx/"+tx)
        self.assertEqual(self.select()[0], self.data["manifest"])

    def test_mixed_source(self):
        for k, v in dict(day="2024-01-02", project="SomeoneElse", source="https://example.org/other",
                         chainId=1, purpose="recovery", published="2023-12-31",
                         retrieved="2024-01-05T00:00:00Z").items():
            with self.subTest(field=k), patch.dict(self.row, {k: v}), self.assertRaises(ValueError):
                self.select()

    def test_unapproved_reference(self):
        self.doc["losses"].append(self.row)
        with self.assertRaises(ValueError):
            self.select()

    def test_duplicate(self):
        self.doc["losses"][1] = deepcopy(self.row)
        self.review["selections"][1] = deepcopy(self.review["selections"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.select()

    def test_incompatible_context(self):
        for excerpt in ("TestCo loss recovery", "OtherCo loss", "TestCo theft: https://example.org"):
            with patch.dict(self.doc["disclosure"], excerpt=excerpt), self.assertRaises(ValueError):
                self.select()

    def test_bad_amount_asset_recipient(self):
        for k in ("raw", "recipient", "asset"):
            with patch.dict(self.row["evidence"], {k: "9"}), self.assertRaises(ValueError):
                self.select()

    def test_urls_and_returns(self):
        tx = self.row["evidence"]["transaction"]
        for clause, host in [("Loss", "etherscan.io"), ("Loss", "polygonscan.com.example.org"),
                             ("Recovered loss", "polygonscan.com"), ("Repaid loss", "polygonscan.com"),
                             ("Loss refund", "polygonscan.com")]:
            self.row.update(format="explorer-link", evidence=f"{clause}: https://{host}/tx/{tx}")
            with self.assertRaises(ValueError):
                self.select()

    def test_no_paths_from_input(self):
        self.review["ledger"] = "../other"
        with self.assertRaises(ValueError):
            self.select()

    def setup_files(self, root):
        ledger(root/"history", self.data)
        manifest = root/"expected.json"
        mh.write(manifest, self.data["manifest"])
        pin, _ = mh.load(argparse.Namespace(manifest=manifest, tape=root/"history",
                                            labels=None, events=None, registry=None))
        (root/"feed.gz").write_bytes(self.feed)
        (root/"links.json").write_bytes(encode(self.doc))
        raw = encode(dict(self.review, corpusSHA256=mh.sha(encode(self.doc)), checkerPin=pin))
        (root/"review.json").write_bytes(raw)
        return mh.sha(raw)

    def test_offline_shared_payment(self):
        with tempfile.TemporaryDirectory() as d, patch("socket.getaddrinfo", side_effect=AssertionError):
            root = Path(d)
            pin = self.setup_files(root)
            mh.run(root, pin, root/"out")
            result = mh.parse((root/"out/check.json").read_bytes())
            self.assertEqual((result["payments"], result["allocations"], result["shared"]), (2, 3, 1))
            self.assertEqual(result["totals"]["principal"], "12")
            with self.assertRaises(ValueError):
                mh.run(root, pin, root/"out")

    def test_input_pins_and_paths(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            pin = self.setup_files(root)
            out = root/"out"
            with self.assertRaises(ValueError):
                mh.run(root, "0"*64, out)
            (root/"alias").symlink_to(root)
            for base in (root/"alias", root/"history"/".."):
                with self.assertRaises(ValueError):
                    mh.run(base, pin, out)
            p = root/"history/00001.gz"
            p.write_bytes(p.read_bytes()+bytes(1))
            with self.assertRaisesRegex(ValueError, "checker evidence"):
                mh.run(root, pin, out)
            p.rename(root/"copy")
            p.symlink_to(root/"copy")
            with self.assertRaises(ValueError):
                mh.run(root, pin, out)
            self.assertFalse(out.exists())

    def test_partial_check_aborts(self):
        with tempfile.TemporaryDirectory() as d, patch.object(mh, "reconcile", return_value={"status": "partial"}):
            root = Path(d)
            pin = self.setup_files(root)
            with self.assertRaisesRegex(ValueError, "accounting unresolved"):
                mh.run(root, pin, root/"out")
            self.assertFalse((root/"out").exists())
