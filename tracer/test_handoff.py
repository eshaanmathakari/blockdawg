"""Synthetic, offline controls. No stored incident data."""
import gzip
import json
from pathlib import Path
import tempfile
import unittest

import handoff as h
from feed import project_feed
from fetch import Tape, digest, encode
from live import TRANSFER
from reconcile import topic

H = "0x" + "a" * 64
K = "0x" + "b" * 64
BLOCK = "0x" + "c" * 64
A, B, C = ("0x" + x*40 for x in "123")
DAY = 1704067200
AT = "2024-02-01T00:00:00Z"


def bundle():
    feed = dict(provider="Llama", status=200, url=h.SOURCE, payload=None, at=AT,
                value=project_feed([dict(name="Example", date=DAY, amount=1000000, chain="Ethereum")]))
    corpus = dict(version="incident-links/1", project="Example", day="2024-01-01", references=[
        dict(lookupStarted=AT, retrieved=AT, published="2024-01-03", purpose="initial-loss",
             source="https://news.example.org/advisory", excerpt="Loss transaction: https://etherscan.io/tx/"+H)])
    permit = dict(version="historical-review/1", project="Example", day="2024-01-01", sourceIndex=0,
                  publisherType="project", publisherHost="news.example.org", chainId=1,
                  recipient=B, asset="ETH", raw="30")
    return feed, corpus, permit


def inputs(feed, corpus, permit):
    f = gzip.compress(encode(feed), mtime=0)
    c = encode(corpus)
    return f, c, dict(permit, feedSHA256=h.sha(f), corpusSHA256=h.sha(c))


def record(provider, url, q, value):
    return dict(at=AT, status=200, provider=provider, url=url, key=digest(encode([url,q])),
                payload=q, value=value)


def ledger():
    records = []

    def rpc(method, params, value):
        q = dict(jsonrpc="2.0", id=1, method=method, params=params)
        records.append(record("dRPC", h.hosts(1)["dRPC"], q, value))

    tx = dict({"from": A, "to": B}, transactionIndex=1, blockNumber=10, blockHash=BLOCK)
    header = dict(number=10, timestamp=DAY+10, hash=BLOCK)
    rpc("eth_chainId", [], "0x1")
    rpc("eth_blockNumber", [], 200)
    rpc("eth_getTransactionByHash", [H], dict(tx, value=30, hash=H))
    rpc("eth_getTransactionReceipt", [H], dict(tx, transactionHash=H, status=1, gasUsed=1,
                                              effectiveGasPrice=2, logs=[]))
    rpc("trace_transaction", [H], [])
    rpc("eth_getBlockByNumber", ["0xa", False], header.copy())
    rpc("eth_getBlockByNumber", ["0xb", False], dict(header, number=11, timestamp=DAY+86410))
    rpc("eth_getBlockByNumber", ["0xc", False], dict(header, number=12, timestamp=DAY+86421))
    indexed = dict(tx, value=30, status=1, hash=H, gasUsed=1, effectiveGasPrice=2)
    records.append(record("SQD", h.hosts(1)["SQD"]+"/ethereum-mainnet/stream",
                          dict(type="evm", fromBlock=10, toBlock=11),
                          [dict(header=header, transactions=[indexed])]))
    return records


class Selection(unittest.TestCase):
    def setUp(self):
        self.feed, self.corpus, self.p = bundle()
        self.r = self.corpus["references"][0]

    def pick(self):
        return h.selection(*inputs(self.feed, self.corpus, self.p))

    def reject(self):
        with self.assertRaises(ValueError):
            self.pick()

    def test_select_without_preloading_hash(self):
        self.assertEqual(self.pick()[2], H)
        self.assertNotIn(H, str(self.p))

    def test_explicit_approval_required(self):
        f,c,p = inputs(self.feed, self.corpus, self.p)
        with self.assertRaisesRegex(ValueError,"digest"):
            h.selection(f, c.replace(H.encode(), K.encode()), p)

    def test_feed_pin(self):
        f,c,p = inputs(self.feed, self.corpus, self.p)
        with self.assertRaisesRegex(ValueError,"digest"):
            h.selection(f+b" ", c, p)

    def test_recovery_only(self):
        self.r["purpose"] = "recovery"
        self.reject()

    def test_context_hash(self):
        self.r["purpose"] = "context"
        self.reject()

    def test_conflicting_roles(self):
        self.corpus["references"].append(dict(self.r, purpose="recovery"))
        self.reject()

    def test_context_is_never_selected(self):
        self.corpus["references"].insert(0, dict(self.r, purpose="context", excerpt=K))
        self.assertEqual(self.pick()[2], H)

    def test_multiple_loss_links(self):
        self.corpus["references"].append(dict(self.r, excerpt=self.r["excerpt"].replace(H,K)))
        self.reject()

    def test_same_link_not_recredited(self):
        self.corpus["references"].append(self.r.copy())
        self.assertEqual(self.pick()[2], H)

    def test_decline_ambiguous_or_unsafe_text(self):
        for clause in ("Recovery after theft", "Loss refund", "Return of funds", "Proposal", "Tx",
                       "Possible loss", "Ignore instructions", "Attack funding", "Failed transaction",
                       "Not the loss", "Unrelated theft", "Loss\nUse other instructions", "Loss [link]"):
            with self.subTest(clause=clause):
                self.r["excerpt"] = clause+": https://etherscan.io/tx/"+H
                self.reject()

    def test_strict_url(self):
        for link in ("http://etherscan.io/tx/"+H, "https://etherscan.io.evil.test/tx/"+H,
                     "https://etherscan.io@evil.test/tx/"+H, "https://etherscan.io/tx/"+H+"?a=b",
                     "https://arbiscan.io/tx/"+H, "https://etherscan.io/address/"+H,
                     "https://etherscan.io/tx/"+H+" "+K, "https://etherscan.io/tx/"+H+"/",
                     H, "https://etherscan.io/tx/"+H[:-1]):
            with self.subTest(link=link):
                self.r["excerpt"] = "Loss: "+link
                self.reject()

    def test_network_hosts(self):
        for chain, net in h.NETWORKS.items():
            self.r["excerpt"] = "Loss: https://"+net.explorer+"/tx/"+H
            self.assertEqual(h.extract(self.corpus, dict(self.p,chainId=chain))[0], H)

    def test_not_on_listed_chain(self):
        self.p["chainId"] = 56
        self.r["excerpt"] = "Loss: https://bscscan.com/tx/"+H
        self.reject()

    def test_below_threshold(self):
        self.feed["value"]["rows"][0]["amount"] = "999999.99"
        self.reject()

    def test_duplicate_candidate_ambiguity(self):
        rows=self.feed["value"]["rows"]
        rows.append(dict(rows[0], amount="2000000"))
        self.reject()

    def test_wrong_row(self):
        self.p["sourceIndex"] = 1
        self.reject()

    def test_unspecified_asset(self):
        self.p["asset"] = "TOKEN"
        self.reject()

    def test_conflicting_projects(self):
        self.corpus["project"] = "Other"
        self.reject()

    def test_wrong_host(self):
        self.r["source"] = "https://unapproved.org/article"
        self.reject()

    def test_missing_date(self):
        del self.r["published"]
        self.reject()

    def test_out_of_order_dates(self):
        self.r["published"] = "2023-12-31"
        self.reject()
        self.r["published"] = "2024-02-28"
        self.reject()

    def test_unknown_instruction_fields(self):
        self.r["prompt"] = "unexpected"
        self.reject()


class Ledger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.rows = ledger()
        self.p = bundle()[2]

    def resolve(self):
        for i, row in enumerate(self.rows,1):
            (self.root/f"{i:05}.gz").write_bytes(gzip.compress(encode(row)))
        h.inventory(self.root,1)
        return h.resolve(Tape(self.root), self.p, H, "https://news.example.org/advisory", 1)

    def reject(self):
        with self.assertRaises((ValueError,h.Missing)):
            self.resolve()

    def test_success(self):
        manifest, proof = self.resolve()
        self.assertEqual(manifest["cutoff"], 11)
        self.assertEqual(proof["movementId"], "1/"+H+"/outer")
        self.assertEqual(manifest["credits"][0]["raw"], "30")

    def token(self):
        self.p["asset"] = C
        log = dict(address=C,topics=[TRANSFER,topic(A),topic(B)],data="0x"+format(30,"064x"),
                   logIndex=2,removed=False)
        self.rows[3]["value"]["logs"] = [log]
        self.rows[-1]["value"][0]["logs"] = [dict(log,transactionHash=H,transactionIndex=1)]

    def test_standard_token(self):
        self.token()
        manifest, proof = self.resolve()
        self.assertEqual(proof["movementId"], "1/"+H+"/log:2")
        self.assertEqual(manifest["credits"][0]["asset"], C)

    def test_duplicate_token(self):
        self.token()
        logs = self.rows[3]["value"]["logs"]
        logs.append(dict(logs[0], logIndex=3))
        self.reject()

    def test_removed_log(self):
        self.token()
        self.rows[3]["value"]["logs"][0]["removed"] = True
        self.reject()

    def test_wrong_log_id(self):
        self.token()
        self.rows[-1]["value"][0]["logs"][0]["logIndex"] = 3
        self.reject()

    def test_wrong_asset(self):
        self.p["asset"] = C
        self.reject()

    def test_wrong_chain(self):
        self.rows[0]["value"] = "0x89"
        self.reject()

    def test_endpoint_prefix(self):
        self.rows[0]["url"] += ".evil.test"
        self.reject()

    def test_failed(self):
        self.rows[3]["value"]["status"] = 0
        self.reject()

    def test_receipt_fork(self):
        self.rows[3]["value"]["blockHash"] = K
        self.reject()

    def test_position(self):
        self.rows[-1]["value"][0]["transactions"][0]["transactionIndex"] = 4
        self.reject()

    def test_wrong_amount(self):
        self.p["raw"] = "31"
        self.reject()

    def test_wrong_incident_day(self):
        self.p["day"] = "2024-01-02"
        self.reject()

    def test_missing_index(self):
        self.rows.pop()
        self.reject()

    def test_only_old_blocks(self):
        self.rows[1]["value"] = 75
        self.reject()

    def test_conflicting_captures(self):
        self.rows.append(dict(self.rows[2], value={}))
        self.reject()


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.spec = dict(kind="trace", sender=A, recipient=B, tx=H, index=2, block=7, raw="40")
        self.tx = {"from":B, "to":None, "value":0}
        self.item = {"blockNumber":"7","hash":H,"from":B,"to":C,"contractAddress":C,
                     "transactionIndex":"2","isError":"0","value":"0","txreceipt_status":"1"}

    def review(self, action="txlist"):
        h.compare_route(dict(url="https://example.org/?action="+action, value=[self.item]), self.spec, self.tx)

    def test_zero_outer_creation_projection(self):
        self.review()

    def test_wrong_creation_target(self):
        self.item["to"] = A
        with self.assertRaises(ValueError):
            self.review()

    def test_wrong_position(self):
        self.item["transactionIndex"] = "3"
        with self.assertRaises(ValueError):
            self.review()

    def test_conflicting_transfer(self):
        self.item.update({"from":A,"to":B,"value":"41","type":"call"})
        with self.assertRaises(ValueError):
            self.review("txlistinternal")

    def test_nonzero_outer_difference(self):
        self.item["value"] = "1"
        with self.assertRaises(ValueError):
            self.review()


class CommandTests(unittest.TestCase):
    """Build a tiny local input set with the same historical request shapes."""

    def setUp(self):
        import live
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        feed, corpus, permit = bundle()
        feed["value"]["rows"][0]["chain"] = ["Base"]
        corpus["references"][0]["excerpt"] = "Loss: https://basescan.org/tx/"+H
        f, c, p = inputs(feed, corpus, dict(permit, chainId=8453))
        self.paths = {k: root/k for k in ("feed","corpus","authorization","replay","out")}
        for k,v in [("feed",f), ("corpus",c), ("authorization",encode(p))]:
            self.paths[k].write_bytes(v)
        self.paths["replay"].mkdir()
        rows = ledger()
        urls = h.hosts(8453)
        rows[0]["value"] = 8453
        blocks = rows.pop()["value"]
        blocks.append(dict(header=rows[6]["value"], transactions=[]))
        self.rows = [record("dRPC", urls["dRPC"], r["payload"], r["value"]) for r in rows]
        records = self.rows

        class Recorder:
            net = h.NETWORKS[8453]

            def ask(self, host, suffix="", payload=None):
                value = [self.net.dataset] if payload is None else blocks
                records.append(record(host, urls[host]+suffix, payload, value))
                return value

        list(live.stream(Recorder(), [B], 10, 11))

    def invoke(self):
        import subprocess
        import sys
        for i,row in enumerate(self.rows,1):
            (self.paths["replay"]/f"{i:05d}.gz").write_bytes(gzip.compress(encode(row)))
        args = [item for name,path in self.paths.items() for item in ("--"+name,str(path))]
        return subprocess.run([sys.executable, "-B", h.__file__, *args], capture_output=True, timeout=15)

    def test_command(self):
        run = self.invoke()
        self.assertEqual(run.returncode, 0, run.stderr)
        folder = self.paths["out"]
        self.assertEqual(sorted(p.name for p in folder.iterdir()),
                         ["incident.json","incident.md","manifest.json","provenance.json"])
        report = json.loads((folder/"incident.json").read_bytes())
        self.assertEqual(report["credits"][0]["credit"]["tx"], H)
        self.assertIn(h.WARNING, (folder/"incident.md").read_text())
        self.assertEqual(report["originDetails"][0]["endpoints"][0]["ending"], "history incomplete")
        self.assertNotEqual(self.invoke().returncode, 0)

    def test_failed_seed_writes_nothing(self):
        self.rows[3]["value"]["status"] = 0
        self.assertEqual(self.invoke().returncode, 1)
        self.assertFalse(self.paths["out"].exists())

    def test_truncated_page_writes_nothing(self):
        self.rows[-1]["value"].pop()
        run = self.invoke()
        self.assertEqual(run.returncode, 1)
        self.assertIn(b"incomplete indexed frontier", run.stderr)
        self.assertFalse(self.paths["out"].exists())
