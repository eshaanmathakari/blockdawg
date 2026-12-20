"""Synthetic captures only. Exercise the CLI without connecting to a provider."""
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from fetch import digest, encode
from networks import hosts, NETWORKS

CLI = Path(__file__).with_name("cli.py")
RPC = hosts(1)["dRPC"]


def query(method):
    return dict(method=method, id=1, params=[])


class Capabilities(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def row(self, index, payload, value, status=200, provider="dRPC", url=RPC, key=None):
        projected = dict(provider=provider, payload=payload, status=status, url=url,
                         key=key or digest(encode([url, payload])), value=value)
        target = self.root / f"{index:05d}.gz"
        target.write_bytes(gzip.compress(encode(projected)))
        return target

    def cli(self, *options, code=0):
        result = subprocess.run([sys.executable, "-B", CLI, "--capabilities", *options],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, code, result.stderr)
        if code:
            self.assertEqual(result.stdout, "")
        return result.stdout

    def report(self, code=0):
        output = self.cli("--chain", "1", "--replay", self.root, "--json", code=code)
        if not code:
            return json.loads(output)["capture"]

    def test_all_networks_and_no_implicit_access(self):
        data = json.loads(self.cli("--json"))
        self.assertEqual(data["version"], "historical-capabilities/1")
        self.assertNotIn("capture", data)
        self.assertEqual({c["chainId"] for c in data["chains"]}, set(NETWORKS))
        for c in data["chains"]:
            self.assertTrue(c["gaps"])
            self.assertIn(c["network"], self.cli("--chain", str(c["chainId"])))
        self.assertIn("held", data["states"])
        self.assertIn("synthetic-only", self.cli("--chain", "8453"))
        self.assertEqual(json.loads(self.cli("--chain", "56", "--json"))["chains"][0]["checks"], [])

    def test_arguments_cannot_enable_acquisition(self):
        self.cli("--live", self.root/"new", code=2)
        self.cli("--out", self.root/"write", code=2)
        self.cli("--chain", "1000", code=2)
        self.cli("--replay", self.root, code=2)
        self.assertFalse(list(self.root.iterdir()))

    def test_retries_separate_from_batch_results(self):
        q = query("eth_getBalance")
        self.row(1, q, None, 529)
        self.row(2, q, None, 0)
        self.row(3, [q]*4, ["0x0", None, {"error": "private detail"}, "0x1"])
        data = self.report()
        self.assertEqual(data["attempts"], 3)
        self.assertEqual(data["methods"][0]["counts"], dict(
            http529=1, transportError=1, returned=2, missing=1, providerError=1))
        self.assertNotIn("private detail", str(data))
        self.assertNotIn(RPC, str(data))
        self.assertEqual(data, self.report())

    def test_receipt_execution_not_http_success(self):
        q = query("eth_getTransactionReceipt")
        self.row(1, [q]*5, [dict(status=s) for s in ("0x0", "0x1", False, 2, 0)])
        self.assertEqual(self.report()["methods"][0]["counts"], dict(
            returned=1, failedExecution=2, unknownReceipt=2))

    def test_empty_logs_and_no_code(self):
        self.row(1, [query("eth_getLogs"), query("eth_getCode")], [[], False])
        a, b = self.report()["methods"]
        self.assertEqual(a["counts"], {"returned": 1})
        self.assertEqual(b["counts"], {"empty": 1})

    def test_short_batch(self):
        self.row(1, [query("eth_getLogs")]*2, [[]])
        self.assertEqual(self.report()["methods"][0]["counts"], {"batchError": 2})

    def test_index_errors_and_streams(self):
        self.row(1, None, {"error": "unsupported"}, provider="Routescan",
                 url=hosts(1)["Routescan"]+"?action=txlist")
        self.row(2, {"type": "evm"}, [], provider="SQD",
                 url=hosts(1)["SQD"]+"/"+NETWORKS[1].dataset+"/stream")
        a, b = self.report()["methods"]
        self.assertEqual(a["counts"], {"providerError": 1})
        self.assertEqual(b["counts"], {"empty": 1})
        self.cli("--chain", "56", "--replay", self.root, code=1)

    def test_chain_and_provider_mismatch(self):
        self.row(1, query("eth_chainId"), "0x89")
        self.report(1)
        self.row(1, query("eth_getBalance"), "0x0", url=hosts(56)["dRPC"])
        self.report(1)
        self.row(1, query("eth_getBalance"), "0x0", provider="PublicNode")
        self.report(1)

    def test_untrusted_method_or_key(self):
        self.row(1, query("unsupported"), None)
        self.report(1)
        self.row(1, query("eth_chainId"), "0x1", key="unbound")
        self.report(1)

    def test_missing_or_malformed_sequence(self):
        self.report(1)
        self.row(2, query("eth_getBalance"), "0x1")
        self.report(1)
        (self.root/"00001.gz").write_bytes(b"truncated")
        self.report(1)

    def test_link_rejected(self):
        file = self.row(1, query("eth_getBalance"), "0x1")
        (self.root/"00002.gz").symlink_to(file)
        self.report(1)
