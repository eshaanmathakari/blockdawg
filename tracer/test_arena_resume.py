"""Synthetic checkpoint growth, budget and provider error cases."""
from concurrent.futures import Future
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arena_capture as arena
from arena_reads import Readers
from test_arena_scale import A, B, START, addr, crawl, movement, tx


class CheckpointGrowth(unittest.TestCase):
    def test_grow_then_replay_without_network(self):
        rows = [START] + [movement(i, A, addr(1000+i), i) for i in range(2, 30)]

        def serve(provider, url, payload):
            self.assertEqual(provider, "Routescan")
            q = parse_qs(urlsplit(url).query)
            self.assertEqual(q["action"], ["txlist"])
            selected = [r for r in rows if q["address"][0] in (r["from"], r["to"])]
            return selected, "complete", ""

        def capture(folder, limit, offline=False):
            reader = Readers(folder, offline=offline)
            with patch.object(reader, "_read", side_effect=serve) as network:
                result = arena.capture_arena_slice(
                    "growth", A, [tx(1)], 100, "30m", index_fetch=reader.index,
                    actions=("txlist",), max_addresses=limit, min_expand_wei=1,
                    checkpointed=True, workers=4)
                return result, network.call_count, reader.hits["Routescan"]

        with tempfile.TemporaryDirectory() as tmp:
            small, fresh, hits = capture(tmp, 10)
            self.assertEqual((fresh, hits), (10, 0))
            large, fresh, hits = capture(tmp, 20)
            self.assertEqual((fresh, hits), (10, 10))
            self.assertEqual(large["crawlStats"]["addressesCrawled"], 20)
            self.assertEqual(small["transfers"], large["transfers"])
            replay, fresh, hits = capture(tmp, 20, offline=True)
            self.assertEqual((fresh, hits), (0, 20))
            self.assertEqual(replay, large)

    def test_completed_preempted_read_releases_slot(self):
        def jobs(status):
            job = Future()
            job.set_result(([], status, "", []))
            return {"txlist": job}

        pool = {A: jobs("complete"), B: jobs("error")}
        arena._prefetch(pool, [addr(100), addr(101)], 2, lambda _: jobs("complete"), checkpointed=True)
        self.assertEqual(set(pool), {B, addr(100)})

    def test_normalization_and_endpoint_order(self):
        row = movement(2, A, B, 19, gasUsed="0x5", gasPrice="0x2")
        other = dict(row, value="0x13", transactionIndex="0x2")
        one = crawl([START, row, other], workers=1)
        two = crawl([other, row, START], workers=3)
        self.assertEqual(one["transfers"], two["transfers"])
        self.assertEqual(len(one["transfers"]), 2)
        self.assertEqual(one["transfers"][1]["gasFeeWei"], "10")
        self.assertEqual(one["transfers"][1]["raw"], "19")

    def test_conflicting_values_not_double_counted(self):
        row = movement(2, A, B, 19)
        for conflict in (dict(row, value="20"), dict(row, gasUsed="20", gasPrice="1")):
            result = crawl([START, row, conflict])
            self.assertEqual(result["transfers"], result["seedTransfers"])
            self.assertEqual(result["crawlStats"]["executionConflicts"], 1)
            self.assertTrue({A, B}.issubset(result["unexpandedAccounts"]))

    def test_cache_provider_and_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            reader = Readers(tmp, index_budget=0)
            args = ("txlist", A, 100, 120, 1, 10)
            with patch("arena_reads.request.build_opener") as opener:
                self.assertEqual(reader.index(*args)[1], "unserved_archive_limit")
                opener.assert_not_called()
            offline = Readers(tmp, offline=True)
            self.assertEqual(offline.index(*args)[2], "local request ceiling")
            self.assertEqual(offline.cached_failures["Routescan"], 1)
            path, = Path(tmp).glob("*.gz")
            obj = json.loads(gzip.decompress(path.read_bytes()))
            self.assertEqual(obj["provider"], "Routescan")
            obj["provider"] = "dRPC"
            path.write_bytes(gzip.compress(json.dumps(obj).encode()))
            with self.assertRaises(ValueError):
                offline.index(*args)


class ProviderStops(unittest.TestCase):
    def test_budget_includes_retries(self):
        reader = Readers(retries=3, index_budget=1)
        with patch("arena_reads.request.build_opener") as build:
            build.return_value.open.side_effect = HTTPError("", 503, "", {}, None)
            self.assertEqual(reader.index("txlist", A, 100, 120, 1, 10)[2], "local request ceiling")
            self.assertEqual(build.call_count, 1)

    def test_refusal_and_throttling_are_shared(self):
        for code in (403, 429):
            reader = Readers(retries=1)
            gate = reader.gates["Routescan"]
            gate.interval = 0
            with patch("arena_reads.request.build_opener") as build, patch.object(gate, "pause") as pause:
                build.return_value.open.side_effect = HTTPError("", code, "", {"Retry-After": "17"}, None)
                self.assertNotEqual(reader.index("txlist", A, 1, 2, 1, 10)[1], "complete")
                self.assertEqual(reader.index("txlistinternal", B, 1, 2, 1, 10)[1], "unserved_archive_limit")
                self.assertEqual(build.call_count, 1 if code == 403 else 2)
                if code == 429:
                    pause.assert_called_with(17)
                self.assertIsNone(reader.gates["dRPC"].refusal)

    def test_repeated_transport_errors_stop_new_reads(self):
        reader = Readers(retries=0)
        reader.gates["Routescan"].interval = 0
        with patch("arena_reads.request.build_opener") as build, patch.object(reader.gates["Routescan"], "pause"):
            build.return_value.open.side_effect = TimeoutError()
            for _ in range(8):
                result = reader.index("txlist", A, 1, 2, 1, 10)
            self.assertEqual(build.call_count, 5)
            self.assertEqual(result[1], "unserved_archive_limit")
