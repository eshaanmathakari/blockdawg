"""Deterministic chaos & fault-injection tests for reorg guard and provider pool."""
import unittest

try:
    from reorg_guard import (
        BlockHeader,
        PoolExhaustedError,
        ProviderEndpoint,
        ProviderFailure,
        ProviderPool,
        ReorgTracker,
    )
except ModuleNotFoundError:
    from tracer.reorg_guard import (
        BlockHeader,
        PoolExhaustedError,
        ProviderEndpoint,
        ProviderFailure,
        ProviderPool,
        ReorgTracker,
    )


def bhash(tag: str) -> str:
    """Build a deterministic 32-byte lowercase hex hash from a short label."""
    raw = tag.encode("ascii").hex()
    return "0x" + raw.zfill(64)[-64:]


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_chain(start: int, count: int, prefix: str, parent: str | None = None) -> list[BlockHeader]:
    headers = []
    prev = parent if parent is not None else bhash(f"{prefix}-genesis")
    for offset in range(count):
        num = start + offset
        h = bhash(f"{prefix}-{num}")
        headers.append(BlockHeader(num, h, prev))
        prev = h
    return headers


class ReorgTests(unittest.TestCase):
    def _run_branch_reorg(self, depth: int) -> None:
        tracker = ReorgTracker(chain_id=1, mode="provisional", finality_depth=10)
        base = make_chain(100, 10, "a")  # blocks 100..109
        for hdr in base:
            upd = tracker.ingest_header(hdr)
            self.assertEqual(upd.status, "accepted")

        # Attach one hop to every block.
        for num in range(100, 110):
            self.assertEqual(tracker.attach_hop(f"hop-{num}", num), "provisional")

        # Fork strictly after common_ancestor = 109 - depth.
        ancestor = 109 - depth
        fork = make_chain(ancestor + 1, depth + 1, "b", parent=base[ancestor - 100].blockHash)
        upd = tracker.ingest_branch(fork)
        self.assertEqual(upd.status, "reorg")
        self.assertIsNotNone(upd.reorg)
        assert upd.reorg is not None
        expected_invalidated = tuple(range(ancestor + 1, 110))
        self.assertEqual(upd.reorg.commonAncestor, ancestor)
        self.assertEqual(upd.reorg.invalidatedBlocks, expected_invalidated)
        self.assertEqual(
            upd.reorg.invalidatedHopIds,
            tuple(sorted(f"hop-{n}" for n in expected_invalidated)),
        )
        self.assertTrue(tracker.canonical_chain_valid())

        # Re-attach invalidated hops onto the new canonical blocks.
        for num in expected_invalidated:
            self.assertNotIn(f"hop-{num}", tracker.hop_blocks)
            self.assertEqual(tracker.attach_hop(f"hop-{num}", num), "provisional")
            self.assertEqual(tracker.headers[num].blockHash, bhash(f"b-{num}"))

        # Unaffected ancestor hop remains intact.
        self.assertEqual(tracker.hop_blocks[f"hop-{ancestor}"], ancestor)

    def test_one_three_and_five_block_reorgs(self) -> None:
        for depth in (1, 3, 5):
            with self.subTest(depth=depth):
                self._run_branch_reorg(depth)

    def test_single_header_replaced_hash_and_parent_mismatch(self) -> None:
        tracker = ReorgTracker(chain_id=8453, mode="provisional", finality_depth=8)
        base = make_chain(10, 3, "main")  # 10, 11, 12
        for hdr in base:
            tracker.ingest_header(hdr)
        tracker.attach_hop("h12", 12)

        # Single-block replaced hash at head 12 (same parent 11).
        alt12 = BlockHeader(12, bhash("alt-12"), base[1].blockHash)
        upd = tracker.ingest_header(alt12)
        self.assertEqual(upd.status, "reorg")
        assert upd.reorg is not None
        self.assertEqual(upd.reorg.reason, "replaced_hash")
        self.assertEqual(upd.reorg.commonAncestor, 11)
        self.assertEqual(upd.reorg.invalidatedBlocks, (12,))
        self.assertEqual(upd.reorg.invalidatedHopIds, ("h12",))
        self.assertTrue(tracker.canonical_chain_valid())

        # Incoming block 13 whose parentHash does not match alt12 unwinds tip 12 cleanly.
        tracker.attach_hop("h12-v2", 12)
        orphan13 = BlockHeader(13, bhash("orphan-13"), bhash("unknown-12"))
        upd2 = tracker.ingest_header(orphan13)
        self.assertEqual(upd2.status, "reorg")
        assert upd2.reorg is not None
        self.assertEqual(upd2.reorg.reason, "parent_mismatch")
        self.assertIsNone(upd2.reorg.commonAncestor)
        self.assertEqual(upd2.reorg.invalidatedHopIds, ("h12-v2",))
        self.assertEqual(tracker.head, 11)
        self.assertTrue(tracker.canonical_chain_valid())

    def test_provisional_to_finalized_promotion_and_protection(self) -> None:
        tracker = ReorgTracker(chain_id=1, mode="provisional", finality_depth=3)
        chain = make_chain(1, 4, "f")  # 1, 2, 3, 4
        for hdr in chain[:3]:
            upd = tracker.ingest_header(hdr)
            self.assertEqual(upd.promotedBlocks, ())
            self.assertEqual(tracker.finality_of(1), "provisional")

        # At head 4, block 1 reaches depth 4 - 1 = 3 and promotes to finalized.
        upd4 = tracker.ingest_header(chain[3])
        self.assertEqual(upd4.promotedBlocks, (1,))
        self.assertEqual(tracker.finality_of(1), "finalized")
        self.assertEqual(tracker.finality_of(2), "provisional")

        # Attempted reorg touching finalized block 1 is blocked.
        bad = BlockHeader(1, bhash("evil-1"), chain[0].parentHash)
        blocked = tracker.ingest_header(bad)
        self.assertEqual(blocked.status, "ignored_finalized")
        self.assertEqual(tracker.headers[1].blockHash, chain[0].blockHash)

        # Finalized mode rejects tracing provisional heights.
        final_tracker = ReorgTracker(chain_id=1, mode="finalized", finality_depth=2)
        for hdr in chain[:3]:
            final_tracker.ingest_header(hdr)
        self.assertTrue(final_tracker.is_traceable(1))
        self.assertFalse(final_tracker.is_traceable(2))
        self.assertFalse(final_tracker.is_traceable(3))


class ProviderChaosTests(unittest.TestCase):
    def _pool(self, clock: FakeClock) -> ProviderPool:
        return ProviderPool(
            [
                ProviderEndpoint("p1", "https://p1.invalid", priority=0),
                ProviderEndpoint("p2", "https://p2.invalid", priority=1),
                ProviderEndpoint("p3", "https://p3.invalid", priority=2),
            ],
            base_cooldown=2.0,
            auth_cooldown=10.0,
            max_cooldown=30.0,
            clock=clock,
        )

    def test_failover_across_auth_throttle_and_cooldown_recovery(self) -> None:
        clock = FakeClock()
        pool = self._pool(clock)

        faults = {
            "p1": ProviderFailure("unauthorized", status=401),
            "p2": ProviderFailure("forbidden", status=403),
        }

        def op_auth(ep: ProviderEndpoint) -> str:
            if ep.name in faults:
                raise faults[ep.name]
            return f"ok:{ep.name}"

        name, val = pool.call(op_auth)
        self.assertEqual((name, val), ("p3", "ok:p3"))
        self.assertEqual(pool.health["p1"].auth_refusals, 1)
        self.assertEqual(pool.health["p2"].auth_refusals, 1)
        self.assertTrue(pool.health["p1"].cooldown_until > clock.now)

        # Advance past auth cooldown: p1 recovers (never permanently banned).
        clock.advance(10.0)
        name, val = pool.call(lambda ep: f"recovered:{ep.name}")
        self.assertEqual((name, val), ("p1", "recovered:p1"))
        self.assertEqual(pool.health["p1"].consecutive_failures, 0)

        # Throttle cascade (429 + 529 with Retry-After) fails over cleanly to p3.
        def op_throttle(ep: ProviderEndpoint) -> str:
            if ep.name == "p1":
                raise ProviderFailure("rate limited", status=429, retry_after=7.0)
            if ep.name == "p2":
                raise ProviderFailure("overloaded", status=529, retry_after=9.0)
            return "ok:p3-after-throttle"

        name, val = pool.call(op_throttle)
        self.assertEqual((name, val), ("p3", "ok:p3-after-throttle"))
        self.assertEqual(pool.health["p1"].throttled_count, 1)
        self.assertEqual(pool.health["p2"].throttled_count, 1)
        self.assertEqual(pool.health["p1"].cooldown_until, clock.now + 7.0)
        self.assertEqual(pool.health["p2"].cooldown_until, clock.now + 9.0)

    def test_mid_stream_drop_timeout_and_exhaustion(self) -> None:
        clock = FakeClock()
        pool = self._pool(clock)

        def op_drop(ep: ProviderEndpoint) -> str:
            if ep.name == "p1":
                raise EOFError("unexpected EOF mid-stream")
            if ep.name == "p2":
                raise TimeoutError("read timed out")
            return "ok:p3"

        name, val = pool.call(op_drop)
        self.assertEqual((name, val), ("p3", "ok:p3"))
        self.assertEqual(pool.health["p1"].last_status, "connection_drop")
        self.assertEqual(pool.health["p2"].last_status, "timeout")

        # When every endpoint fails, PoolExhaustedError surfaces structured diagnostics.
        with self.assertRaises(PoolExhaustedError) as ctx:
            pool.call(lambda ep: (_ for _ in ()).throw(ConnectionResetError("reset")))
        self.assertIn("providers", ctx.exception.summary)
        self.assertTrue(ctx.exception.summary["providers"]["p3"]["coolingDown"])

    def test_partial_json_rpc_batch_failover(self) -> None:
        clock = FakeClock()
        pool = self._pool(clock)
        requests = [
            {"id": 1, "method": "eth_getBlockByNumber", "params": ["0x1", False]},
            {"id": 2, "method": "eth_getBlockByNumber", "params": ["0x2", False]},
            {"id": 3, "method": "eth_getBlockByNumber", "params": ["0x3", False]},
        ]

        def batch_fn(ep: ProviderEndpoint, payload: list[dict]) -> list[dict]:
            ids = [r["id"] for r in payload]
            if ep.name == "p1":
                # Succeeds on 1, returns RPC error on 2, silently drops 3.
                return [
                    {"id": 1, "result": "blk-1"},
                    {"id": 2, "error": {"code": -32005, "message": "limit exceeded"}},
                ]
            if ep.name == "p2":
                # Succeeds on 2, fails mid-stream for 3 by omitting it.
                return [{"id": 2, "result": "blk-2"}] if 2 in ids else []
            return [{"id": i, "result": f"blk-{i}"} for i in ids]

        used, results, missing = pool.call_batch(batch_fn, requests)
        self.assertEqual(used, ["p1", "p2", "p3"])
        self.assertEqual(results, {1: "blk-1", 2: "blk-2", 3: "blk-3"})
        self.assertEqual(missing, [])
        self.assertEqual(pool.health["p1"].last_status, "partial_batch")
        self.assertEqual(pool.health["p2"].last_status, "partial_batch")
        self.assertEqual(pool.health["p3"].last_status, 200)

    def test_divergent_head_detection(self) -> None:
        clock = FakeClock()
        pool = self._pool(clock)

        # Consensus agrees -> None.
        self.assertIsNone(
            pool.check_head_consensus(1, 500, {"p1": bhash("same"), "p2": bhash("same").upper()})
        )

        # Providers disagree -> explicit divergent_head event recorded.
        event = pool.check_head_consensus(
            1, 501, {"p1": bhash("fork-a"), "p2": bhash("fork-b")}
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.signal, "divergent_head")
        self.assertEqual(event.chainId, 1)
        self.assertEqual(event.blockNumber, 501)
        self.assertEqual(
            event.hashesByProvider,
            {"p1": bhash("fork-a"), "p2": bhash("fork-b")},
        )
        self.assertEqual(len(pool.health_snapshot()["divergences"]), 1)


if __name__ == "__main__":
    unittest.main()
