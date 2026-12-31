"""Adversarial accounting, evidence isolation, and acquisition boundaries."""

from copy import deepcopy
from fractions import Fraction
from unittest import TestCase
from unittest.mock import patch

from tracer.dag_engine import build_dag, replay_dag, snapshot_as_of, topological_order
from tracer.dag_schema import pin, canonical
from tracer.demo_dags import build_demo, _fixture
from tracer.freeze_packet import build_packet, export_packet
from tracer.live_orchestrator import run_live, expand_node, Gap
from tracer.verify_freeze_packet import verify


class DagTests(TestCase):
    def test_cycle_is_temporal_and_every_credit_balances(self):
        for preset in ("bridge", "divergence", "loop"):
            dag = build_demo(preset)
            self.assertEqual(canonical(replay_dag(dag["tape"])), canonical(dag))
            nodes = {n["node_id"]: n for n in dag["nodes"]}
            self.assertEqual(len(topological_order(nodes, dag["edges"])), len(nodes))
            for edge in dag["edges"]:
                self.assertLess(
                    nodes[edge["source_node_id"]]["layer"],
                    nodes[edge["target_node_id"]]["layer"],
                )
            for d in dag["summary"]["conservation_check"]["details"]:
                for method in ("fifo", "haircut"):
                    self.assertEqual(
                        sum(
                            Fraction(d[method][k + "_raw"])
                            for k in ("terminal", "held", "gap", "fees")
                        ),
                        int(d["principal_raw"]),
                    )
            if preset == "loop":
                self.assertTrue(any(n["is_loopback"] for n in nodes.values()))
            if preset == "bridge":
                self.assertEqual(len(dag["summary"]["unresolved_bridges"]), 1)
                self.assertEqual(d["fifo"]["gap_raw"], str(10**18))
            if preset == "divergence":
                self.assertNotEqual(d["fifo"]["cex_raw"], d["haircut"]["cex_raw"])

    def test_multi_seed_fee_and_fraction(self):
        seeds, rows, labels, _ = _fixture("divergence")
        s = seeds[0]
        s["raw_amount"] = "11"
        other = dict(s, seed_id="second", tx_hash="0x" + "f" * 64, raw_amount="8")
        fee = dict(rows[1], leg_type="fee", raw_amount="3")
        d = build_dag([s, other], [fee], labels=labels)
        a, b = d["summary"]["conservation_check"]["details"]
        self.assertEqual(a["fifo"]["fees_raw"], "3")
        self.assertEqual(b["fifo"]["fees_raw"], "0")
        self.assertEqual(a["haircut"]["fees_raw"], "33/19")
        self.assertEqual(b["haircut"]["fees_raw"], "24/19")

    def test_bad_money_and_duplicate(self):
        seeds, rows, _, _ = _fixture("loop")
        for bad in [1.0, True, False, 1, "1.0", "-1", "01", "1/2"]:
            with self.assertRaises(ValueError):
                build_dag([dict(seeds[0], raw_amount=bad)], rows)
            with self.assertRaises(ValueError):
                build_dag(seeds, [dict(rows[0], raw_amount=bad)])
        with self.assertRaises(ValueError):
            build_dag(seeds, rows + rows)

    def test_past_pin_stable_under_future_observation(self):
        seeds, rows, labels, _ = _fixture("loop")
        cutoff = rows[1]["timestamp_utc"]
        past = snapshot_as_of(build_dag(seeds, rows[:2], labels=labels), cutoff)
        future = deepcopy(rows)
        future[-1]["timestamp_utc"] = cutoff
        future[-1]["observation_time"] = "2030-01-01T00:00:00Z"
        full = build_dag(seeds, future, labels=labels)
        self.assertEqual(past, snapshot_as_of(full, cutoff))
        self.assertNotIn(future[-1]["tx_hash"], str(past))
        self.assertFalse(snapshot_as_of(full, "2000-01-01T00:00:00Z")["edges"])

    def test_recomputed_packet_pin_cannot_change_deposit(self):
        p = build_packet(build_demo("bridge"))
        verify(p)
        p["exchange_requests"][0]["deposits"][0]["fifo_attributed_raw"] = "1"
        with self.assertRaises(ValueError):
            verify(pin(p, "packet_sha256"))
        p["exchange_requests"][0]["service_name"] = "<script>alert(1)</script>"
        self.assertNotIn("<script>", export_packet(p, "html"))

    @patch("tracer.live_orchestrator._request", side_effect=Gap("rate_limit"))
    def test_no_fabricated_seed_or_demo_io(self, network):
        events = []
        req = dict(chain_id=1, tx_hash="0x" + "a" * 64, max_budget=1)
        d = run_live(req, lambda *args: events.append(args), lambda: False)
        self.assertFalse(d["seeds"])
        self.assertEqual(d["summary"]["coverage_gaps"][0]["reason"], "rate_limit")
        self.assertEqual(network.call_count, 1)
        with self.assertRaises(ValueError):
            build_packet(d)
        demo = build_demo("bridge", max_hops=2)
        node = next(
            n for n in demo["nodes"] if n["expandable"] and n["chain_id"] == 42161
        )
        expanded = expand_node(
            demo, node["node_id"], 2, True, 30, lambda *args: None, lambda: False
        )
        self.assertGreater(len(expanded["edges"]), len(demo["edges"]))
        self.assertEqual(network.call_count, 1)

    def test_indexed_history_never_duplicates_seed(self):
        seed, rows, _, _ = _fixture("divergence")

        def provider(r):
            return {
                "hash": r["tx_hash"],
                "blockNumber": str(r["block_number"]),
                "timeStamp": str(1700000000 + r["block_number"]),
                "value": r["raw_amount"],
                "from": r["from_address"],
                "to": r["to_address"],
            }

        for c in (1, 56, 137, 42161, 8453):
            req = dict(
                chain_id=c, address=seed[0]["to_address"], max_hops=1, max_budget=2
            )
            with patch(
                "tracer.live_orchestrator._request",
                return_value={"result": [provider(seed[0]), provider(rows[1])]},
            ):
                d = run_live(req, lambda *a: None, lambda: False)
                self.assertEqual(len(d["edges"]), 2)
                self.assertEqual(d["provenance_class"], "user_submitted_unverified")
                self.assertEqual(d, replay_dag(d["tape"]))

    def test_synthetic_labels_still_obey_knowledge_time(self):
        seeds, rows, labels, _ = _fixture("divergence")
        labels[1, rows[3]["to_address"]].update(
            observation_time="2099-01-01T00:00:00Z", label="withheld"
        )
        d = build_dag(seeds, rows, labels=labels)
        self.assertNotIn("withheld", str(snapshot_as_of(d, "2090-01-01T00:00:00Z")))

    def test_across_locator_is_checked_against_both_receipts(self):
        from tracer.test_bridge_correlate import (
            make_across_deposit_log,
            make_across_fill_log,
            addr,
        )
        from tracer.live_orchestrator import Client, _across
        from tracer.open_labels import TOKENS, SPOKES
        from unittest.mock import Mock

        def usdc(chain):
            return next(a for (c, a), v in TOKENS.items() if c == chain and v == "USDC")

        args = [usdc(1), usdc(8453), 100, 97]
        src = make_across_deposit_log(8453, 123, addr(1), *args, addr(3))
        dst = make_across_fill_log(1, 123, addr(2), *args, addr(1), addr(3))

        def receipt(log, c):
            log["address"] = SPOKES[c]
            return dict(
                status="0x1",
                transactionIndex="0x1",
                transactionHash=log["transactionHash"],
                blockNumber=log["blockNumber"],
                blockHash="block",
                logs=[log],
            )

        client = Mock(spec=Client)
        client.rpc.side_effect = [
            receipt(src, 1),
            dict(hash="block", timestamp=1735646400),
            receipt(dst, 8453),
            dict(hash="block", timestamp="0x67748580"),
        ]
        client.read.return_value = {"fillTx": dst["transactionHash"]}
        row = dict(
            chain_id=1,
            tx_hash=src["transactionHash"],
            from_address=addr(1),
            to_address=SPOKES[1],
            asset=usdc(1),
            asset_symbol="USDC",
            raw_amount="100",
            decimals=6,
            timestamp_utc="2024-12-31T12:00:00Z",
            block_number=20000200,
            log_index=5,
            seed_id="credit",
        )
        inbound = _across(client, row)
        d = build_dag([row], [inbound], mode="live")
        self.assertEqual(len(d["edges"]), 2)
        self.assertEqual(
            d["summary"]["conservation_check"]["details"][0]["haircut"]["fees_raw"], "3"
        )
        self.assertEqual(d, replay_dag(d["tape"]))
