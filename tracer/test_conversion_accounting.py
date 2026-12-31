"""Synthetic, hand-calculated conversions, distinct from historical benchmarks."""

import unittest
from copy import deepcopy
from fractions import Fraction

from tracer.dag_engine import build_dag, replay_dag, snapshot_as_of
from tracer.demo_dags import _addr, _fixture, _hash
from tracer.freeze_packet import build_packet, export_packet
from tracer.verify_freeze_packet import verify

TOKEN = _addr(1001)
L2_TOKEN = _addr(1002)


def fixture():
    seeds, rows, labels, _ = _fixture("bridge")
    seed = seeds[0]
    seed["raw_amount"] = "2"
    # Two tracked units plus two untracked. Swap three for five.
    clean = dict(
        rows[5],
        tx_hash=_hash(90),
        block_number=100,
        timestamp_utc=seed["timestamp_utc"],
        from_address=_addr(200),
        to_address=_addr(11),
        raw_amount="2",
    )
    swap = dict(
        clean,
        tx_hash=_hash(91),
        log_index=7,
        from_address=_addr(11),
        to_address=_addr(11),
        raw_amount="3",
        leg_type="dex_swap",
        metadata=dict(
            protocol="uniswap_v3",
            pool_address=_addr(555),
            token_in=seed["asset"],
            token_out=TOKEN,
            asset_out_symbol="USDC",
            decimals_out=6,
            amount_in_raw="3",
            amount_out_raw="5",
            exact_ratio_num="5",
            exact_ratio_den="3",
            input_log_index=5,
            output_log_index=6,
        ),
    )
    for row, amount in zip(rows[:4], (5, 4, 4, 4)):
        row.update(
            raw_amount=str(amount),
            asset=TOKEN if row["chain_id"] == 1 else L2_TOKEN,
            asset_symbol="USDC",
            decimals=6,
        )
        if row.get("dest_asset"):
            row["dest_asset"] = L2_TOKEN
    return seeds, [clean, swap, *rows[:4]], labels


class ConversionTests(unittest.TestCase):
    def test_bridge_fee_and_terminal(self):
        seeds, rows, labels = fixture()
        dag = build_dag(seeds, rows, labels=labels)
        self.assertEqual(dag, replay_dag(dag["tape"]))
        edge = dag["edges"][1]
        self.assertEqual(edge["fifo_allocated_raw"], "2")
        self.assertEqual(edge["haircut_allocated_raw"], "3/2")
        self.assertEqual(edge["metadata"]["fifo_out_allocated_raw"], "10/3")
        self.assertEqual(edge["metadata"]["haircut_out_allocated_raw"], "5/2")
        cons = dag["summary"]["conservation_check"]
        for method in ("fifo", "haircut"):
            self.assertTrue(cons[method + "_balanced"])
            accounts = cons["details"][0][method]["by_asset"]
            self.assertEqual(len(accounts), 3)
            for a in accounts:
                self.assertEqual(
                    sum(
                        Fraction(a[k + "_raw"])
                        for k in ("principal", "swap_credit", "bridge_credit")
                    ),
                    sum(
                        Fraction(a[k + "_raw"])
                        for k in (
                            "held",
                            "fees",
                            "gap",
                            "terminal",
                            "swap_debit",
                            "bridge_debit",
                        )
                    ),
                )
        self.assertEqual(
            cons["details"][0]["haircut"]["by_asset"][0]["fees_raw"], "1/2"
        )
        packet = build_packet(dag)
        deposit = packet["exchange_requests"][0]["deposits"][0]
        self.assertEqual(deposit["asset"], L2_TOKEN)
        self.assertEqual(deposit["fifo_attributed_raw"], "10/3")
        self.assertEqual(deposit["haircut_attributed_raw"], "2")
        for fmt in ("json", "html", "csv", "md"):
            self.assertIn("uniswap_v3", export_packet(packet, fmt))
        verify(packet)
        snap = snapshot_as_of(dag, 2)
        self.assertEqual(snap["nodes"][-1]["metadata"]["asset"], TOKEN)
        self.assertEqual(snap["nodes"][-1]["remaining_raw_fifo"], "10/3")

    def test_invalid_metadata_and_reused_transfer(self):
        seeds, rows, _ = fixture()
        for field in (
            "exact_ratio_num",
            "exact_ratio_den",
            "amount_in_raw",
            "amount_out_raw",
            "decimals_out",
        ):
            for bad in (1.0, True, False, "-1", "0", "2/3"):
                modified = deepcopy(rows)
                modified[1]["metadata"][field] = bad
                with self.assertRaises(ValueError):
                    build_dag(seeds, modified)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            build_dag(
                seeds, rows + [dict(rows[0], tx_hash=rows[1]["tx_hash"], log_index=5)]
            )

    def test_direct_swap_seed_and_direct_swap_to_exchange(self):
        seeds, rows, labels = fixture()
        swap = dict(rows[1], to_address=_addr(900))
        for seed, transfers in ((seeds, [swap]), ([dict(swap, seed_id="direct")], [])):
            dag = build_dag(seed, transfers, labels=labels)
            packet = build_packet(dag)
            deposit = packet["exchange_requests"][0]["deposits"][0]
            self.assertEqual((deposit["asset"], deposit["raw_amount"]), (TOKEN, "5"))
            self.assertEqual(
                deposit["fifo_attributed_raw"], "10/3" if transfers else "5"
            )
            verify(packet)

    def test_multi_seed_fifo_lot_order(self):
        seeds, rows, labels = fixture()
        seeds.append(dict(seeds[0], seed_id="second", tx_hash=_hash(50)))
        dag = build_dag(seeds, rows[1:], labels=labels)
        post = dag["edges"][-1]["seed_allocations"]
        self.assertEqual(post["seed-1"]["fifo"], "10/3")
        self.assertEqual(post["second"]["fifo"], "2/3")
        self.assertEqual(post["seed-1"]["haircut"], "2")
        self.assertEqual(post["second"]["haircut"], "2")
        verify(build_packet(dag))

    def test_repeated_conversions_above_binary_precision(self):
        seeds, rows, _ = fixture()
        first = rows[1]
        quantity = 2**120 + 1
        first["metadata"].update(
            amount_out_raw=str(quantity), exact_ratio_num=str(quantity)
        )
        second = dict(
            first,
            tx_hash=_hash(92),
            raw_amount=str(quantity),
            asset=TOKEN,
            asset_symbol="USDC",
            decimals=6,
            metadata=dict(
                first["metadata"],
                token_in=TOKEN,
                token_out=_addr(1234),
                asset_out_symbol="OTHER",
                amount_in_raw=str(quantity),
                amount_out_raw="11",
                exact_ratio_num="11",
                exact_ratio_den=str(quantity),
            ),
        )
        dag = build_dag(seeds, [rows[0], first, second])
        edge = dag["edges"][-1]
        self.assertEqual(edge["metadata"]["fifo_out_allocated_raw"], "22/3")
        self.assertEqual(edge["metadata"]["haircut_out_allocated_raw"], "11/2")
        packet = build_packet(dag)
        self.assertFalse(packet["exchange_requests"])
        self.assertIn("22/3", export_packet(packet, "csv"))
        verify(packet)
        packet["incident_summary"]["conversions"][0]["amount_in_raw"] = "4"
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify(packet)
