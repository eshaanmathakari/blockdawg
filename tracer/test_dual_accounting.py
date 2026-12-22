"""Deterministic offline unit tests for tracer/dual_accounting.py (pure stdlib)."""
from __future__ import annotations

from fractions import Fraction
import gzip
import json
from pathlib import Path
import tempfile
import unittest

import sys

_TRACER_DIR = str(Path(__file__).resolve().parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)

import dual_accounting as da


def addr(n: int) -> str:
    return "0x" + f"{n:040x}"


def tx_hash(n: int) -> str:
    return "0x" + f"{n:064x}"


ATTACKER = addr(0xA1)
CLEAN_SRC = addr(0xC0)
W1 = addr(0xB1)
W2 = addr(0xB2)
W3 = addr(0xB3)
MIXER = addr(0xD90E)
EXCHANGE = addr(0xE001)
UNSERVED = addr(0xF001)
UNKNOWN_SVC = addr(0xF002)
USDC = addr(0xA0B8)


def make_label(label: str, category: str = "mixer", *, source: str = "https://etherscan.io/address/0x01",
               date: str = "2022-04-22", label_set_id: str = "public-protocols-v1") -> dict:
    return {
        "label": label,
        "category": category,
        "source": source,
        "date": date,
        "labelSetId": label_set_id,
    }


def make_slice(seed_raw: int, transfers: list[dict], *, asset: str = "ETH", seed_to: str = ATTACKER,
               extra_seeds: list[dict] | None = None, unserved: list | dict | None = None,
               provenance: list[dict] | None = None, contract_flags: dict | None = None,
               known_code_hashes: dict | None = None) -> dict:
    seeds = [{
        "tx": tx_hash(1),
        "block": 14442000,
        "txIndex": 0,
        "location": "outer",
        "from": addr(0x9999),
        "to": seed_to,
        "asset": asset,
        "raw": str(seed_raw),
    }]
    if extra_seeds:
        seeds.extend(extra_seeds)
    s: dict = {
        "version": "historical-graph-slice/1",
        "chainId": 1,
        "incident": "synthetic-test",
        "seedTransfers": seeds,
        "transfers": transfers,
    }
    if unserved is not None:
        s["unservedAccounts"] = unserved
    if provenance is not None:
        s["providerProvenance"] = provenance
    if contract_flags is not None:
        s["contractFlags"] = contract_flags
    if known_code_hashes is not None:
        s["knownCodeHashes"] = known_code_hashes
    return s


def make_tx(n: int, block: int, frm: str, to: str, raw: int, *, asset: str = "ETH",
            tx_index: int = 0, location: str = "outer", gas_fee_wei: int = 0) -> dict:
    return {
        "tx": tx_hash(n),
        "block": block,
        "txIndex": tx_index,
        "location": location,
        "from": frm,
        "to": to,
        "asset": asset,
        "raw": str(raw),
        "gasFeeWei": str(gas_fee_wei),
    }


class DualAccountingTests(unittest.TestCase):
    def test_pure_split_and_merge_matches_fifo_and_haircut(self) -> None:
        sl = make_slice(
            1000,
            [
                make_tx(2, 14442001, ATTACKER, W1, 600),
                make_tx(3, 14442002, ATTACKER, W2, 400),
                make_tx(4, 14442003, W1, MIXER, 500),
                make_tx(5, 14442004, W1, W3, 100),
                make_tx(6, 14442005, W2, W3, 400),
                make_tx(7, 14442006, W3, EXCHANGE, 500),
                # Outgoing from terminal must be ignored (stop at terminal).
                make_tx(8, 14442007, MIXER, W3, 500),
            ],
        )
        labels = {
            MIXER: make_label("Tornado Cash Router", "mixer", source="https://github.com/tornadocash/docs"),
            EXCHANGE: make_label("CEX Deposit", "exchange", source="https://etherscan.io/address/0xe001"),
        }
        r = da.trace_dual(sl, labels)
        self.assertTrue(r["conserved"])
        self.assertTrue(da.verify_report_pin(r))
        for name in ("fifo", "haircut"):
            m = r["methods"][name]
            self.assertTrue(m["conserved"])
            self.assertEqual(m["labeledTerminalTotalRaw"], "1000")
            self.assertEqual(m["labeledTerminalShare"], "1/1")
            self.assertEqual(m["labeledTerminalShareDecimal"], "1.000000")
            by_addr = {t["address"]: t["amountRaw"] for t in m["terminals"]}
            self.assertEqual(by_addr, {MIXER: "500", EXCHANGE: "500"})

    def test_comingled_clean_before_tainted_diverges_fifo_vs_haircut(self) -> None:
        # W1 receives 50 clean FIRST, then 100 tainted, then sends 60 to MIXER.
        # FIFO: consumes 50 clean + 10 tainted -> 10 tainted to MIXER, 90 tainted still in W1.
        # Haircut: sends 60 * (100/150) = 40 tainted to MIXER, 60 tainted still in W1.
        sl = make_slice(
            100,
            [
                make_tx(2, 14442001, CLEAN_SRC, W1, 50),
                make_tx(3, 14442002, ATTACKER, W1, 100),
                make_tx(4, 14442003, W1, MIXER, 60),
            ],
        )
        labels = {MIXER: make_label("Mixer", "mixer")}
        r = da.trace_dual(sl, labels)
        self.assertTrue(r["conserved"])
        fifo = r["methods"]["fifo"]
        hc = r["methods"]["haircut"]
        self.assertEqual(fifo["labeledTerminalTotalRaw"], "10")
        self.assertEqual(fifo["coverageGaps"]["still_in_wallet"]["totalRaw"], "90")
        self.assertEqual(hc["labeledTerminalTotalRaw"], "40")
        self.assertEqual(hc["coverageGaps"]["still_in_wallet"]["totalRaw"], "60")
        self.assertNotEqual(fifo["labeledTerminalTotalRaw"], hc["labeledTerminalTotalRaw"])
        self.assertEqual(len(fifo["edges"]), 2)
        self.assertEqual(fifo["edges"][-1]["fifoTaintedRaw"], "10")
        self.assertEqual(fifo["edges"][-1]["haircutTaintedFraction"], "40")

    def test_comingled_clean_after_tainted_with_exact_rational_haircut(self) -> None:
        # W1 receives 100 tainted, then 50 clean, then sends 100 to MIXER.
        # FIFO: 100 tainted leaves first -> 100/100.
        # Haircut: 100 * (100/150) = 200/3 tainted -> 200/3 at MIXER, 100/3 still in W1.
        sl = make_slice(
            100,
            [
                make_tx(2, 14442001, ATTACKER, W1, 100),
                make_tx(3, 14442002, CLEAN_SRC, W1, 50),
                make_tx(4, 14442003, W1, MIXER, 100),
            ],
        )
        r = da.trace_dual(sl, {MIXER: make_label("Mixer", "mixer")})
        self.assertTrue(r["conserved"])
        self.assertEqual(r["methods"]["fifo"]["labeledTerminalTotalRaw"], "100")
        self.assertEqual(r["methods"]["haircut"]["labeledTerminalTotalRaw"], "200/3")
        self.assertEqual(r["methods"]["haircut"]["labeledTerminalShare"], "2/3")
        self.assertEqual(r["methods"]["haircut"]["labeledTerminalShareDecimal"], "0.666667")
        self.assertEqual(r["methods"]["haircut"]["coverageGaps"]["still_in_wallet"]["totalRaw"], "100/3")

    def test_gas_fee_deducted_once_per_tx_and_unobserved_prior_clean(self) -> None:
        # Same tx emits two internal traces from ATTACKER; gasFeeWei=25 must only be charged ONCE.
        sl = make_slice(
            100,
            [
                make_tx(2, 14442001, ATTACKER, MIXER, 30, location="trace:0", gas_fee_wei=25),
                make_tx(2, 14442001, ATTACKER, W1, 40, location="trace:1", gas_fee_wei=25),
                # W1 has 40 tainted and sends 60 -> 20 unobserved prior clean.
                make_tx(3, 14442002, W1, EXCHANGE, 60, gas_fee_wei=0),
            ],
        )
        labels = {
            MIXER: make_label("Mixer", "mixer"),
            EXCHANGE: make_label("Exchange", "exchange"),
        }
        r = da.trace_dual(sl, labels)
        self.assertTrue(r["conserved"])
        for name in ("fifo", "haircut"):
            m = r["methods"][name]
            self.assertEqual(m["labeledTerminalTotalRaw"], "70")
            self.assertEqual(m["coverageGaps"]["gas_fees"]["totalRaw"], "25")
            self.assertEqual(m["coverageGaps"]["still_in_wallet"]["totalRaw"], "5")
            self.assertEqual(m["unobservedPriorCleanRaw"], "20")

    def test_coverage_gaps_unserved_unknown_service_and_hop_limit(self) -> None:
        sl = make_slice(
            1000,
            [
                make_tx(2, 14442001, ATTACKER, UNSERVED, 200),
                make_tx(3, 14442002, ATTACKER, UNKNOWN_SVC, 300),
                make_tx(4, 14442003, ATTACKER, W1, 250),
                make_tx(5, 14442004, W1, W2, 250),  # hits max_hops=2
                make_tx(6, 14442005, ATTACKER, W2, 150),  # hop 1 at W2 (must NOT be blocked by parked hop-2 lot!)
                make_tx(7, 14442006, W2, MIXER, 150),  # forwards hop-1 lot cleanly to MIXER
                make_tx(8, 14442007, ATTACKER, W3, 100),  # remains in wallet W3
            ],
            provenance=[{
                "provider": "dRPC",
                "method": "eth_getLogs",
                "address": UNSERVED,
                "fromBlock": 14442000,
                "toBlock": 14445000,
                "status": "unserved_archive_limit",
                "limitNote": "archive pruned pre-15M",
            }],
            known_code_hashes={UNKNOWN_SVC: "0x" + "ab" * 32},
        )
        r = da.trace_dual(sl, {MIXER: make_label("Mixer", "mixer")}, max_hops=2)
        self.assertTrue(r["conserved"])
        for name in ("fifo", "haircut"):
            m = r["methods"][name]
            self.assertEqual(m["labeledTerminalTotalRaw"], "150")
            self.assertEqual(m["coverageGaps"]["unserved_by_rpc"]["totalRaw"], "200")
            self.assertEqual(m["coverageGaps"]["unknown_service"]["totalRaw"], "300")
            self.assertEqual(m["coverageGaps"]["hop_limit"]["totalRaw"], "250")
            self.assertEqual(m["coverageGaps"]["still_in_wallet"]["totalRaw"], "100")

    def test_rejects_unsourced_labels_and_floats(self) -> None:
        sl = make_slice(100, [])
        for bad in (
            {MIXER: {"label": "M", "category": "mixer", "date": "2022-04-22", "labelSetId": "x"}},
            {MIXER: {"label": "M", "category": "mixer", "source": "http://insecure.example", "date": "2022-04-22", "labelSetId": "x"}},
            {MIXER: {"label": "M", "category": "mixer", "source": "https://etherscan.io/x", "date": "", "labelSetId": "x"}},
            {MIXER: {"label": "M", "category": "mixer", "source": "https://etherscan.io/x", "date": "2022-04-22"}},
            {MIXER: {"label": "M", "category": "unknown_cat", "source": "https://etherscan.io/x", "date": "2022-04-22", "labelSetId": "x"}},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                da.trace_dual(sl, bad)

        bad_slice = make_slice(100, [make_tx(2, 14442001, ATTACKER, W1, 10)])
        bad_slice["transfers"][0]["raw"] = 10.5
        with self.assertRaisesRegex(ValueError, "never bool/float"):
            da.trace_dual(bad_slice, {})

    def test_erc20_separation_and_blockchain_slice_v1(self) -> None:
        sl = {
            "version": "blockchain-slice/1",
            "seed": {
                "chainId": 1,
                "tx": tx_hash(1),
                "blockNumber": 14442000,
                "asset": USDC,
                "recipient": ATTACKER,
                "rawAmount": "25500000000000",
            },
            "chains": {
                "1": {
                    "transfers": [
                        # Unrelated ETH transfer must not mix into USDC accounting.
                        make_tx(2, 14442001, ATTACKER, MIXER, 1000, asset="ETH"),
                        make_tx(3, 14442002, ATTACKER, EXCHANGE, 25500000000000, asset=USDC, gas_fee_wei=999999),
                    ]
                }
            },
        }
        r = da.trace_dual(
            sl,
            {
                MIXER: make_label("Mixer", "mixer"),
                EXCHANGE: make_label("Exchange", "exchange"),
            },
        )
        self.assertTrue(r["conserved"])
        self.assertEqual(r["asset"], USDC)
        self.assertEqual(r["methods"]["fifo"]["labeledTerminalTotalRaw"], "25500000000000")
        self.assertEqual(r["methods"]["fifo"]["coverageGaps"]["gas_fees"]["totalRaw"], "0")
        self.assertEqual(len(r["methods"]["fifo"]["edges"]), 1)

    def test_reproducibility_tamper_detection_and_cli_gzip(self) -> None:
        sl = make_slice(500, [make_tx(2, 14442001, ATTACKER, MIXER, 500)])
        labels = {MIXER: make_label("Tornado", "mixer")}
        r1 = da.trace_dual(sl, labels)
        r2 = da.trace_dual(sl, labels)
        self.assertEqual(r1["reportSha256"], r2["reportSha256"])
        self.assertEqual(da.canonical_json(r1), da.canonical_json(r2))
        self.assertFalse(da.verify_report_pin(dict(r1, seedPrincipalRaw="999")))

        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "slice.json.gz"
            lp = Path(tmp) / "labels.json"
            op = Path(tmp) / "report.json"
            sp.write_bytes(gzip.compress(da.canonical_json(sl)))
            lp.write_text(json.dumps({"labels": labels}), encoding="utf-8")
            rc = da.main(["--slice", str(sp), "--labels", str(lp), "--out", str(op)])
            self.assertEqual(rc, 0)
            loaded = json.loads(op.read_text(encoding="utf-8"))
            self.assertEqual(loaded["reportSha256"], r1["reportSha256"])
            self.assertTrue(da.verify_report_pin(loaded))

    def test_out_of_coverage_chains_and_invalid_haircut_mode(self) -> None:
        sl = make_slice(100, [make_tx(2, 14442001, ATTACKER, MIXER, 100)])
        sl["outOfCoverageChains"] = ["bitcoin", {"chain": "tron", "note": "TRC-20 leg out of EVM scope"}]
        r = da.trace_dual(sl, {MIXER: make_label("Tornado", "mixer")})
        self.assertTrue(r["conserved"])
        for name in ("fifo", "haircut"):
            ooc = r["methods"][name]["coverageGaps"]["out_of_coverage_chain"]
            self.assertEqual(ooc["totalRaw"], "0")
            self.assertEqual(len(ooc["chains"]), 2)
        with self.assertRaisesRegex(ValueError, "invalid haircut_mode"):
            da.trace_dual(sl, {}, haircut_mode="float")

    def _build_dense_mixing_slice(self, rounds: int, wallet_count: int = 12) -> tuple[dict, dict, int]:
        wallets = [addr(0x500 + i) for i in range(wallet_count)]
        transfers: list[dict] = []
        tx_id = 2
        block = 14442001
        seed_raw = 1000 * 10**18

        for i, w in enumerate(wallets):
            transfers.append(make_tx(tx_id, block, CLEAN_SRC, w, (17 + i * 7) * 10**17))
            tx_id += 1
        for i in range(6):
            transfers.append(make_tx(tx_id, block + 1, ATTACKER, wallets[i], 100 * 10**18))
            tx_id += 1
        block += 2
        for rnd in range(rounds):
            src = wallets[rnd % len(wallets)]
            dst = wallets[(rnd + 5) % len(wallets)]
            amt = (31 + (rnd % 13)) * 10**16
            transfers.append(make_tx(tx_id, block + rnd, src, dst, amt))
            tx_id += 1
        for i, w in enumerate(wallets):
            dest = MIXER if i % 2 == 0 else EXCHANGE
            transfers.append(make_tx(tx_id, block + rounds + 10 + i, w, dest, 50 * 10**18))
            tx_id += 1

        labels = {
            MIXER: make_label("Mixer", "mixer"),
            EXCHANGE: make_label("Exchange", "exchange"),
        }
        return make_slice(seed_raw, transfers), labels, seed_raw

    def test_scaled_haircut_matches_exact_and_scales_on_dense_graph(self) -> None:
        import time

        # 1. Exact vs scaled parity on a co-mingled dense mixing graph (within Python's 4300-digit cap).
        sl_small, labels, seed_raw = self._build_dense_mixing_slice(rounds=60)
        t0 = time.perf_counter()
        exact = da.trace_dual(sl_small, labels, haircut_mode="exact")
        t_exact = time.perf_counter() - t0

        t1 = time.perf_counter()
        scaled = da.trace_dual(sl_small, labels, haircut_mode="scaled")
        t_scaled = time.perf_counter() - t1

        self.assertTrue(exact["conserved"])
        self.assertTrue(scaled["conserved"])
        self.assertEqual(scaled["haircutMode"], "scaled")
        self.assertEqual(scaled["methods"]["haircut"]["haircutMode"], "scaled")
        self.assertEqual(scaled["methods"]["haircut"]["haircutScale"], str(da.HAIR_SCALE))

        # FIFO must be 100% identical between exact and scaled modes.
        self.assertEqual(
            exact["methods"]["fifo"]["labeledTerminalTotalRaw"],
            scaled["methods"]["fifo"]["labeledTerminalTotalRaw"],
        )

        # Haircut exact vs scaled shares must agree to well within 10^-18 relative error (>15 decimals).
        e_share = Fraction(exact["methods"]["haircut"]["labeledTerminalTotalRaw"]) / Fraction(seed_raw)
        s_share = Fraction(scaled["methods"]["haircut"]["labeledTerminalTotalRaw"]) / Fraction(seed_raw)
        self.assertLess(abs(e_share - s_share), Fraction(1, 10**18))
        self.assertEqual(
            exact["methods"]["haircut"]["labeledTerminalShareDecimal"],
            scaled["methods"]["haircut"]["labeledTerminalShareDecimal"],
        )
        self.assertLess(t_scaled, t_exact * 2)

        # 2. High-scale 2,000-edge dense mixing graph: scaled stays O(1) and conserved.
        sl_big, labels_big, _ = self._build_dense_mixing_slice(rounds=1970)
        t2 = time.perf_counter()
        big_scaled = da.trace_dual(sl_big, labels_big, haircut_mode="scaled")
        t_big_scaled = time.perf_counter() - t2
        self.assertTrue(big_scaled["conserved"])
        self.assertTrue(da.verify_report_pin(big_scaled))
        self.assertLess(t_big_scaled, 5.0)
        # Unbounded exact Fraction hits Python's 4300-digit int string cap on dense mixing.
        with self.assertRaises(ValueError):
            da.trace_dual(sl_big, labels_big, haircut_mode="exact")

        # 3. Verify auto mode selects exact below threshold and CLI supports --haircut-mode scaled.
        auto_small = da.trace_dual(sl_small, labels, haircut_mode="auto")
        self.assertEqual(auto_small["haircutMode"], "exact")
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "slice.json"
            lp = Path(tmp) / "labels.json"
            op = Path(tmp) / "report.json"
            sp.write_bytes(da.canonical_json(sl_small))
            lp.write_text(json.dumps(labels), encoding="utf-8")
            rc = da.main(["--slice", str(sp), "--labels", str(lp), "--out", str(op), "--haircut-mode", "scaled"])
            self.assertEqual(rc, 0)
            loaded = json.loads(op.read_text(encoding="utf-8"))
            self.assertEqual(loaded["haircutMode"], "scaled")
            self.assertTrue(da.verify_report_pin(loaded))


if __name__ == "__main__":
    unittest.main()
