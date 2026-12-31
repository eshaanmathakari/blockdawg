"""Two independent Ethereum logs from eth_getLogs, not a correlated pair."""

import json
import unittest
from pathlib import Path

from tracer.bridge_correlate import extract_leg_from_log


class AcrossEvmTests(unittest.TestCase):
    def test_bytes32_address_and_static_execution_tuple(self):
        path = Path(__file__).with_name("fixtures") / "across_evm_logs.json"
        deposit, fill = json.loads(path.read_text(encoding="utf-8"))
        source = extract_leg_from_log(deposit, 1)
        self.assertEqual(source.dest_chain_id, 8453)
        self.assertEqual(source.correlation_key, f"1:8453:{int(deposit['topics'][2], 16)}")
        self.assertGreater(int(source.metadata["depositId"]), 2**32)
        self.assertEqual(source.raw_amount, "316800000000000000")
        exit_leg = extract_leg_from_log(fill, 1)
        self.assertEqual(exit_leg.correlation_key, "56:1:1494090")
        self.assertEqual(exit_leg.raw_amount, "17790155")
        self.assertEqual(exit_leg.recipient, "0xc8e9b216a686560023f492d895708b2695004fa4")
        self.assertIn("updatedMessageHash", exit_leg.metadata)
        self.assertNotIn("messageBytes", exit_leg.metadata)
        for data in (fill["data"][:-64], fill["data"] + "00" * 32):
            with self.assertRaises(ValueError):
                extract_leg_from_log(dict(fill, data=data), 1)
