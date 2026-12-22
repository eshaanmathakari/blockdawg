"""Offline deterministic unit tests for tracer/protocol_labels.py (pure stdlib)."""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

_TRACER_DIR = str(Path(__file__).resolve().parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)

import dual_accounting as da
import protocol_labels as pl

_ADDR_RE = re.compile(r"^0x[0-9a-f]{40}$")
_FORBIDDEN_SOURCE_TERMS = ("ofac.treasury.gov", "fbi.gov", "ic3.gov", "elliptic.co", "sanctions")


class ProtocolLabelsTests(unittest.TestCase):
    def test_all_entries_valid_sourced_and_non_circular(self) -> None:
        seen: set[str] = set()
        for address, label, category, role, source, date_iso in pl.PROTOCOL_ENTRIES:
            with self.subTest(address=address, label=label):
                self.assertRegex(address, _ADDR_RE)
                self.assertNotIn(address, seen, f"duplicate address {address}")
                seen.add(address)
                self.assertTrue(label.strip())
                self.assertIn(category, da.TERMINAL_CATEGORIES)
                self.assertIn(role, ("terminal", "swap_hop", "protocol_return"))
                self.assertTrue(source.startswith("https://"))
                low_src = source.lower()
                for term in _FORBIDDEN_SOURCE_TERMS:
                    self.assertNotIn(term, low_src, f"forbidden law-enforcement source in {source}")
                self.assertRegex(date_iso, r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

    def test_default_returns_only_terminal_sinks_and_validates_in_dual_accounting(self) -> None:
        labels = pl.build_independent_protocol_labels()
        roles = pl.list_roles()
        self.assertEqual(len(labels), len(roles["terminal"]))
        self.assertEqual(len(labels), 14)  # 7 Tornado mixers + 7 bridges
        # swap_hop and protocol_return addresses excluded by default
        for addr in roles["swap_hop"] + roles["protocol_return"]:
            self.assertNotIn(addr, labels)
        # Must pass dual_accounting.validate_terminal_labels() cleanly
        validated = da.validate_terminal_labels(labels)
        self.assertEqual(len(validated), 14)
        self.assertTrue(all(v["labelSetId"] == pl.LABEL_SET_ID for v in validated.values()))

    def test_opt_in_defi_hops_and_protocol_returns(self) -> None:
        roles = pl.list_roles()
        with_hops = pl.build_independent_protocol_labels(include_defi_hops=True, include_role=True)
        self.assertEqual(len(with_hops), len(roles["terminal"]) + len(roles["swap_hop"]))
        self.assertEqual(with_hops["0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"]["role"], "swap_hop")

        with_all = pl.build_independent_protocol_labels(
            include_defi_hops=True,
            include_protocol_returns=True,
        )
        self.assertEqual(len(with_all), len(pl.PROTOCOL_ENTRIES))
        self.assertIn("0xcad001c30e96765ac90307669d578219d4fb1dce", with_all)
        self.assertIn("0x3520d5a913427e6f0d6a83e07ccfd41240a7c7a0", with_all)
        da.validate_terminal_labels(with_all)

    def test_write_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "labels.json"
            rc = pl.main(["--out", str(out), "--include-defi-hops"])
            self.assertEqual(rc, 0)
            loaded = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(len(loaded), len(pl.list_roles()["terminal"]) + len(pl.list_roles()["swap_hop"]))
            da.validate_terminal_labels(loaded)


if __name__ == "__main__":
    unittest.main()
