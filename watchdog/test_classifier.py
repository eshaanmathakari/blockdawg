"""Offline unit tests for BlockDawg Watchdog Layer 2 (bytecode, registry, scorer)."""

from __future__ import annotations

import hashlib
import unittest

from watchdog.bytecode import extract_features, strip_cbor_metadata
from watchdog.models import DeploymentEvent, Scorer, VERDICT_LEVELS, sha256_hex
from watchdog.registry import (
    BENIGN_FACTORIES,
    HIGH_TVL_PROTOCOLS,
    RISKY_FUNDERS,
    is_benign_factory,
    is_known_benign_code_hash,
    lookup_funder,
    lookup_protocol,
)
from watchdog.scorer import HeuristicDecisionModel, score_deployment

_AAVE_V3_POOL = "87870bca3f3fd6335c3f4ce8392d69350b4fa4e2"
_BALANCER_VAULT = "ba12222222228d8ba445958a75a0704d566bf2c8"
_UNISWAP_V3_ROUTER = "e592427a0aece92de3edee1f18e0157c05861564"
_GNOSIS_SAFE_FACTORY = "a6b71e26c5e0845f74c812102ca7114b6a896ab2"
_TORNADO_100_ETH = "a160cdab225685da1d56aa342ad8841c3b53f291"


def _make_event(
    *,
    creation_bytecode: str = "0x",
    deployed_bytecode: str = "0x",
    deployer_nonce: int | None = 10,
    deploy_status: int = 1,
    deploy_logs: tuple[dict, ...] = (),
    factory_address: str | None = None,
) -> DeploymentEvent:
    return DeploymentEvent(
        chain="ethereum",
        chain_id=1,
        block_number=21_000_000,
        block_timestamp=1_735_000_000,
        tx_hash="0x" + "ab" * 32,
        tx_index=0,
        deployer="0x" + "12" * 20,
        contract_address="0x" + "34" * 20,
        creation_bytecode=creation_bytecode,
        deployed_bytecode=deployed_bytecode,
        deployer_nonce=deployer_nonce,
        deploy_status=deploy_status,
        deploy_gas_used=500_000,
        deploy_logs=deploy_logs,
        is_factory_clone=factory_address is not None,
        factory_address=factory_address,
    )


def _push4(sel_hex: str) -> str:
    return "63" + sel_hex.removeprefix("0x").lower()


def _push20(addr_hex: str) -> str:
    return "73" + addr_hex.removeprefix("0x").lower()


class BytecodeWalkerTests(unittest.TestCase):
    def test_push_immediates_are_skipped_no_false_opcodes(self) -> None:
        # PUSH32 containing 0xff (SELFDESTRUCT), 0xf4 (DELEGATECALL), 0xf5 (CREATE2),
        # 0xf2 (CALLCODE), 0x73 (PUSH20), 0x63 (PUSH4) followed by STOP (0x00).
        payload = "fff4f5f27363" + "aa" * 26
        self.assertEqual(len(payload), 64)
        deployed = "0x7f" + payload + "00"

        feats = extract_features("0x", deployed)
        self.assertFalse(feats.has_selfdestruct)
        self.assertFalse(feats.has_delegatecall)
        self.assertFalse(feats.has_create2)
        self.assertFalse(feats.has_callcode)
        self.assertEqual(feats.embedded_addresses, ())
        self.assertEqual(feats.selectors, ())

    def test_real_opcodes_are_counted_after_push(self) -> None:
        # PUSH1 0x00, DELEGATECALL (0xf4), CREATE2 (0xf5), SELFDESTRUCT (0xff)
        deployed = "0x6000f4f5ff"
        feats = extract_features("0x", deployed)
        self.assertTrue(feats.has_delegatecall)
        self.assertTrue(feats.has_create2)
        self.assertTrue(feats.has_selfdestruct)
        self.assertEqual(feats.opcode_counts["DELEGATECALL"], 1)
        self.assertEqual(feats.opcode_counts["CREATE2"], 1)
        self.assertEqual(feats.opcode_counts["SELFDESTRUCT"], 1)

    def test_push20_filters_zero_precompiles_and_bitmasks(self) -> None:
        zero = "00" * 20
        precompile_1 = "00" * 19 + "01"
        precompile_a = "00" * 19 + "0a"
        ones = "ff" * 20
        es = "ee" * 20
        deployed = (
            "0x"
            + _push20(zero)
            + _push20(precompile_1)
            + _push20(precompile_a)
            + _push20(ones)
            + _push20(es)
            + _push20(_AAVE_V3_POOL)
            + "00"
        )
        feats = extract_features("0x", deployed)
        self.assertEqual(feats.embedded_addresses, ("0x" + _AAVE_V3_POOL,))

    def test_edge_case_empty_and_odd_length_and_truncated(self) -> None:
        empty = extract_features("", "0x")
        self.assertEqual(empty.code_size, 0)
        self.assertEqual(empty.creation_size, 0)
        self.assertEqual(empty.code_sha256, hashlib.sha256(b"").hexdigest())

        odd = extract_features("0x600", "0x73aabbcc")
        self.assertEqual(odd.creation_size, 1)
        self.assertEqual(odd.code_size, 4)
        # Truncated PUSH20 should not emit a malformed address.
        self.assertEqual(odd.embedded_addresses, ())

    def test_cbor_metadata_suffix_stripped_without_changing_hash(self) -> None:
        body = bytes.fromhex("600160005500")
        # CBOR map { "ipfs": b"\x01\x02" } = a1 64 69706673 42 0102
        cbor = b"\xa1\x64ipfs\x42\x01\x02"
        # Put 0xff inside metadata? Wait — real cbor payload containing 0xff byte:
        cbor = b"\xa1\x64ipfs\x42\xff\xf4"
        full = body + cbor + len(cbor).to_bytes(2, "big")
        self.assertEqual(strip_cbor_metadata(full), body)

        feats = extract_features("0x", "0x" + full.hex())
        self.assertFalse(feats.has_selfdestruct)
        self.assertFalse(feats.has_delegatecall)
        self.assertEqual(feats.code_size, len(full))
        self.assertEqual(feats.code_sha256, hashlib.sha256(full).hexdigest())

    def test_eip1167_minimal_proxy_detection(self) -> None:
        impl = "11223344556677889900aabbccddeeff00112233"
        eip1167 = "0x363d3d373d3d3d363d73" + impl + "5af43d82803e903d91602b57fd5bf3"
        feats = extract_features("0x", eip1167)
        self.assertTrue(feats.is_eip1167_minimal_proxy)
        self.assertEqual(feats.proxy_target, "0x" + impl)


class RegistryTests(unittest.TestCase):
    def test_registry_lookups_and_citations(self) -> None:
        aave = lookup_protocol("0x" + _AAVE_V3_POOL.upper())
        self.assertIsNotNone(aave)
        assert aave is not None
        self.assertIn("Aave V3", aave["name"])
        self.assertTrue(aave["source"].startswith("https://"))

        tornado = lookup_funder("0x" + _TORNADO_100_ETH.upper())
        self.assertIsNotNone(tornado)
        assert tornado is not None
        self.assertEqual(tornado["category"], "mixer")

        self.assertTrue(is_benign_factory("0x" + _GNOSIS_SAFE_FACTORY))
        self.assertFalse(is_benign_factory("0x" + "99" * 20))
        self.assertFalse(is_known_benign_code_hash("0" * 64))

        for table in (HIGH_TVL_PROTOCOLS, RISKY_FUNDERS, BENIGN_FACTORIES):
            for addr, (name, cat, src) in table.items():
                self.assertTrue(addr.startswith("0x") and len(addr) == 42, addr)
                self.assertEqual(addr, addr.lower(), addr)
                self.assertTrue(name and cat, addr)
                self.assertTrue(src.startswith("https://"), f"{addr}: {src}")


class ScorerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scorer = HeuristicDecisionModel()
        self.assertIsInstance(self.scorer, Scorer)

    def test_standard_erc20_is_dampened_to_benign(self) -> None:
        # Standard ERC-20 selectors with fresh deployer and Uniswap router reference
        deployed = (
            "0x"
            + _push4("a9059cbb")  # transfer
            + _push4("095ea7b3")  # approve
            + _push4("23b872dd")  # transferFrom
            + _push4("70a08231")  # balanceOf
            + _push4("18160ddd")  # totalSupply
            + _push20(_UNISWAP_V3_ROUTER)
            + "00"
        )
        event = _make_event(creation_bytecode="0x6001", deployed_bytecode=deployed, deployer_nonce=0)
        feats = extract_features(event.creation_bytecode, event.deployed_bytecode)
        self.assertTrue(feats.is_erc20_like)
        self.assertEqual(feats.matched_flashloan_selectors, ())

        verdict = score_deployment(event, feats, self.scorer)
        self.assertEqual(verdict.label, "BENIGN")
        self.assertLess(verdict.score, 25)
        codes = {s.code for s in verdict.signals}
        self.assertIn("STANDARD_ERC20_NO_CALLBACK", codes)

    def test_eip1167_proxy_clone_is_benign(self) -> None:
        impl = "11223344556677889900aabbccddeeff00112233"
        eip1167 = "0x363d3d373d3d3d363d73" + impl + "5af43d82803e903d91602b57fd5bf3"
        event = _make_event(
            creation_bytecode="0x6001",
            deployed_bytecode=eip1167,
            deployer_nonce=0,
            factory_address="0x" + _GNOSIS_SAFE_FACTORY,
        )
        verdict = score_deployment(event)
        self.assertEqual(verdict.label, "BENIGN")
        self.assertEqual(verdict.score, 0)
        codes = {s.code for s in verdict.signals}
        self.assertIn("EIP1167_MINIMAL_PROXY", codes)
        self.assertIn("BENIGN_FACTORY_DEPLOYMENT", codes)

    def test_flashloan_multi_protocol_attack_contract_is_critical(self) -> None:
        deployed = (
            "0x"
            + _push4("920f5c84")  # Aave V2/V3 executeOperation
            + _push4("f04f2707")  # Balancer V2 receiveFlashLoan
            + _push20(_AAVE_V3_POOL)
            + _push20(_BALANCER_VAULT)
            + _push20(_UNISWAP_V3_ROUTER)
            + "00"
        )
        event = _make_event(
            creation_bytecode="0x" + "60" * 120,
            deployed_bytecode=deployed,
            deployer_nonce=0,
        )
        verdict = score_deployment(event)
        self.assertEqual(verdict.label, "CRITICAL")
        self.assertGreaterEqual(verdict.score, 75)
        codes = {s.code for s in verdict.signals}
        self.assertIn("FLASHLOAN_CALLBACK", codes)
        self.assertIn("MULTIPLE_FLASHLOAN_CALLBACKS", codes)
        self.assertIn("TARGETS_MULTIPLE_PROTOCOLS", codes)
        self.assertIn("FRESH_DEPLOYER", codes)

    def test_constructor_only_exploit_is_critical_and_hashes_creation_code(self) -> None:
        creation = "0x" + _push20(_BALANCER_VAULT) + _push20(_AAVE_V3_POOL) + "6000" * 60 + "ff"
        logs = tuple({"address": "0x" + "aa" * 20, "topics": [], "data": "0x"} for _ in range(7))
        event = _make_event(
            creation_bytecode=creation,
            deployed_bytecode="0x",
            deployer_nonce=0,
            deploy_status=1,
            deploy_logs=logs,
        )
        feats = extract_features(event.creation_bytecode, event.deployed_bytecode)
        self.assertEqual(feats.code_size, 0)
        self.assertEqual(
            feats.code_sha256,
            hashlib.sha256(bytes.fromhex(creation[2:])).hexdigest(),
        )
        self.assertTrue(feats.has_selfdestruct)

        verdict = score_deployment(event, feats)
        self.assertEqual(verdict.label, "CRITICAL")
        codes = {s.code for s in verdict.signals}
        self.assertIn("EMPTY_RUNTIME_IN_CONSTRUCTOR", codes)
        self.assertIn("HIGH_CONSTRUCTOR_ACTIVITY", codes)
        self.assertIn("TARGETS_MULTIPLE_PROTOCOLS", codes)

    def test_feature_sha256_is_deterministic_and_flat(self) -> None:
        deployed = "0x" + _push4("920f5c84") + _push20(_AAVE_V3_POOL) + "00"
        event = _make_event(creation_bytecode="0x6000", deployed_bytecode=deployed, deployer_nonce=2)
        v1 = score_deployment(event)
        v2 = score_deployment(event)
        self.assertEqual(v1.feature_sha256, v2.feature_sha256)
        self.assertEqual(v1.feature_sha256, sha256_hex(v1.feature_vector))
        self.assertIn(v1.label, VERDICT_LEVELS)
        for k, v in v1.feature_vector.items():
            self.assertIsInstance(k, str)
            self.assertIsInstance(v, (int, bool, str))


if __name__ == "__main__":
    unittest.main()
