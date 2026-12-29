"""Unit tests for semantic generalization, attack-vector metadata, and live API."""

from __future__ import annotations

import json
import unittest

from scanner import (
    ATTACK_VECTORS,
    Finding,
    advisory,
    build_scan_report,
    scan_source,
    scan_source_string,
    verify_report_pin,
)
from scanner.detectors import MAX_SUBMITTED_SOURCE_BYTES


class SemanticGeneralizationTest(unittest.TestCase):
    def test_finding_backward_compatibility_and_new_fields(self) -> None:
        legacy = Finding(
            rule_id="SOL-001",
            title="Test",
            severity="high",
            confidence="medium",
            category="access-control",
            file="A.sol",
            line=1,
            snippet="x",
            evidence_sha256="0" * 64,
            remediation="fix",
        )
        d = legacy.to_dict()
        self.assertNotIn("attack_vector", d)
        self.assertNotIn("confidence_rationale", d)
        self.assertNotIn("defensible_actions", d)

        enriched = Finding(
            rule_id="SOL-018",
            title="Flash callback",
            severity="critical",
            confidence="high",
            category="flash-loan",
            file="A.sol",
            line=2,
            snippet="function onFlashLoan() external {}",
            evidence_sha256="1" * 64,
            remediation="verify msg.sender and initiator",
            attack_vector="flash_loan_manipulation",
            confidence_rationale="Missing caller and initiator checks.",
            defensible_actions=("Pause integration", "Verify caller == lender"),
        )
        ed = enriched.to_dict()
        self.assertEqual(ed["attack_vector"], "flash_loan_manipulation")
        self.assertEqual(ed["confidence_rationale"], "Missing caller and initiator checks.")
        self.assertEqual(ed["defensible_actions"], ["Pause integration", "Verify caller == lender"])

        with self.assertRaises(ValueError):
            Finding(
                rule_id="SOL-001",
                title="Bad vec",
                severity="low",
                confidence="low",
                category="test",
                file="A.sol",
                line=1,
                snippet="x",
                evidence_sha256="0" * 64,
                remediation="fix",
                attack_vector="not_a_real_vector",
            )

    def test_scan_source_string_live_api(self) -> None:
        source = """pragma solidity 0.8.24;
contract FlashBad {
    uint256 public debt;
    function executeOperation(address, uint256 amt, uint256, address initiator, bytes calldata) external returns (bool) {
        debt += amt;
        return true;
    }
}
"""
        report = scan_source_string(source, filename="../evil/FlashBad.sol", chain_id=8453)
        self.assertTrue(verify_report_pin(report))
        self.assertEqual(report["target"], "FlashBad.sol")
        self.assertEqual(report["chain_id"], 8453)
        self.assertGreaterEqual(report["summary"]["total_findings"], 1)
        self.assertIn("flash_loan_manipulation", report["summary"]["by_attack_vector"])
        f0 = report["findings"][0]
        self.assertEqual(f0["rule_id"], "SOL-018")
        self.assertIn(f0["attack_vector"], ATTACK_VECTORS)
        self.assertTrue(f0["confidence_rationale"])
        self.assertTrue(len(f0["defensible_actions"]) >= 1)

        with self.assertRaises(ValueError):
            scan_source_string("contract X {}", filename="bad.txt")
        with self.assertRaises(ValueError):
            scan_source_string("a" * (MAX_SUBMITTED_SOURCE_BYTES + 1), filename="Big.sol")

    def test_cross_helper_cei_and_mutex_suppression(self) -> None:
        vuln_src = """pragma solidity 0.8.24;
contract SplitCEI {
    mapping(address => uint256) public owed;
    function _sendOut(address to, uint256 amt) internal {
        (bool ok, ) = to.call{value: amt}("");
        require(ok);
    }
    function redeem(uint256 amt) external {
        require(owed[msg.sender] >= amt);
        _sendOut(msg.sender, amt);
        owed[msg.sender] -= amt;
    }
}
"""
        _, findings = scan_source(vuln_src, "SplitCEI.sol")
        sol4 = [f for f in findings if f.rule_id == "SOL-004"]
        self.assertEqual(len(sol4), 1)
        self.assertEqual(sol4[0].attack_vector, "reentrancy_callback")
        self.assertIn("Cross-helper", sol4[0].title)
        self.assertIn("_sendOut", sol4[0].confidence_rationale)

        safe_src = """pragma solidity 0.8.24;
contract StatusMutex {
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _status = 1;
    mapping(address => uint256) public balances;
    modifier customLock() {
        require(_status != _ENTERED, "locked");
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }
    function withdraw(uint256 amt) external customLock {
        require(balances[msg.sender] >= amt);
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] -= amt;
    }
}
"""
        _, safe_findings = scan_source(safe_src, "StatusMutex.sol")
        self.assertEqual([f for f in safe_findings if f.rule_id == "SOL-004"], [])

    def test_inherited_custom_auth_and_fake_guard(self) -> None:
        safe_src = """pragma solidity 0.8.24;
abstract contract BaseAuth {
    address public immutable steward;
    constructor(address s) { steward = s; }
    function _assertSteward() internal view { require(msg.sender == steward); }
    modifier stewardGate() { _assertSteward(); _; }
}
contract Vault is BaseAuth {
    uint256 public ratio;
    constructor(address s) BaseAuth(s) {}
    function setRatio(uint256 r) external stewardGate { ratio = r; }
}
"""
        _, safe_findings = scan_source(safe_src, "Vault.sol")
        self.assertEqual(safe_findings, [])

        fake_src = """pragma solidity 0.8.24;
abstract contract BaseFake {
    modifier sentinelOnly(uint256 v) { require(v > 0); _; }
}
contract VaultFake is BaseFake {
    address public recipient;
    function sweep(address to, uint256 v) external sentinelOnly(v) { recipient = to; }
}
"""
        _, fake_findings = scan_source(fake_src, "VaultFake.sol")
        self.assertIn("SOL-001", {f.rule_id for f in fake_findings})

    def test_tainted_abi_decode_sinks(self) -> None:
        src = """pragma solidity 0.8.24;
interface IERC20 { function transferFrom(address f, address t, uint256 a) external; }
contract Relay {
    IERC20 public token;
    function run(bytes calldata raw) external {
        (address src, address tgt, bytes memory data) = abi.decode(raw, (address, address, bytes));
        token.transferFrom(src, address(this), 1);
        (bool ok, ) = tgt.delegatecall(data);
        require(ok);
    }
}
"""
        _, findings = scan_source(src, "Relay.sol")
        rules = {f.rule_id for f in findings}
        self.assertIn("SOL-005", rules)
        self.assertIn("SOL-016", rules)

    def test_advisory_and_sarif_export_semantic_rules_without_source_leak(self) -> None:
        src = """pragma solidity 0.8.24;
contract SecretGov {
    // sensitive_local_comment_xyz
    IERC20 public token;
    mapping(uint256 => uint256) public forVotes;
    function castBallot(uint256 id) external {
        forVotes[id] += token.balanceOf(msg.sender);
    }
}
"""
        meta, findings = scan_source(src, "SecretGov.sol")
        exported = [advisory.export_finding(f, meta["sha256"]) for f in findings]
        report = build_scan_report(
            target="SecretGov.sol",
            files_scanned=[meta],
            findings=exported,
            chain_id=1,
        )
        md = advisory.markdown(report)
        sarif_doc = json.loads(advisory.sarif(report))
        self.assertIn("SOL-019", md)
        self.assertIn("governance_bypass", md)
        self.assertIn("Operational defenses", md)
        self.assertNotIn("sensitive_local_comment_xyz", md)
        props = sarif_doc["runs"][0]["results"][0]["properties"]
        self.assertIn("attackVector", props)
        self.assertIn("defensibleActions", props)
        self.assertNotIn("sensitive_local_comment_xyz", json.dumps(sarif_doc))

    def test_vault_local_alias_virtual_offset_and_backslash_filename(self) -> None:
        safe_vault = """pragma solidity 0.8.24;
contract SafeAliasVault {
    uint256 private constant VIRTUAL_OFFSET = 1000;
    uint256 public totalSupply;
    mapping(address => uint256) public shares;
    IERC20 public token;
    function enter(uint256 assets) external returns (uint256 minted) {
        uint256 bal = token.balanceOf(address(this));
        token.transferFrom(msg.sender, address(this), assets);
        minted = (assets * (totalSupply + VIRTUAL_OFFSET)) / (bal + 1);
        totalSupply += minted;
        shares[msg.sender] += minted;
    }
}
"""
        res = scan_source_string(safe_vault, filename=r"..\windows\sys.sol")
        self.assertEqual(res["target"], "sys.sol")
        self.assertEqual([f for f in res["findings"] if f["rule_id"] == "SOL-015"], [])

        # Asymmetric offset (only one side) must still trigger SOL-015.
        asym_vault = """pragma solidity 0.8.24;
contract AsymVault {
    uint256 public totalSupply;
    IERC20 public token;
    function enter(uint256 assets) external view returns (uint256) {
        uint256 bal = token.balanceOf(address(this));
        return (assets * totalSupply) / (bal + 1);
    }
}
"""
        res_asym = scan_source_string(asym_vault, filename="AsymVault.sol")
        self.assertIn("SOL-015", {f["rule_id"] for f in res_asym["findings"]})


if __name__ == "__main__":
    unittest.main()
