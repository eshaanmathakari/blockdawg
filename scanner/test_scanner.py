"""Unit tests for the proactive defensive smart-contract and script scanner."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from scanner import (
    SCAN_REPORT_VERSION,
    WATCHLIST_VERSION,
    build_scan_report,
    build_watchlist,
    cli,
    scan_path,
    scan_source,
    verify_report_pin,
    verify_watchlist_pin,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

CLEAN_SOLIDITY = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CleanVault {
    address public immutable owner;
    mapping(address => uint256) public balances;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier nonReentrant() {
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        require(msg.sender != address(0), "zero");
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(msg.sender != address(0), "zero");
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function balanceOf(address user) external view returns (uint256) {
        return balances[user];
    }

    function emergencyDestroy() external onlyOwner {
        selfdestruct(payable(owner));
    }
}
"""

VULNERABLE_SOLIDITY = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract VulnerableBank {
    mapping(address => uint256) public balances;
    address public owner;

    function authWithdraw(address payable to, uint256 amt) public {
        require(tx.origin == owner, "bad origin");
        to.send(amt);
    }

    function reentrantWithdraw(uint256 amt) external {
        (bool ok, ) = msg.sender.call{value: amt}("");
        balances[msg.sender] -= amt;
    }

    function forwardCall(address impl, bytes calldata data) external {
        impl.delegatecall(data);
    }

    function destroy() public {
        selfdestruct(payable(msg.sender));
    }
}
"""

CLEAN_JS = """\
import { ethers } from "ethers";
const key = process.env.PRIVATE_KEY;
// rejectUnauthorized: false should be ignored inside a comment
// token.approve(spender, ethers.MaxUint256);
export async function approveExact(token, spender, amount) {
  return token.approve(spender, amount);
}
"""

VULNERABLE_JS = """\
const privateKey = "0x" + "ab";
const deployer_private_key = "0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001";
const agent = new https.Agent({ rejectUnauthorized: false });
await token.approve(router, ethers.MaxUint256);
"""

CLEAN_PY = """\
import os
import requests

PRIVATE_KEY = os.getenv("PRIVATE_KEY", "")
# verify=False in comment must not trigger
def fetch(url):
    return requests.get(url, verify=True, timeout=10)
"""

VULNERABLE_PY = """\
import requests
import ssl

SIGNING_KEY = "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
requests.get("https://example.invalid", verify=False)
ctx = ssl._create_unverified_context()
token.approve(spender, MAX_UINT256)
"""


class ScannerDetectorsTest(unittest.TestCase):
    def test_clean_fixtures_produce_no_findings(self) -> None:
        for src, path in (
            (CLEAN_SOLIDITY, "CleanVault.sol"),
            (CLEAN_JS, "clean.js"),
            (CLEAN_PY, "clean.py"),
        ):
            _, findings = scan_source(src, path)
            self.assertEqual(findings, [], f"Unexpected findings for {path}: {findings}")

    def test_vulnerable_solidity_rules(self) -> None:
        _, findings = scan_source(VULNERABLE_SOLIDITY, "VulnerableBank.sol")
        rules = {f.rule_id for f in findings}
        self.assertTrue(
            {"SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-005", "SOL-006", "SOL-007"}.issubset(rules),
            f"Missing expected Solidity rules, got {sorted(rules)}",
        )
        # Ensure remediation text is present on every finding
        for f in findings:
            self.assertTrue(f.remediation)
            self.assertEqual(len(f.evidence_sha256), 64)

    def test_vulnerable_js_rules_and_secret_redaction(self) -> None:
        _, findings = scan_source(VULNERABLE_JS, "deploy.js")
        rules = {f.rule_id for f in findings}
        self.assertEqual(rules, {"SCR-001", "SCR-002", "SCR-003"})
        secret_findings = [f for f in findings if f.rule_id == "SCR-001"]
        for f in secret_findings:
            self.assertNotIn("11112222333344445555666677778888", f.snippet)

    def test_vulnerable_python_rules_and_secret_redaction(self) -> None:
        _, findings = scan_source(VULNERABLE_PY, "bot.py")
        rules = {f.rule_id for f in findings}
        self.assertEqual(rules, {"SCR-001", "SCR-002", "SCR-003"})
        secret_findings = [f for f in findings if f.rule_id == "SCR-001"]
        self.assertEqual(len(secret_findings), 2)
        for f in secret_findings:
            self.assertNotIn("abcdef0123456789abcdef0123456789", f.snippet)
            self.assertNotIn("abandon abandon abandon", f.snippet)

    def test_legacy_unhardened_registry_still_detected(self) -> None:
        legacy_registry = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract CaseRegistry {
    struct Case {
        uint256 id;
        string suspectAddress;
        string reportHash;
        uint256 timestamp;
        address investigator;
    }

    mapping(uint256 => Case) public cases;
    uint256 public caseCount;

    event CaseFiled(uint256 indexed caseId, string suspectAddress, string reportHash, address investigator);

    function fileCase(string memory _suspectAddress, string memory _reportHash) public {
        caseCount++;
        cases[caseCount] = Case(caseCount, _suspectAddress, _reportHash, block.timestamp, msg.sender);
        emit CaseFiled(caseCount, _suspectAddress, _reportHash, msg.sender);
    }
}
"""
        _, findings = scan_source(legacy_registry, "LegacyCaseRegistry.sol")
        sol_001 = [f for f in findings if f.rule_id == "SOL-001" and "fileCase" in f.title]
        self.assertEqual(len(sol_001), 1, f"Expected SOL-001 on fileCase, got {findings}")
        self.assertEqual(sol_001[0].line, 18)
        self.assertIn("SOL-007", {f.rule_id for f in findings})

    def test_dogfood_case_registry(self) -> None:
        hardened_registry = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CaseRegistry {
    address public owner;
    mapping(address => bool) public authorizedReporters;
    mapping(uint256 => bytes32) public manifests;
    uint256 public caseCount;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier onlyAuthorized() {
        require(msg.sender == owner || authorizedReporters[msg.sender], "not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedReporters[msg.sender] = true;
    }

    function setReporter(address _reporter, bool _authorized) external onlyOwner {
        require(_reporter != address(0), "zero address");
        authorizedReporters[_reporter] = _authorized;
    }

    function fileCase(bytes32 _manifestPin) external onlyAuthorized returns (uint256) {
        require(_manifestPin != bytes32(0), "empty manifest pin");
        caseCount++;
        manifests[caseCount] = _manifestPin;
        return caseCount;
    }
}
"""
        meta, findings = scan_source(hardened_registry, "CaseRegistry.sol")
        report = build_scan_report(
            target="CaseRegistry.sol",
            files_scanned=[meta],
            findings=findings,
            chain_id=8453,
        )
        self.assertEqual(report.version, SCAN_REPORT_VERSION)
        self.assertTrue(verify_report_pin(report.to_dict()))
        self.assertEqual(report.findings, (), f"Expected hardened CaseRegistry fixture to scan clean, got {report.findings}")

    def test_deterministic_pinning_and_watchlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "VulnerableBank.sol").write_text(VULNERABLE_SOLIDITY, encoding="utf-8")
            (root / "CleanVault.sol").write_text(CLEAN_SOLIDITY, encoding="utf-8")

            m1, f1 = scan_path(root)
            r1 = build_scan_report(target="fixture", files_scanned=m1, findings=f1, chain_id=1)
            m2, f2 = scan_path(root)
            r2 = build_scan_report(target="fixture", files_scanned=m2, findings=f2, chain_id=1)
            self.assertEqual(r1.report_sha256, r2.report_sha256)
            self.assertEqual(r1.to_json(), r2.to_json())

            tampered = r1.to_dict()
            tampered["chain_id"] = 137
            self.assertFalse(verify_report_pin(tampered))

            wl = build_watchlist(
                r1,
                address_map={"VulnerableBank.sol": "0xAbCd000000000000000000000000000000001234"},
                min_severity="high",
            )
            self.assertEqual(wl.version, WATCHLIST_VERSION)
            self.assertTrue(verify_watchlist_pin(wl.to_dict()))
            self.assertEqual(len(wl.entries), 1)
            entry = wl.entries[0]
            self.assertEqual(entry.chain_id, 1)
            self.assertEqual(entry.address, "0xabcd000000000000000000000000000000001234")
            self.assertEqual(entry.max_severity, "critical")
            self.assertEqual(entry.source_sha256, next(x["sha256"] for x in m1 if x["path"] == "VulnerableBank.sol"))
            self.assertIn("SOL-001", entry.finding_ids)

    def test_cli_outputs_report_and_watchlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "VulnerableBank.sol"
            target.write_text(VULNERABLE_SOLIDITY, encoding="utf-8")
            addr_map = root / "addresses.json"
            addr_map.write_text(
                json.dumps({"VulnerableBank.sol": "0x000000000000000000000000000000000000dEaD"}),
                encoding="utf-8",
            )
            report_out = root / "report.json"
            watchlist_out = root / "watchlist.json"

            exit_code = cli.main(
                [
                    str(target),
                    "--chain-id",
                    "42161",
                    "--out",
                    str(report_out),
                    "--watchlist",
                    str(watchlist_out),
                    "--address-map",
                    str(addr_map),
                    "--min-severity",
                    "high",
                ]
            )
            self.assertEqual(exit_code, 0)

            report_data = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertTrue(verify_report_pin(report_data))
            self.assertEqual(report_data["chain_id"], 42161)
            self.assertEqual(report_data["min_severity"], "high")
            # Low/medium findings filtered out by --min-severity high
            self.assertTrue(all(f["severity"] in ("high", "critical") for f in report_data["findings"]))

            watchlist_data = json.loads(watchlist_out.read_text(encoding="utf-8"))
            self.assertTrue(verify_watchlist_pin(watchlist_data))
            self.assertEqual(watchlist_data["source_report_sha256"], report_data["report_sha256"])
            self.assertEqual(watchlist_data["entries"][0]["address"], "0x000000000000000000000000000000000000dead")

    def test_delegatecall_cast_and_parenthesized_targets(self) -> None:
        source = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract ProxyCases {
    address public immutable trusted;

    constructor(address _trusted) {
        trusted = _trusted;
    }

    function callCast(address impl, bytes calldata data) external {
        (bool ok, ) = address(impl).delegatecall(data);
        require(ok, "fail");
    }

    function callPayable(address impl, bytes calldata data) external {
        (bool ok, ) = payable(impl).delegatecall(data);
        require(ok, "fail");
    }

    function callParens(address impl, bytes calldata data) external {
        (bool ok, ) = (impl).delegatecall(data);
        require(ok, "fail");
    }

    function callNestedCast(uint256 slotVal, bytes calldata data) external {
        (bool ok, ) = address(uint160(slotVal)).delegatecall{gas: 10000}(data);
        require(ok, "fail");
    }

    function callTrusted(bytes calldata data) external view returns (bool ok) {
        (ok, ) = address(trusted).delegatecall(data);
        require(ok, "fail");
    }
}
"""
        _, findings = scan_source(source, "ProxyCases.sol")
        sol_005 = [f for f in findings if f.rule_id == "SOL-005"]
        lines = [f.line for f in sol_005]
        self.assertEqual(lines, [12, 17, 22, 27], f"Unexpected SOL-005 findings: {sol_005}")
        self.assertNotIn("trusted", " ".join(f.title for f in sol_005))

    def test_wave3_detector_edge_cases(self) -> None:
        # 1. SOL-004 FP: local variable assignment after checked CEI .call must NOT trigger SOL-004
        local_var_cei = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SafeLocalAssign {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        bool ok;
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        ok = true;
    }
}
"""
        _, findings = scan_source(local_var_cei, "SafeLocalAssign.sol")
        self.assertEqual(findings, [], f"Expected 0 findings on local-var CEI contract, got {findings}")

        # 2. SOL-001 FN: loose modifier (onlyValid) and non-auth balance check on privileged setter must trigger SOL-001
        loose_auth = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract LooseAuth {
    mapping(address => uint256) public balances;
    address public admin;
    uint256 public fee;

    modifier onlyValid(uint256 v) {
        require(v > 0, "bad");
        _;
    }

    function setFee(uint256 v) external onlyValid(v) {
        fee = v;
    }

    function setAdmin(address nextAdmin) external {
        require(balances[msg.sender] >= 0, "check");
        admin = nextAdmin;
    }
}
"""
        _, findings = scan_source(loose_auth, "LooseAuth.sol")
        sol_001_titles = [f.title for f in findings if f.rule_id == "SOL-001"]
        self.assertEqual(len(sol_001_titles), 2, f"Expected 2 SOL-001 findings, got {findings}")

        # 3. SCR-001 FN: quoted dict/JSON key
        quoted_secret = 'cfg = {"private_key": "0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0009"}\n'
        _, findings = scan_source(quoted_secret, "config.py")
        self.assertEqual({f.rule_id for f in findings}, {"SCR-001"})
        self.assertNotIn("11112222333344445555666677778888", findings[0].snippet)

        # 4. SCR-001 FN: bare 12-word mnemonic on non-keyword variable (and prose must NOT trigger)
        bare_mnemonic = 'w = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"\n'
        _, findings = scan_source(bare_mnemonic, "wallet.py")
        self.assertEqual({f.rule_id for f in findings}, {"SCR-001"})
        self.assertNotIn("abandon abandon", findings[0].snippet)

        prose_line = 'msg = "the system failed because your account does not have the required permission"\n'
        _, prose_findings = scan_source(prose_line, "messages.py")
        self.assertEqual(prose_findings, [])


if __name__ == "__main__":
    unittest.main()
