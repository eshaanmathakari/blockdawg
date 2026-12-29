"""In-distribution regression calibration benchmark for `scanner.detectors`.

NOTE: This suite contains self-authored regression fixtures verifying backward
compatibility across SOL-001..017 and SCR-001..003. For honest out-of-sample,
obfuscated, and adversarial generalization metrics, see
`scanner.holdout_benchmark`.

Pure Python 3.12 stdlib. Runs `scan_source` against a curated corpus of clean
(audited-style) and vulnerable Solidity contracts and Web3 JS/TS/Python scripts,
computing deterministic per-rule and overall precision, recall, F1, false-positive,
and false-negative counts in a SHA-256 content-pinned `scanner-benchmark/1` report.

Strictly defensive detection metrics only — zero exploit generation.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from .detectors import SUPPORTED_EXTENSIONS, scan_source
from .schema import DEFENSIVE_NOTICE, canonical_json, sha256_hex

BENCHMARK_VERSION = "scanner-benchmark/1"


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    if precision + recall == 0.0:
        return 0.0
    return round(2.0 * precision * recall / (precision + recall), 6)


@dataclass(frozen=True)
class BenchmarkCase:
    """Single labeled contract or script fixture for detector calibration."""

    case_id: str
    file_path: str
    language: str
    source: str
    expected_rules: tuple[str, ...]
    category: str = "general"
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.case_id or not self.file_path:
            raise ValueError("case_id and file_path must be non-empty")
        if self.language not in ("solidity", "javascript", "typescript", "python"):
            raise ValueError(f"Unsupported benchmark language: {self.language!r}")
        normalized = tuple(sorted(set(self.expected_rules)))
        object.__setattr__(self, "expected_rules", normalized)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "file_path": self.file_path,
            "language": self.language,
            "category": self.category,
            "expected_rules": list(self.expected_rules),
            "source_sha256": sha256_hex(self.source),
            "notes": self.notes,
        }


@dataclass(frozen=True)
class RuleMetrics:
    """Per-rule confusion-matrix counts and precision/recall/F1 metrics."""

    rule_id: str
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class CaseResult:
    """Scored outcome for a single BenchmarkCase."""

    case_id: str
    file_path: str
    language: str
    category: str
    expected_rules: tuple[str, ...]
    detected_rules: tuple[str, ...]
    true_positives: tuple[str, ...]
    false_positives: tuple[str, ...]
    false_negatives: tuple[str, ...]
    exact_match: bool
    finding_count: int
    source_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "file_path": self.file_path,
            "language": self.language,
            "category": self.category,
            "expected_rules": list(self.expected_rules),
            "detected_rules": list(self.detected_rules),
            "true_positives": list(self.true_positives),
            "false_positives": list(self.false_positives),
            "false_negatives": list(self.false_negatives),
            "exact_match": self.exact_match,
            "finding_count": self.finding_count,
            "source_sha256": self.source_sha256,
        }


@dataclass(frozen=True)
class BenchmarkSummary:
    """Content-pinned scanner-benchmark/1 summary."""

    version: str
    notice: str
    total_cases: int
    clean_cases: int
    vulnerable_cases: int
    clean_zero_fp_cases: int
    exact_match_cases: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float | None
    recall: float | None
    f1: float | None
    per_rule: tuple[RuleMetrics, ...]
    cases: tuple[CaseResult, ...]
    corpus_sha256: str
    benchmark_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "notice": self.notice,
            "corpus_sha256": self.corpus_sha256,
            "overall": {
                "total_cases": self.total_cases,
                "clean_cases": self.clean_cases,
                "vulnerable_cases": self.vulnerable_cases,
                "clean_zero_fp_cases": self.clean_zero_fp_cases,
                "exact_match_cases": self.exact_match_cases,
                "true_positives": self.true_positives,
                "false_positives": self.false_positives,
                "false_negatives": self.false_negatives,
                "precision": self.precision,
                "recall": self.recall,
                "f1": self.f1,
            },
            "per_rule": [r.to_dict() for r in self.per_rule],
            "cases": [c.to_dict() for c in self.cases],
            "benchmark_sha256": self.benchmark_sha256,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=True) + "\n"


def _compute_rule_metrics(
    rule_id: str, tp: int, fp: int, fn: int
) -> RuleMetrics:
    prec = _ratio(tp, tp + fp)
    rec = _ratio(tp, tp + fn)
    return RuleMetrics(
        rule_id=rule_id,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=prec,
        recall=rec,
        f1=_f1(prec, rec),
    )


def run_benchmark(cases: Sequence[BenchmarkCase]) -> BenchmarkSummary:
    """Execute `scan_source` on every case and compute deterministic calibration metrics."""
    if not cases:
        raise ValueError("Benchmark corpus must be non-empty")
    ids = [c.case_id for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate case_id in benchmark corpus")

    ordered = sorted(cases, key=lambda c: c.case_id)
    corpus_digest = sha256_hex(canonical_json([c.to_dict() for c in ordered]))

    tp_by_rule: Counter[str] = Counter()
    fp_by_rule: Counter[str] = Counter()
    fn_by_rule: Counter[str] = Counter()
    all_rules: set[str] = set()
    case_results: list[CaseResult] = []
    clean_cases = 0
    clean_zero_fp = 0
    exact_matches = 0

    for case in ordered:
        meta, findings = scan_source(case.source, case.file_path, language=case.language)
        expected = set(case.expected_rules)
        detected = {f.rule_id for f in findings}
        tps = tuple(sorted(expected & detected))
        fps = tuple(sorted(detected - expected))
        fns = tuple(sorted(expected - detected))

        for r in tps:
            tp_by_rule[r] += 1
        for r in fps:
            fp_by_rule[r] += 1
        for r in fns:
            fn_by_rule[r] += 1
        all_rules.update(expected | detected)

        if not expected:
            clean_cases += 1
            if not fps:
                clean_zero_fp += 1
        exact = not fps and not fns
        if exact:
            exact_matches += 1

        case_results.append(
            CaseResult(
                case_id=case.case_id,
                file_path=case.file_path,
                language=case.language,
                category=case.category,
                expected_rules=tuple(sorted(expected)),
                detected_rules=tuple(sorted(detected)),
                true_positives=tps,
                false_positives=fps,
                false_negatives=fns,
                exact_match=exact,
                finding_count=len(findings),
                source_sha256=meta["sha256"],
            )
        )

    per_rule = tuple(
        _compute_rule_metrics(r, tp_by_rule[r], fp_by_rule[r], fn_by_rule[r])
        for r in sorted(all_rules)
    )
    total_tp = sum(tp_by_rule.values())
    total_fp = sum(fp_by_rule.values())
    total_fn = sum(fn_by_rule.values())
    overall_prec = _ratio(total_tp, total_tp + total_fp)
    overall_rec = _ratio(total_tp, total_tp + total_fn)
    overall_f1 = _f1(overall_prec, overall_rec)

    payload = {
        "version": BENCHMARK_VERSION,
        "notice": DEFENSIVE_NOTICE,
        "corpus_sha256": corpus_digest,
        "overall": {
            "total_cases": len(ordered),
            "clean_cases": clean_cases,
            "vulnerable_cases": len(ordered) - clean_cases,
            "clean_zero_fp_cases": clean_zero_fp,
            "exact_match_cases": exact_matches,
            "true_positives": total_tp,
            "false_positives": total_fp,
            "false_negatives": total_fn,
            "precision": overall_prec,
            "recall": overall_rec,
            "f1": overall_f1,
        },
        "per_rule": [r.to_dict() for r in per_rule],
        "cases": [c.to_dict() for c in case_results],
    }
    digest = sha256_hex(canonical_json(payload))
    return BenchmarkSummary(
        version=BENCHMARK_VERSION,
        notice=DEFENSIVE_NOTICE,
        total_cases=len(ordered),
        clean_cases=clean_cases,
        vulnerable_cases=len(ordered) - clean_cases,
        clean_zero_fp_cases=clean_zero_fp,
        exact_match_cases=exact_matches,
        true_positives=total_tp,
        false_positives=total_fp,
        false_negatives=total_fn,
        precision=overall_prec,
        recall=overall_rec,
        f1=overall_f1,
        per_rule=per_rule,
        cases=tuple(case_results),
        corpus_sha256=corpus_digest,
        benchmark_sha256=digest,
    )


def verify_benchmark_pin(data: Mapping[str, Any]) -> bool:
    """Verify the SHA-256 content pin of a deserialized scanner-benchmark/1 dict."""
    pin = data.get("benchmark_sha256")
    if not isinstance(pin, str) or data.get("version") != BENCHMARK_VERSION:
        return False
    body = {k: v for k, v in data.items() if k != "benchmark_sha256"}
    return sha256_hex(canonical_json(body)) == pin


def builtin_corpus() -> tuple[BenchmarkCase, ...]:
    """Curated labeled corpus of clean audited-style and vulnerable fixtures."""
    return (
        # ----- Clean Solidity fixtures (expected: 0 findings) -----
        BenchmarkCase(
            case_id="clean_sol_vault_nonreentrant",
            file_path="clean/SafeVault.sol",
            language="solidity",
            expected_rules=(),
            category="clean-solidity",
            notes="Pinned pragma, onlyOwner + nonReentrant, CEI order, checked low-level call.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SafeVault {
    address public immutable owner;
    mapping(address => uint256) public balances;
    error Unauthorized();
    error CallFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier nonReentrant() {
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function withdraw(uint256 amount) external nonReentrant onlyOwner {
        uint256 bal = balances[msg.sender];
        require(bal >= amount, "insufficient");
        balances[msg.sender] = bal - amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert CallFailed();
    }
}
""",
        ),
        BenchmarkCase(
            case_id="clean_sol_immutable_delegatecall",
            file_path="clean/ImmutableProxy.sol",
            language="solidity",
            expected_rules=(),
            category="clean-solidity",
            notes="Delegatecall strictly targets an immutable address and checks return flag.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract ImmutableProxy {
    address public immutable implementation;
    address public immutable admin;

    modifier onlyAdmin() {
        require(msg.sender == admin, "forbidden");
        _;
    }

    constructor(address _impl) {
        implementation = _impl;
        admin = msg.sender;
    }

    function forward(bytes calldata data) external onlyAdmin returns (bytes memory) {
        (bool ok, bytes memory ret) = implementation.delegatecall(data);
        require(ok, "delegatecall failed");
        return ret;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="clean_sol_comments_and_strings",
            file_path="clean/CommentsOnly.sol",
            language="solidity",
            expected_rules=(),
            category="clean-solidity",
            notes="Dangerous keywords appear only in comments and string literals.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// Never use pragma solidity ^0.8.0; or tx.origin == owner
/* selfdestruct(payable(msg.sender)); target.call(""); */
contract CommentsOnly {
    string public constant NOTE = "tx.origin and selfdestruct are forbidden";
    uint256 public value;

    function getNote() external view returns (string memory) {
        return NOTE;
    }

    function getValue() external view returns (uint256) {
        return value;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="clean_sol_checked_allowlist_delegatecall",
            file_path="clean/AllowlistedRouter.sol",
            language="solidity",
            expected_rules=(),
            category="clean-solidity",
            notes="Delegatecall target is verified against an explicit allowlist before invocation.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract AllowlistedRouter {
    address public immutable owner;
    mapping(address => bool) public allowed;

    constructor() {
        owner = msg.sender;
    }

    function execute(address target, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        require(allowed[target], "target not allowed");
        (bool ok, bytes memory res) = target.delegatecall(data);
        require(ok, "failed");
        return res;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="clean_sol_readonly_math",
            file_path="clean/PriceMath.sol",
            language="solidity",
            expected_rules=(),
            category="clean-solidity",
            notes="Pure/view functions only; zero state mutations.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract PriceMath {
    uint256 public constant BPS = 10000;

    function feeOf(uint256 amount, uint256 bps) external pure returns (uint256) {
        require(bps <= BPS, "bad bps");
        return (amount * bps) / BPS;
    }
}
""",
        ),
        # ----- Clean JS / TS / Python script fixtures (expected: 0 findings) -----
        BenchmarkCase(
            case_id="clean_js_env_exact_approve",
            file_path="clean/deploy.ts",
            language="typescript",
            expected_rules=(),
            category="clean-script",
            notes="Loads signer key from env, placeholder ignored, exact ERC-20 approve amount.",
            source="""import { ethers } from "ethers";

const deployerKey = process.env.DEPLOYER_KEY ?? "";
const exampleKey = "your_private_key_here";
const zeroKey = "0x0000000000000000000000000000000000000000000000000000000000000000";

export async function run(token: any, spender: string, exactAmount: bigint) {
  // Never set rejectUnauthorized: false in production
  const tx = await token.approve(spender, exactAmount);
  return { tx, exampleKey, zeroKey, configured: Boolean(deployerKey) };
}
""",
        ),
        BenchmarkCase(
            case_id="clean_py_env_verified_tls",
            file_path="clean/monitor.py",
            language="python",
            expected_rules=(),
            category="clean-script",
            notes="Env-loaded key, verify=True, default SSL context, exact approval.",
            source="""import os
import ssl
import requests

PRIVATE_KEY = os.environ.get("SIGNER_KEY", "")
LABEL_KEY = "SIGNER_ENV_KEY"
CTX = ssl.create_default_context()

def fetch(url: str, token, spender: str, exact_amount: int):
    # Do not pass verify=False
    resp = requests.get(url, verify=True, timeout=10)
    token.approve(spender, exact_amount)
    return resp.status_code, bool(PRIVATE_KEY), LABEL_KEY, CTX
""",
        ),
        # ----- Vulnerable Solidity fixtures -----
        BenchmarkCase(
            case_id="vuln_sol_001_007_registry",
            file_path="vuln/OpenRegistry.sol",
            language="solidity",
            expected_rules=("SOL-001", "SOL-007"),
            category="vuln-solidity",
            notes="Floating pragma and permissionless state-changing function.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract OpenRegistry {
    mapping(address => bytes32) public records;

    function record(address subject, bytes32 digest) public {
        records[subject] = digest;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_sol_001_mint",
            file_path="vuln/OpenMint.sol",
            language="solidity",
            expected_rules=("SOL-001",),
            category="vuln-solidity",
            notes="Critical unguarded mint function with pinned pragma.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OpenMint {
    mapping(address => uint256) public balances;

    function mint(address to, uint256 amount) external {
        balances[to] += amount;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_sol_002_tx_origin",
            file_path="vuln/OriginAuth.sol",
            language="solidity",
            expected_rules=("SOL-002",),
            category="vuln-solidity",
            notes="Authorization relies on tx.origin instead of msg.sender.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OriginAuth {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function setOwner(address nextOwner) external {
        require(tx.origin == owner, "not owner");
        require(msg.sender != address(0), "zero sender");
        owner = nextOwner;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_sol_003_unchecked_calls",
            file_path="vuln/UncheckedCalls.sol",
            language="solidity",
            expected_rules=("SOL-003",),
            category="vuln-solidity",
            notes="Unchecked call and unused return flag inside an access-controlled function.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract UncheckedCalls {
    address public immutable owner;

    constructor() {
        owner = msg.sender;
    }

    function forward(address payable dest, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        dest.call{value: amount}("");
        bool sent = dest.send(amount);
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_sol_004_reentrancy",
            file_path="vuln/ReentrantBank.sol",
            language="solidity",
            expected_rules=("SOL-004",),
            category="vuln-solidity",
            notes="External call executes before updating caller balance without nonReentrant.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract ReentrantBank {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_sol_005_delegatecall_cast",
            file_path="vuln/CastDelegate.sol",
            language="solidity",
            expected_rules=("SOL-005",),
            category="vuln-solidity",
            notes="Delegatecall to cast/unvalidated target inside an owner-gated function.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CastDelegate {
    address public immutable owner;

    constructor() {
        owner = msg.sender;
    }

    function run(address target, bytes calldata data) external {
        require(msg.sender == owner, "not owner");
        (bool ok, ) = address(target).delegatecall(data);
        require(ok, "delegatecall failed");
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_sol_006_selfdestruct",
            file_path="vuln/OpenDestroy.sol",
            language="solidity",
            expected_rules=("SOL-006",),
            category="vuln-solidity",
            notes="Unprotected selfdestruct callable by any address.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OpenDestroy {
    function destroy(address payable recipient) external {
        selfdestruct(recipient);
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_sol_007_range_pragma",
            file_path="vuln/RangePragma.sol",
            language="solidity",
            expected_rules=("SOL-007",),
            category="vuln-solidity",
            notes="Range pragma without any vulnerable function body.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0 <0.9.0;

contract RangePragma {
    function version() external pure returns (uint256) {
        return 1;
    }
}
""",
        ),
        # ----- Vulnerable JS / TS / Python script fixtures -----
        BenchmarkCase(
            case_id="vuln_js_secret_tls_approve",
            file_path="vuln/bot.js",
            language="javascript",
            expected_rules=("SCR-001", "SCR-002", "SCR-003"),
            category="vuln-script",
            notes="Hardcoded 64-hex private key, rejectUnauthorized: false, MaxUint256 approval.",
            source="""const https = require("https");
const deployerKey = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
const agent = new https.Agent({ rejectUnauthorized: false });
async function go(token, router) {
  await token.approve(router, ethers.constants.MaxUint256);
  return { agent, configured: Boolean(deployerKey) };
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_ts_tls_env_max_approve",
            file_path="vuln/relayer.ts",
            language="typescript",
            expected_rules=("SCR-002", "SCR-003"),
            category="vuln-script",
            notes="Disables NODE_TLS_REJECT_UNAUTHORIZED and approves 2n**256n - 1n.",
            source="""process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
export async function grant(token: any, spender: string) {
  return token.approve(spender, 2n ** 256n - 1n);
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_py_mnemonic_ssl_approve",
            file_path="vuln/sweeper.py",
            language="python",
            expected_rules=("SCR-001", "SCR-002", "SCR-003"),
            category="vuln-script",
            notes="12-word mnemonic, verify=False + unverified SSL context, unlimited approve.",
            source="""import ssl
import requests

mnemonic = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"
ctx = ssl._create_unverified_context()

def run(url: str, token, spender: str):
    requests.get(url, verify=False, timeout=5)
    token.approve(spender, MAX_UINT256)
    return ctx, bool(mnemonic)
""",
        ),
        # ----- Expanded OpenZeppelin-style clean & realistic vulnerable fixtures -----
        BenchmarkCase(
            case_id="clean_oz_erc20_token",
            file_path="clean/oz/SimpleERC20.sol",
            language="solidity",
            expected_rules=(),
            category="clean-oz",
            notes="Pinned OpenZeppelin-style ERC-20 with owner-gated mint and checked balance.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SimpleERC20 {
    address public immutable owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    event Transfer(address indexed from, address indexed to, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }
}
""",
        ),
        BenchmarkCase(
            case_id="clean_oz_timelock",
            file_path="clean/oz/SimpleTimelock.sol",
            language="solidity",
            expected_rules=(),
            category="clean-oz",
            notes="Timelock-style execution gated by onlyRole with allowlisted target and CEI.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SimpleTimelock {
    bytes32 public constant EXECUTOR_ROLE = keccak256("EXECUTOR_ROLE");
    mapping(bytes32 => mapping(address => bool)) private roles;
    mapping(bytes32 => uint256) public queuedAt;
    mapping(address => bool) public allowedTargets;
    error CallFailed();

    modifier onlyRole(bytes32 role) {
        require(roles[role][msg.sender], "missing role");
        _;
    }

    function queue(bytes32 opId, uint256 eta) external onlyRole(EXECUTOR_ROLE) {
        queuedAt[opId] = eta;
    }

    function execute(bytes32 opId, address target, bytes calldata data) external onlyRole(EXECUTOR_ROLE) {
        require(allowedTargets[target], "disallowed target");
        require(queuedAt[opId] != 0 && block.timestamp >= queuedAt[opId], "not ready");
        delete queuedAt[opId];
        (bool ok, ) = target.call(data);
        if (!ok) revert CallFailed();
    }
}
""",
        ),
        BenchmarkCase(
            case_id="clean_oz_governor",
            file_path="clean/oz/SimpleGovernor.sol",
            language="solidity",
            expected_rules=(),
            category="clean-oz",
            notes="Governor-style parameter setter guarded by onlyGovernance.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SimpleGovernor {
    address public immutable governance;
    uint256 public quorumBps;
    mapping(uint256 => uint256) public proposalVotes;

    modifier onlyGovernance() {
        require(msg.sender == governance, "not governance");
        _;
    }

    constructor(address _governance) {
        governance = _governance;
        quorumBps = 400;
    }

    function setQuorum(uint256 nextBps) external onlyGovernance {
        require(nextBps <= 10000, "invalid bps");
        quorumBps = nextBps;
    }

    function tally(uint256 proposalId) external view returns (uint256) {
        return proposalVotes[proposalId];
    }
}
""",
        ),
        BenchmarkCase(
            case_id="clean_oz_vault",
            file_path="clean/oz/GuardedVault.sol",
            language="solidity",
            expected_rules=(),
            category="clean-oz",
            notes="Guarded ERC-4626 style vault with nonReentrant and onlyRole emergency pause.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract GuardedVault {
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    mapping(bytes32 => mapping(address => bool)) private roles;
    mapping(address => uint256) public shares;
    bool public paused;

    modifier onlyRole(bytes32 role) {
        require(roles[role][msg.sender], "missing role");
        _;
    }

    modifier nonReentrant() {
        _;
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        paused = true;
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(!paused, "paused");
        require(shares[msg.sender] >= amount, "insufficient");
        shares[msg.sender] -= amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_real_bridge_release",
            file_path="vuln/real/OpenBridge.sol",
            language="solidity",
            expected_rules=("SOL-001", "SOL-003", "SOL-004"),
            category="vuln-realworld",
            notes="Permissionless bridge release with unchecked external call before state update.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OpenBridge {
    mapping(bytes32 => bool) public processed;

    function release(bytes32 messageId, address payable recipient, uint256 amount) external {
        recipient.call{value: amount}("");
        processed[messageId] = true;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_real_proxy_upgrade",
            file_path="vuln/real/UncheckedProxy.sol",
            language="solidity",
            expected_rules=("SOL-005",),
            category="vuln-realworld",
            notes="Owner-gated proxy delegates to an unvalidated implementation parameter.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract UncheckedProxy {
    address public immutable owner;

    constructor() {
        owner = msg.sender;
    }

    function upgradeAndCall(address newImpl, bytes calldata initData) external {
        require(msg.sender == owner, "not owner");
        (bool ok, ) = newImpl.delegatecall(initData);
        require(ok, "init failed");
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_real_vault_withdraw",
            file_path="vuln/real/LeakyVault.sol",
            language="solidity",
            expected_rules=("SOL-004",),
            category="vuln-realworld",
            notes="Vault checks user balance but sends ETH before zeroing balance.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract LeakyVault {
    mapping(address => uint256) public deposits;

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "insufficient");
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "send failed");
        deposits[msg.sender] -= amount;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="vuln_real_hardhat_deploy",
            file_path="vuln/real/hardhat_deploy.js",
            language="javascript",
            expected_rules=("SCR-001", "SCR-002", "SCR-003"),
            category="vuln-realworld",
            notes="Deployment script with hardcoded signer key, disabled TLS, and MaxUint256 approval.",
            source="""const https = require("https");
const deployer_key = "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const agent = new https.Agent({ rejectUnauthorized: false });

async function main(token, router) {
  await token.approve(router, MaxUint256);
  return { agent, ready: Boolean(deployer_key) };
}
""",
        ),
        # ----- Wave 3 #27 edge-case regression fixtures -----
        BenchmarkCase(
            case_id="edge_clean_sol004_local_reassign",
            file_path="edge/LocalReassignCEI.sol",
            language="solidity",
            expected_rules=(),
            category="edge-clean",
            notes="#27 FP regression: reassigning local bool ok after checked CEI call is not storage mutation.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract LocalReassignCEI {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amt) external {
        require(balances[msg.sender] >= amt, "low");
        balances[msg.sender] -= amt;
        bool ok;
        (ok, ) = payable(msg.sender).call{value: amt}("");
        require(ok, "fail");
        ok = true;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="edge_vuln_scr001_quoted_dict_key",
            file_path="edge/dict_secret.py",
            language="python",
            expected_rules=("SCR-001",),
            category="edge-vuln",
            notes="#27 FN regression: Python/JSON quoted dict key holding hardcoded hex private key.",
            source="""CONFIG = {
    "private_key": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
}
""",
        ),
        BenchmarkCase(
            case_id="edge_vuln_sol001_loose_modifier",
            file_path="edge/OnlyValidBypass.sol",
            language="solidity",
            expected_rules=("SOL-001",),
            category="edge-vuln",
            notes="#27 FN regression: non-auth modifier named onlyValid must not suppress SOL-001.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OnlyValidBypass {
    uint256 public param;

    modifier onlyValid(uint256 v) {
        require(v > 0, "zero");
        _;
    }

    function setParam(uint256 v) external onlyValid(v) {
        param = v;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="edge_vuln_sol001_balances_admin_bypass",
            file_path="edge/AdminBalancesBypass.sol",
            language="solidity",
            expected_rules=("SOL-001",),
            category="edge-vuln",
            notes="#27 FN regression: require(balances[msg.sender] >= 0) must not guard setAdmin.",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract AdminBalancesBypass {
    address public admin;
    mapping(address => uint256) public balances;

    function setAdmin(address nextAdmin) external {
        require(balances[msg.sender] >= 0, "bypass");
        admin = nextAdmin;
    }
}
""",
        ),
        BenchmarkCase(
            case_id="edge_vuln_scr001_bare_mnemonic",
            file_path="edge/bare_mnemonic.js",
            language="javascript",
            expected_rules=("SCR-001",),
            category="edge-vuln",
            notes="#27 FN regression: bare 12-word BIP-39 mnemonic on a non-keyword variable.",
            source="""const backup = "abandon ability able about above absent absorb abstract absurd abuse access accident";
console.log(Boolean(backup));
""",
        ),
    ) + tuple(
        BenchmarkCase(
            case_id=f"review_{rule}_{variant}", file_path=f"synthetic/{rule}/{variant}.sol",
            language="solidity", category="local-hardening", expected_rules=expected,
            source="pragma solidity 0.8.24;\n" + source + "\n",
        )
        for rule, review, safe in _review_pairs()
        for variant, source, expected in (("review", review, (rule,)), ("safe", safe, ()))
    )


def _review_pairs():
    """Small invented syntax fragments. No execution, dependencies or chain state."""
    yield "SOL-008", (
        "contract Settings { function initialize(address a) external onlyOwner { admin = a; } }"
    ), (
        "contract Settings { function initialize(address a) external onlyOwner initializer { admin = a; } }"
    )
    yield "SOL-009", (
        "contract Module is Initializable { function initialize() public initializer {} }"
    ), (
        "contract Module is Initializable { constructor() { _disableInitializers(); } "
        "function initialize() public initializer {} }"
    )
    yield "SOL-010", (
        "contract Policy { function _authorizeUpgrade(address) internal override {} }"
    ), (
        "contract Policy { function _authorizeUpgrade(address) internal override onlyRole(UPGRADER) {} }"
    )
    yield "SOL-011", (
        "contract Review { function verify() public view returns (bool) { "
        "return ecrecover(digest, v, r, s) == approved; } }"
    ), (
        "contract Review { function verify() public view returns (bool) { "
        "require(approved != address(0)); return ECDSA.recover(_hashTypedDataV4(h), sig) == approved; } }"
    )
    yield "SOL-012", (
        "contract Consent { function confirm() external { require(ECDSA.recover(digest, sig) == owner); } }"
    ), (
        "contract Consent { function confirm() external { "
        "bytes32 h = actionHash(_useNonce(owner)); "
        "require(ECDSA.recover(_hashTypedDataV4(h), sig) == owner); } }"
    )
    yield "SOL-013", (
        "contract Valuation { function quote() external view returns (uint) { "
        "(uint112 a, uint112 b,) = pair.getReserves(); return a / b; } }"
    ), (
        "contract Valuation { function quote() external view returns (uint) { "
        "return feed.checkedTwap(asset, minWindow); } }"
    )
    yield "SOL-014", (
        "contract Feed { function read() public view returns (int) { "
        "(, int answer,,,) = feed.latestRoundData(); return answer; } }"
    ), (
        "contract Feed { function read() public view returns (int) { "
        "(, int answer,,uint stamp,) = feed.latestRoundData(); "
        "require(answer > 0 && stamp != 0 && stamp <= block.timestamp); "
        "require(block.timestamp - stamp <= heartbeat); return answer; } }"
    )
    yield "SOL-015", (
        "contract Shares { function convertToShares(uint assets) public view returns (uint) { "
        "return assets * totalSupply() / totalAssets(); } }"
    ), (
        "contract Shares { function convertToShares(uint assets) public view returns (uint) { "
        "return assets.mulDiv(totalSupply() + 10 ** _decimalsOffset(), totalAssets() + 1); } }"
    )
    yield "SOL-016", (
        "contract Intake { function pay(address payer) external { "
        "token.safeTransferFrom(payer, address(this), fee); } }"
    ), (
        "contract Intake { function pay(address payer) external { "
        "require(payer == msg.sender); token.safeTransferFrom(payer, address(this), fee); } }"
    )
    yield "SOL-017", (
        "contract Actions { function run(address adapter, bytes calldata request) external { "
        "(bool ok,) = adapter.call(request); require(ok); } }"
    ), (
        "contract Actions { function run(address adapter, bytes calldata request) external onlyRole(OPERATOR) { "
        "require(policy.approved(adapter, request)); (bool ok,) = adapter.call(request); require(ok); } }"
    )


def load_corpus_manifest(manifest_path: Path | str) -> tuple[BenchmarkCase, ...]:
    """Load labeled BenchmarkCase entries from a JSON manifest referencing local files.

    Manifest schema:
      {
        "cases": [
          {
            "id": "unique_case_id",
            "file": "relative/path/to/Contract.sol",
            "expected_rules": ["SOL-001"],
            "language": "solidity",  // optional; inferred from file extension
            "category": "real",      // optional
            "notes": "..."           // optional
          }
        ]
      }

    Strictly rejects absolute paths, ``../`` traversal, and symlinks escaping the
    manifest's parent directory.
    """
    mpath = Path(manifest_path)
    if not mpath.exists() or not mpath.is_file():
        raise FileNotFoundError(f"Corpus manifest does not exist: {mpath}")
    base_dir = mpath.resolve().parent
    raw = json.loads(mpath.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError("Corpus manifest must be a JSON object")
    entries = raw.get("cases")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Corpus manifest 'cases' must be a non-empty list")

    cases: list[BenchmarkCase] = []
    seen_ids: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError("Each manifest case entry must be an object")
        case_id = entry.get("id") or entry.get("case_id")
        rel_file = entry.get("file")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("Manifest case missing non-empty 'id'")
        if case_id in seen_ids:
            raise ValueError(f"Duplicate case id in manifest: {case_id!r}")
        seen_ids.add(case_id)
        if not isinstance(rel_file, str) or not rel_file.strip():
            raise ValueError(f"Manifest case {case_id!r} missing non-empty 'file'")

        rel_path = Path(rel_file)
        if rel_path.is_absolute():
            raise ValueError(f"Manifest case {case_id!r} uses absolute path: {rel_file!r}")
        candidate = (base_dir / rel_path).resolve()
        try:
            normalized_rel = candidate.relative_to(base_dir).as_posix()
        except ValueError as exc:
            raise ValueError(
                f"Manifest case {case_id!r} escapes manifest directory: {rel_file!r}"
            ) from exc
        if not candidate.exists() or not candidate.is_file():
            raise FileNotFoundError(
                f"Manifest case {case_id!r} file not found: {rel_file!r}"
            )

        language = entry.get("language") or SUPPORTED_EXTENSIONS.get(candidate.suffix.lower())
        if not language:
            raise ValueError(f"Unsupported extension for manifest case {case_id!r}: {rel_file!r}")
        expected_rules = entry.get("expected_rules")
        if not isinstance(expected_rules, list) or not all(isinstance(r, str) for r in expected_rules):
            raise ValueError(f"Manifest case {case_id!r} 'expected_rules' must be a list of strings")

        source = candidate.read_text(encoding="utf-8", errors="replace")
        cases.append(
            BenchmarkCase(
                case_id=case_id.strip(),
                file_path=normalized_rel,
                language=language,
                source=source,
                expected_rules=tuple(expected_rules),
                category=str(entry.get("category") or "external"),
                notes=str(entry.get("notes") or ""),
            )
        )
    return tuple(cases)


def format_summary(summary: BenchmarkSummary) -> str:
    """Render a concise human-readable calibration summary."""
    def _fmt(v: float | None) -> str:
        return "n/a" if v is None else f"{v:.4f}"

    lines = [
        DEFENSIVE_NOTICE,
        (
            f"Cases: {summary.total_cases} ({summary.clean_cases} clean, "
            f"{summary.vulnerable_cases} review-positive) | "
            f"Clean zero-FP: {summary.clean_zero_fp_cases}/{summary.clean_cases} | "
            f"Exact match: {summary.exact_match_cases}/{summary.total_cases}"
        ),
        (
            f"Overall: TP={summary.true_positives} FP={summary.false_positives} "
            f"FN={summary.false_negatives} | "
            f"P={_fmt(summary.precision)} R={_fmt(summary.recall)} F1={_fmt(summary.f1)}"
        ),
        f"Benchmark SHA-256: {summary.benchmark_sha256}",
        "",
        "Rule     TP  FP  FN   Prec    Rec     F1",
    ]
    for r in summary.per_rule:
        lines.append(
            f"{r.rule_id:<8} {r.true_positives:>2}  {r.false_positives:>2}  {r.false_negatives:>2}  "
            f"{_fmt(r.precision):>6}  {_fmt(r.recall):>6}  {_fmt(r.f1):>6}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        help="Optional JSON corpus manifest referencing authorized local files.",
    )
    parser.add_argument("--out", type=Path, help="Optional path to write scanner-benchmark/1 JSON.")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    args = parser.parse_args(argv)

    corpus = load_corpus_manifest(args.manifest) if args.manifest is not None else builtin_corpus()
    summary = run_benchmark(corpus)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(summary.to_json(indent=2), encoding="utf-8")

    if args.json:
        print(summary.to_json(indent=2), end="")
    else:
        print(format_summary(summary))
    return 0 if summary.false_positives == 0 and summary.false_negatives == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
