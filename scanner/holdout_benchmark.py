"""Honest out-of-sample & adversarial generalization benchmark for `scanner`.

Separates the in-distribution regression fixtures (`scanner.benchmark`) from an
independent holdout suite of 32 realistic, obfuscated, multi-contract, and
adversarial Solidity scenarios spanning DeFi attack vectors and hardened safe
controls.

Pure Python 3.12 stdlib. Defensive evaluation only — zero exploit generation.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from typing import Any, Sequence

from .benchmark import builtin_corpus, run_benchmark
from .detectors import scan_source
from .schema import DEFENSIVE_NOTICE, canonical_json, sha256_hex

HOLDOUT_BENCHMARK_VERSION = "scanner-holdout-benchmark/1"

STATIC_ANALYSIS_LIMITATIONS: tuple[str, ...] = (
    "Single-file static parsing cannot resolve external imports, deployed bytecode, or cross-contract runtime call targets.",
    "Economic game theory, flash-loan profitability, liquidity depth, and multi-block MEV sequences cannot be proven statically.",
    "Semantic modifier/helper tracing is bounded in depth (4 hops) and uses syntactic dataflow rather than full symbolic execution or SMT solving.",
    "A clean static scan is NOT proof of safety; combine with invariant/property fuzzing, formal verification, and live monitoring.",
    "Holdout fixtures are realistic synthetic/modeled contracts authored for generalization testing, not a statistically representative sample of all mainnet TVL.",
)


@dataclass(frozen=True)
class HoldoutCase:
    """Single out-of-sample or adversarial Solidity evaluation scenario."""

    case_id: str
    file_path: str
    source: str
    is_vulnerable: bool
    attack_vector: str
    expected_rules_any: tuple[str, ...]
    category: str  # e.g. "obfuscated", "cross_helper", "inheritance", "defi_vuln", "safe_control"
    notes: str = ""
    forbidden_rules: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "file_path": self.file_path,
            "is_vulnerable": self.is_vulnerable,
            "attack_vector": self.attack_vector,
            "expected_rules_any": list(self.expected_rules_any),
            "forbidden_rules": list(self.forbidden_rules),
            "category": self.category,
            "source_sha256": sha256_hex(self.source),
            "notes": self.notes,
        }


def _ratio(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 6)


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    if precision + recall == 0.0:
        return 0.0
    return round(2.0 * precision * recall / (precision + recall), 6)


def holdout_corpus() -> tuple[HoldoutCase, ...]:
    """40 out-of-sample, obfuscated, multi-contract, and adversarial Solidity cases."""
    return (
        # ------------------------------------------------------------------
        # VULNERABLE CASES (18)
        # ------------------------------------------------------------------
        HoldoutCase(
            case_id="ho_vuln_reentrancy_cross_helper_obf",
            file_path="holdout/CrossHelperVault.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CrossHelperVault {
    mapping(address => uint256) public vaultAssets;

    function _dispatchPayout(address recipient, uint256 qty) internal {
        (bool sent, ) = recipient.call{value: qty}("");
        require(sent, "xfer failed");
    }

    function claimAllocation(uint256 qty) external {
        require(vaultAssets[msg.sender] >= qty, "short");
        _dispatchPayout(msg.sender, qty);
        vaultAssets[msg.sender] -= qty;
    }
}
""",
            is_vulnerable=True,
            attack_vector="reentrancy_callback",
            expected_rules_any=("SOL-004",),
            category="cross_helper",
            notes="External call in _dispatchPayout precedes state write in caller claimAllocation.",
        ),
        HoldoutCase(
            case_id="ho_vuln_reentrancy_three_hop_helpers",
            file_path="holdout/ThreeHopPayout.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract ThreeHopPayout {
    mapping(address => uint256) public credits;

    function _releaseFunds(address payable dest, uint256 amt) internal {
        (bool ok, ) = dest.call{value: amt}("");
        require(ok, "fail");
    }

    function _settleAccount(address acct, uint256 amt) internal {
        credits[acct] -= amt;
    }

    function harvest(uint256 amt) external {
        require(credits[msg.sender] >= amt, "low");
        _releaseFunds(payable(msg.sender), amt);
        _settleAccount(msg.sender, amt);
    }
}
""",
            is_vulnerable=True,
            attack_vector="reentrancy_callback",
            expected_rules_any=("SOL-004",),
            category="cross_helper",
            notes="External call in _releaseFunds followed by state write inside sibling helper _settleAccount.",
        ),
        HoldoutCase(
            case_id="ho_vuln_reentrancy_safetranfer_callback",
            file_path="holdout/RewardHookPool.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function safeTransfer(address to, uint256 amount) external;
}

contract RewardHookPool {
    IERC20 public rewardToken;
    mapping(address => uint256) public accrued;

    function collect() external {
        uint256 amt = accrued[msg.sender];
        require(amt > 0, "zero");
        rewardToken.safeTransfer(msg.sender, amt);
        accrued[msg.sender] = 0;
    }
}
""",
            is_vulnerable=True,
            attack_vector="reentrancy_callback",
            expected_rules_any=("SOL-004",),
            category="defi_vuln",
            notes="ERC777/hook-capable safeTransfer called before zeroing accrued reward balance.",
        ),
        HoldoutCase(
            case_id="ho_vuln_auth_fake_modifier_inherited",
            file_path="holdout/FakeGuardInheritance.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

abstract contract BaseSentinel {
    modifier sentinelOnly(uint256 value) {
        require(value > 0, "nonzero");
        _;
    }
}

contract Treasury is BaseSentinel {
    address public destination;

    function sweepVault(address nextDest, uint256 amount) external sentinelOnly(amount) {
        destination = nextDest;
    }
}
""",
            is_vulnerable=True,
            attack_vector="access_control_hijack",
            expected_rules_any=("SOL-001",),
            category="inheritance",
            notes="Base modifier looks auth-like (sentinelOnly) but checks only value > 0, not msg.sender.",
        ),
        HoldoutCase(
            case_id="ho_vuln_auth_empty_only_owner_override",
            file_path="holdout/HollowOnlyOwner.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract HollowOnlyOwner {
    uint256 public feeBps;

    modifier onlyOwner() {
        _;
    }

    function updateProtocolFee(uint256 nextFee) external onlyOwner {
        feeBps = nextFee;
    }
}
""",
            is_vulnerable=True,
            attack_vector="access_control_hijack",
            expected_rules_any=("SOL-001",),
            category="obfuscated",
            notes="Locally defined empty onlyOwner modifier provides zero real caller enforcement.",
        ),
        HoldoutCase(
            case_id="ho_vuln_auth_reconfigure_epoch_unprotected",
            file_path="holdout/EpochManager.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

abstract contract EpochStorage {
    uint256 public currentEpoch;
    address public oracle;
}

contract EpochManager is EpochStorage {
    function reconfigureEpoch(uint256 nextEpoch, address nextOracle) external {
        currentEpoch = nextEpoch;
        oracle = nextOracle;
    }
}
""",
            is_vulnerable=True,
            attack_vector="access_control_hijack",
            expected_rules_any=("SOL-001",),
            category="inheritance",
            notes="Public state setter mutating inherited state variables without any caller guard.",
        ),
        HoldoutCase(
            case_id="ho_vuln_delegatecall_abi_decode",
            file_path="holdout/DecodedDelegateRouter.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract DecodedDelegateRouter {
    function dispatchEnvelope(bytes calldata envelope) external returns (bytes memory) {
        (address target, bytes memory payload) = abi.decode(envelope, (address, bytes));
        (bool ok, bytes memory ret) = target.delegatecall(payload);
        require(ok, "exec fail");
        return ret;
    }
}
""",
            is_vulnerable=True,
            attack_vector="approval_delegate_drain",
            expected_rules_any=("SOL-005",),
            category="obfuscated",
            notes="ABI-decoded calldata address flows straight into delegatecall without allowlist/auth.",
        ),
        HoldoutCase(
            case_id="ho_vuln_transferfrom_abi_decode",
            file_path="holdout/DecodedPullAdapter.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

contract DecodedPullAdapter {
    IERC20 public asset;

    function settlePacket(bytes calldata packet) external {
        (address payer, address recipient, uint256 qty) = abi.decode(packet, (address, address, uint256));
        asset.transferFrom(payer, recipient, qty);
    }
}
""",
            is_vulnerable=True,
            attack_vector="approval_delegate_drain",
            expected_rules_any=("SOL-016",),
            category="obfuscated",
            notes="ABI-decoded payer flows into transferFrom without msg.sender binding or auth guard.",
        ),
        HoldoutCase(
            case_id="ho_vuln_unprotected_setup_init",
            file_path="holdout/UnprotectedSetup.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract UnprotectedSetup {
    address public governor;
    address public vault;

    function configureInitial(address nextGovernor, address nextVault) external {
        governor = nextGovernor;
        vault = nextVault;
    }
}
""",
            is_vulnerable=True,
            attack_vector="access_control_hijack",
            expected_rules_any=("SOL-008",),
            category="obfuscated",
            notes="Custom-named configureInitial mutates core addresses without one-time initializer guard.",
        ),
        HoldoutCase(
            case_id="ho_vuln_eip1967_sstore_no_auth",
            file_path="holdout/RawSlotProxy.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract RawSlotProxy {
    bytes32 private constant _IMPLEMENTATION_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function swapLogic(address nextLogic) external {
        assembly {
            sstore(_IMPLEMENTATION_SLOT, nextLogic)
        }
    }
}
""",
            is_vulnerable=True,
            attack_vector="access_control_hijack",
            expected_rules_any=("SOL-021",),
            category="defi_vuln",
            notes="Inline assembly sstore to EIP-1967 implementation slot lacks auth guard or timelock.",
        ),
        HoldoutCase(
            case_id="ho_vuln_ecrecover_no_zero_no_nonce",
            file_path="holdout/VoucherBridge.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract VoucherBridge {
    address public authority;
    mapping(address => uint256) public claimed;

    function redeemVoucher(bytes32 digest, uint8 v, bytes32 r, bytes32 s, uint256 amt) external {
        address signer = ecrecover(digest, v, r, s);
        require(signer == authority, "bad sig");
        claimed[msg.sender] += amt;
    }
}
""",
            is_vulnerable=True,
            attack_vector="bridge_validator_compromise",
            expected_rules_any=("SOL-011", "SOL-012"),
            category="defi_vuln",
            notes="Raw ecrecover without zero-address check, EIP-712 domain, or nonce replay protection.",
        ),
        HoldoutCase(
            case_id="ho_vuln_oracle_spot_reserves_borrow",
            file_path="holdout/SpotBorrowEngine.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IPair {
    function getReserves() external view returns (uint112 r0, uint112 r1, uint32 ts);
}

contract SpotBorrowEngine {
    IPair public pair;

    function maxBorrowCapacity(uint256 collateralAmount) external view returns (uint256) {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        return (collateralAmount * r1) / r0;
    }
}
""",
            is_vulnerable=True,
            attack_vector="oracle_manipulation",
            expected_rules_any=("SOL-013",),
            category="defi_vuln",
            notes="Borrow capacity calculated directly from AMM getReserves() spot ratio.",
        ),
        HoldoutCase(
            case_id="ho_vuln_oracle_slot0_liquidation",
            file_path="holdout/Slot0Health.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IUniV3Pool {
    function slot0() external view returns (uint160 sqrtPriceX96, int24 tick, uint16, uint16, uint16, uint8, bool);
}

contract Slot0Health {
    IUniV3Pool public pool;

    function computeHealth(uint256 collateral, uint256 debt) external view returns (uint256) {
        (uint160 sqrtPriceX96, , , , , , ) = pool.slot0();
        uint256 price = (uint256(sqrtPriceX96) * uint256(sqrtPriceX96)) / (1 << 192);
        return (collateral * price) / debt;
    }
}
""",
            is_vulnerable=True,
            attack_vector="oracle_manipulation",
            expected_rules_any=("SOL-013",),
            category="defi_vuln",
            notes="Liquidation health factor derived directly from instantaneous Uniswap V3 slot0().",
        ),
        HoldoutCase(
            case_id="ho_vuln_oracle_chainlink_stale",
            file_path="holdout/StaleFeedAdapter.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IFeed {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}

contract StaleFeedAdapter {
    IFeed public feed;

    function readUsdPrice() external view returns (uint256) {
        (, int256 px, , uint256 updatedAt, ) = feed.latestRoundData();
        require(px > 0, "bad price");
        require(updatedAt > 0, "no timestamp");
        return uint256(px);
    }
}
""",
            is_vulnerable=True,
            attack_vector="oracle_manipulation",
            expected_rules_any=("SOL-014",),
            category="defi_vuln",
            notes="Chainlink consumer checks positivity but omits heartbeat/staleness age check.",
        ),
        HoldoutCase(
            case_id="ho_vuln_flashloan_callback_unauth",
            file_path="holdout/OpenFlashReceiver.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OpenFlashReceiver {
    address public lender;
    uint256 public treasuryDebt;

    function executeOperation(
        address asset,
        uint256 amount,
        uint256 premium,
        address initiator,
        bytes calldata params
    ) external returns (bool) {
        treasuryDebt += amount + premium;
        return true;
    }
}
""",
            is_vulnerable=True,
            attack_vector="flash_loan_manipulation",
            expected_rules_any=("SOL-018",),
            category="defi_vuln",
            notes="Aave-style flash-loan callback verifies neither msg.sender == lender nor initiator == address(this).",
        ),
        HoldoutCase(
            case_id="ho_vuln_flashloan_erc3156_missing_initiator",
            file_path="holdout/PartialFlashCallback.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract PartialFlashCallback {
    address public immutable lender;
    uint256 public borrowed;

    constructor(address _lender) {
        lender = _lender;
    }

    function onFlashLoan(
        address initiator,
        address token,
        uint256 amount,
        uint256 fee,
        bytes calldata data
    ) external returns (bytes32) {
        require(msg.sender == lender, "only lender");
        borrowed += amount;
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}
""",
            is_vulnerable=True,
            attack_vector="flash_loan_manipulation",
            expected_rules_any=("SOL-018",),
            category="defi_vuln",
            notes="ERC-3156 callback checks msg.sender == lender but forgets initiator == address(this).",
        ),
        HoldoutCase(
            case_id="ho_vuln_vault_share_inflation_custom",
            file_path="holdout/CustomVaultUnits.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function balanceOf(address a) external view returns (uint256);
}

contract CustomVaultUnits {
    IERC20 public underlying;
    uint256 public totalSupply;

    function mintPoolUnits(uint256 amount) external view returns (uint256) {
        uint256 bal = underlying.balanceOf(address(this));
        return (amount * totalSupply) / bal;
    }
}
""",
            is_vulnerable=True,
            attack_vector="accounting_share_inflation",
            expected_rules_any=("SOL-015",),
            category="obfuscated",
            notes="Custom-named mintPoolUnits divides totalSupply by balanceOf(this) with no virtual offset.",
        ),
        HoldoutCase(
            case_id="ho_vuln_governance_flash_vote",
            file_path="holdout/FlashVoteGov.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function balanceOf(address who) external view returns (uint256);
}

contract FlashVoteGov {
    IERC20 public govToken;
    mapping(uint256 => uint256) public forVotes;

    function castBallot(uint256 proposalId, bool support) external {
        uint256 weight = govToken.balanceOf(msg.sender);
        require(weight > 0, "no power");
        if (support) {
            forVotes[proposalId] += weight;
        }
    }
}
""",
            is_vulnerable=True,
            attack_vector="governance_bypass",
            expected_rules_any=("SOL-019",),
            category="defi_vuln",
            notes="Governance voting reads live balanceOf(msg.sender) instead of checkpointed getPastVotes().",
        ),
        HoldoutCase(
            case_id="ho_vuln_strict_balance_equality",
            file_path="holdout/ExactBalanceGame.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract ExactBalanceGame {
    uint256 public expectedTotal;

    function checkRound() external view returns (bool) {
        require(address(this).balance == expectedTotal, "invariant broken");
        return true;
    }
}
""",
            is_vulnerable=True,
            attack_vector="accounting_share_inflation",
            expected_rules_any=("SOL-020",),
            category="defi_vuln",
            notes="Strict address(this).balance == equality can be DoSed by forced ETH transfers.",
        ),
        # ------------------------------------------------------------------
        # SAFE / HARDENED CONTROL CASES (14)
        # ------------------------------------------------------------------
        HoldoutCase(
            case_id="ho_safe_inherited_custom_auth_modifier",
            file_path="holdout/safe/CouncilGuarded.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

abstract contract CouncilBase {
    address public immutable council;

    constructor(address _council) {
        council = _council;
    }

    function _assertCouncil() internal view {
        require(msg.sender == council, "not council");
    }

    modifier gatekeeper() {
        _assertCouncil();
        _;
    }
}

contract CouncilGuarded is CouncilBase {
    uint256 public cap;

    constructor(address _council) CouncilBase(_council) {}

    function adjustCap(uint256 nextCap) external gatekeeper {
        cap = nextCap;
    }
}
""",
            is_vulnerable=False,
            attack_vector="access_control_hijack",
            expected_rules_any=(),
            forbidden_rules=("SOL-001",),
            category="safe_control",
            notes="Inherited custom modifier gatekeeper calls internal _assertCouncil checking msg.sender.",
        ),
        HoldoutCase(
            case_id="ho_safe_custom_mutex_reentrancy",
            file_path="holdout/safe/MutexVault.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract MutexVault {
    bool private _busy;
    mapping(address => uint256) public balances;

    modifier mutex() {
        require(!_busy, "reentrant");
        _busy = true;
        _;
        _busy = false;
    }

    function withdraw(uint256 qty) external mutex {
        require(balances[msg.sender] >= qty, "low");
        (bool ok, ) = payable(msg.sender).call{value: qty}("");
        require(ok, "fail");
        balances[msg.sender] -= qty;
    }
}
""",
            is_vulnerable=False,
            attack_vector="reentrancy_callback",
            expected_rules_any=(),
            forbidden_rules=("SOL-004",),
            category="safe_control",
            notes="Custom-named mutex modifier uses a bool state lock to guard against reentrancy.",
        ),
        HoldoutCase(
            case_id="ho_safe_inline_lock_flag_reentrancy",
            file_path="holdout/safe/InlineLockedVault.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract InlineLockedVault {
    bool private inFlight;
    mapping(address => uint256) public deposits;

    function withdraw(uint256 amt) external {
        require(!inFlight, "busy");
        inFlight = true;
        require(deposits[msg.sender] >= amt, "low");
        (bool ok, ) = payable(msg.sender).call{value: amt}("");
        require(ok, "fail");
        deposits[msg.sender] -= amt;
        inFlight = false;
    }
}
""",
            is_vulnerable=False,
            attack_vector="reentrancy_callback",
            expected_rules_any=(),
            forbidden_rules=("SOL-004",),
            category="safe_control",
            notes="Inline boolean lock flag wraps the withdrawal external call and state update.",
        ),
        HoldoutCase(
            case_id="ho_safe_cross_helper_cei_ordered",
            file_path="holdout/safe/OrderedHelperVault.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OrderedHelperVault {
    mapping(address => uint256) public vaultAssets;

    function _debitLedger(address acct, uint256 qty) internal {
        require(vaultAssets[acct] >= qty, "short");
        vaultAssets[acct] -= qty;
    }

    function _dispatchPayout(address dest, uint256 qty) internal {
        (bool sent, ) = dest.call{value: qty}("");
        require(sent, "xfer fail");
    }

    function withdraw(uint256 qty) external {
        _debitLedger(msg.sender, qty);
        _dispatchPayout(msg.sender, qty);
    }
}
""",
            is_vulnerable=False,
            attack_vector="reentrancy_callback",
            expected_rules_any=(),
            forbidden_rules=("SOL-004",),
            category="safe_control",
            notes="Helper _debitLedger updates state BEFORE helper _dispatchPayout performs external call.",
        ),
        HoldoutCase(
            case_id="ho_safe_chainlink_checked",
            file_path="holdout/safe/CheckedFeed.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IFeed {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}

contract CheckedFeed {
    IFeed public feed;
    uint256 public constant MAX_DELAY = 3600;

    function readUsdPrice() external view returns (uint256) {
        (, int256 px, , uint256 updatedAt, ) = feed.latestRoundData();
        require(px > 0, "bad price");
        require(updatedAt != 0 && updatedAt <= block.timestamp, "bad time");
        require(block.timestamp - updatedAt <= MAX_DELAY, "stale");
        return uint256(px);
    }
}
""",
            is_vulnerable=False,
            attack_vector="oracle_manipulation",
            expected_rules_any=(),
            forbidden_rules=("SOL-013", "SOL-014"),
            category="safe_control",
            notes="Chainlink consumer validates positivity, nonzero/nonfuture timestamp, and max heartbeat.",
        ),
        HoldoutCase(
            case_id="ho_safe_twap_oracle_valuation",
            file_path="holdout/safe/TwapOracle.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IUniV3Pool {
    function observe(uint32[] calldata secondsAgos) external view returns (int56[] memory, uint160[] memory);
}

contract TwapOracle {
    IUniV3Pool public pool;

    function quoteCollateral(uint32 window) external view returns (int56) {
        uint32[] memory agos = new uint32[](2);
        agos[0] = window;
        agos[1] = 0;
        (int56[] memory ticks, ) = pool.observe(agos);
        return (ticks[1] - ticks[0]) / int56(int32(window));
    }
}
""",
            is_vulnerable=False,
            attack_vector="oracle_manipulation",
            expected_rules_any=(),
            forbidden_rules=("SOL-013",),
            category="safe_control",
            notes="TWAP valuation uses pool.observe() over a time window instead of spot slot0/getReserves.",
        ),
        HoldoutCase(
            case_id="ho_safe_flashloan_callback_auth",
            file_path="holdout/safe/GuardedFlashReceiver.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract GuardedFlashReceiver {
    address public immutable lender;
    uint256 public borrowed;

    constructor(address _lender) {
        lender = _lender;
    }

    function onFlashLoan(
        address initiator,
        address token,
        uint256 amount,
        uint256 fee,
        bytes calldata data
    ) external returns (bytes32) {
        require(msg.sender == lender, "bad lender");
        require(initiator == address(this), "bad initiator");
        borrowed += amount;
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}
""",
            is_vulnerable=False,
            attack_vector="flash_loan_manipulation",
            expected_rules_any=(),
            forbidden_rules=("SOL-018", "SOL-001"),
            category="safe_control",
            notes="Flash-loan callback checks both msg.sender == lender and initiator == address(this).",
        ),
        HoldoutCase(
            case_id="ho_safe_erc4626_virtual_offset",
            file_path="holdout/safe/OffsetVault.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OffsetVault {
    function totalAssets() public view returns (uint256) {
        return address(this).balance;
    }

    function totalSupply() public pure returns (uint256) {
        return 1000;
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        return (assets * (totalSupply() + 10 ** 6)) / (totalAssets() + 1);
    }
}
""",
            is_vulnerable=False,
            attack_vector="accounting_share_inflation",
            expected_rules_any=(),
            forbidden_rules=("SOL-015",),
            category="safe_control",
            notes="ERC-4626 conversion applies paired virtual assets and virtual shares offsets.",
        ),
        HoldoutCase(
            case_id="ho_safe_governance_checkpoint_timelock",
            file_path="holdout/safe/CheckpointedGov.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IVotes {
    function getPastVotes(address account, uint256 blockNumber) external view returns (uint256);
}

contract CheckpointedGov {
    IVotes public govToken;
    mapping(uint256 => uint256) public snapshotBlock;
    mapping(uint256 => uint256) public forVotes;

    function castBallot(uint256 proposalId, bool support) external {
        uint256 weight = govToken.getPastVotes(msg.sender, snapshotBlock[proposalId]);
        require(weight > 0, "no power");
        if (support) {
            forVotes[proposalId] += weight;
        }
    }
}
""",
            is_vulnerable=False,
            attack_vector="governance_bypass",
            expected_rules_any=(),
            forbidden_rules=("SOL-019",),
            category="safe_control",
            notes="Voting power derived from checkpointed getPastVotes(msg.sender, snapshotBlock).",
        ),
        HoldoutCase(
            case_id="ho_safe_uups_guarded_locked",
            file_path="holdout/safe/SafeUUPSProxy.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

abstract contract GuardBase {
    address public immutable admin;
    constructor(address _admin) {
        admin = _admin;
    }
    modifier gatekeeper() {
        require(msg.sender == admin, "denied");
        _;
    }
}

contract SafeUUPSProxy is GuardBase, UUPSUpgradeable {
    uint256 public version;

    constructor(address _admin) GuardBase(_admin) {
        _disableInitializers();
    }

    function initialize(uint256 v) external initializer {
        version = v;
    }

    function _authorizeUpgrade(address) internal override gatekeeper {}
}
""",
            is_vulnerable=False,
            attack_vector="access_control_hijack",
            expected_rules_any=(),
            forbidden_rules=("SOL-008", "SOL-009", "SOL-010", "SOL-021"),
            category="safe_control",
            notes="UUPS implementation locks constructor, guards initialize, and authorizes upgrades via inherited custom modifier.",
        ),
        HoldoutCase(
            case_id="ho_safe_transferfrom_sender_bound",
            file_path="holdout/safe/BoundPullAdapter.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function safeTransferFrom(address from, address to, uint256 value) external;
}

contract BoundPullAdapter {
    IERC20 public asset;
    error BadCaller();

    function depositFrom(address payer, uint256 qty) external {
        if (payer != msg.sender) revert BadCaller();
        asset.safeTransferFrom(payer, address(this), qty);
    }
}
""",
            is_vulnerable=False,
            attack_vector="approval_delegate_drain",
            expected_rules_any=(),
            forbidden_rules=("SOL-016",),
            category="safe_control",
            notes="transferFrom source payer is strictly bound to msg.sender before transfer.",
        ),
        HoldoutCase(
            case_id="ho_safe_ecdsa_eip712_nonce",
            file_path="holdout/safe/SafePermitClaim.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SafePermitClaim {
    mapping(address => uint256) public nonces;
    address public owner;

    function claimSigned(bytes32 digest, bytes calldata sig) external {
        bytes32 typed = _hashTypedDataV4(keccak256(abi.encode(digest, _useNonce(owner))));
        address signer = ECDSA.recover(typed, sig);
        require(signer != address(0) && signer == owner, "bad signer");
    }
}
""",
            is_vulnerable=False,
            attack_vector="bridge_validator_compromise",
            expected_rules_any=(),
            forbidden_rules=("SOL-011", "SOL-012"),
            category="safe_control",
            notes="Uses ECDSA.recover with EIP-712 typed hash, nonce consumption, and nonzero signer check.",
        ),
        HoldoutCase(
            case_id="ho_safe_balance_inequality",
            file_path="holdout/safe/SolvencyCheck.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SolvencyCheck {
    uint256 public owed;

    function isSolvent() external view returns (bool) {
        require(address(this).balance >= owed, "insolvent");
        return true;
    }
}
""",
            is_vulnerable=False,
            attack_vector="accounting_share_inflation",
            expected_rules_any=(),
            forbidden_rules=("SOL-020",),
            category="safe_control",
            notes="Uses >= inequality on address(this).balance, resilient to forced ETH sends.",
        ),
        HoldoutCase(
            case_id="ho_safe_base_constructor_lock",
            file_path="holdout/safe/InheritedInitLock.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

abstract contract BaseUpgradeable is Initializable {
    constructor() {
        _disableInitializers();
    }
}

contract ChildModule is BaseUpgradeable {
    uint256 public setting;

    function initialize(uint256 v) external initializer {
        setting = v;
    }
}
""",
            is_vulnerable=False,
            attack_vector="access_control_hijack",
            expected_rules_any=(),
            forbidden_rules=("SOL-008", "SOL-009"),
            category="safe_control",
            notes="Base contract constructor calls _disableInitializers(); child inherits lock cleanly.",
        ),
        HoldoutCase(
            case_id="ho_vuln_univ3_flash_callback_no_auth",
            file_path="holdout/V3FlashUnauth.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract V3FlashUnauth {
    address public pool;
    uint256 public debt;

    function uniswapV3FlashCallback(uint256 fee0, uint256 fee1, bytes calldata) external {
        debt += fee0 + fee1;
    }
}
""",
            is_vulnerable=True,
            attack_vector="flash_loan_manipulation",
            expected_rules_any=("SOL-018",),
            category="defi_vuln",
            notes="Uniswap V3 flash callback mutates debt with no msg.sender pool check.",
        ),
        HoldoutCase(
            case_id="ho_vuln_flash_callback_zero_addr_check",
            file_path="holdout/FakeFlashCheck.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract FakeFlashCheck {
    address public lender;
    uint256 public debt;

    function executeOperation(
        address,
        uint256 amt,
        uint256,
        address initiator,
        bytes calldata
    ) external returns (bool) {
        require(msg.sender != address(0), "zero");
        debt += amt;
        return true;
    }
}
""",
            is_vulnerable=True,
            attack_vector="flash_loan_manipulation",
            expected_rules_any=("SOL-018",),
            category="obfuscated",
            notes="Trivial msg.sender != address(0) does not authenticate the flash-loan lender or initiator.",
        ),
        HoldoutCase(
            case_id="ho_vuln_oracle_obfuscated_calc_ratio",
            file_path="holdout/ObfuscatedPoolRatio.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

contract ObfuscatedPoolRatio {
    IPair public p;

    function calcRatio(uint256 amt) external view returns (uint256) {
        (uint112 a, uint112 b, ) = p.getReserves();
        return (amt * a) / b;
    }
}
""",
            is_vulnerable=True,
            attack_vector="oracle_manipulation",
            expected_rules_any=("SOL-013",),
            category="obfuscated",
            notes="Obfuscated function name calcRatio still uses spot getReserves() in division math.",
        ),
        HoldoutCase(
            case_id="ho_vuln_vault_donation_obfuscated",
            file_path="holdout/DonationVault.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function balanceOf(address a) external view returns (uint256);
}

contract DonationVault {
    uint256 public totalSupply;
    IERC20 public asset;

    function depositVault(uint256 assets) external returns (uint256 shares) {
        uint256 bal = asset.balanceOf(address(this));
        shares = totalSupply == 0 ? assets : (assets * totalSupply) / bal;
        totalSupply += shares;
    }
}
""",
            is_vulnerable=True,
            attack_vector="accounting_share_inflation",
            expected_rules_any=("SOL-015",),
            category="obfuscated",
            notes="First-depositor donation ratio inside depositVault lacks virtual offset or dead shares.",
        ),
        HoldoutCase(
            case_id="ho_vuln_storage_alias_delegatecall",
            file_path="holdout/StorageDelegate.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract StorageDelegate {
    function go(address userTarget, bytes calldata blob) external {
        address exec = userTarget;
        (bool ok, ) = exec.delegatecall(blob);
        require(ok, "failed");
    }
}
""",
            is_vulnerable=True,
            attack_vector="approval_delegate_drain",
            expected_rules_any=("SOL-005",),
            category="obfuscated",
            notes="Aliased user parameter flows into unvalidated delegatecall.",
        ),
        HoldoutCase(
            case_id="ho_safe_univ3_flash_callback_authed",
            file_path="holdout/safe/V3FlashSafe.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract V3FlashSafe {
    address public immutable pool;
    uint256 public debt;

    constructor(address _pool) {
        pool = _pool;
    }

    function uniswapV3FlashCallback(uint256 fee0, uint256 fee1, bytes calldata) external {
        require(msg.sender == pool, "bad pool");
        debt += fee0 + fee1;
    }
}
""",
            is_vulnerable=False,
            attack_vector="flash_loan_manipulation",
            expected_rules_any=(),
            forbidden_rules=("SOL-018", "SOL-001"),
            category="safe_control",
            notes="Uniswap V3 flash callback authenticates msg.sender against immutable pool.",
        ),
        HoldoutCase(
            case_id="ho_safe_two_hop_auth_helper",
            file_path="holdout/safe/TwoHopAuth.sol",
            source="""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

abstract contract AuthRoot {
    address public immutable boss;
    constructor(address b) { boss = b; }
    function _check1() internal view { require(msg.sender == boss, "denied"); }
    function _check2() internal view { _check1(); }
}

contract TwoHopAuth is AuthRoot {
    uint256 public x;
    constructor(address b) AuthRoot(b) {}
    function setX(uint256 v) external { _check2(); x = v; }
}
""",
            is_vulnerable=False,
            attack_vector="access_control_hijack",
            expected_rules_any=(),
            forbidden_rules=("SOL-001",),
            category="safe_control",
            notes="Two-hop inherited internal auth helper chain protects setX cleanly.",
        ),
    )


def run_holdout_benchmark(
    cases: Sequence[HoldoutCase] | None = None,
    *,
    include_regression: bool = True,
) -> dict[str, Any]:
    """Run out-of-sample holdout evaluation alongside clearly separated regression metrics."""
    selected = tuple(holdout_corpus() if cases is None else cases)
    if not selected:
        raise ValueError("Holdout corpus must be non-empty")
    ids = [c.case_id for c in selected]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate case_id in holdout corpus")

    ordered = sorted(selected, key=lambda c: c.case_id)
    tp = fp = fn = tn = 0
    vec_counts: dict[str, Counter[str]] = {}
    case_results: list[dict[str, Any]] = []

    for case in ordered:
        _, findings = scan_source(case.source, case.file_path, language="solidity")
        detected_rules = sorted({f.rule_id for f in findings})
        detected_vectors = sorted({f.attack_vector for f in findings if f.attack_vector})
        det_set = set(detected_rules)
        vc = vec_counts.setdefault(case.attack_vector, Counter())

        if case.is_vulnerable:
            matched_rule = bool(det_set & set(case.expected_rules_any))
            if matched_rule:
                tp += 1
                vc["tp"] += 1
                outcome = "TP"
            else:
                fn += 1
                vc["fn"] += 1
                outcome = "FN"
        else:
            bad_hits = (det_set & set(case.forbidden_rules)) if case.forbidden_rules else det_set
            if bad_hits:
                fp += 1
                vc["fp"] += 1
                outcome = "FP"
            else:
                tn += 1
                vc["tn"] += 1
                outcome = "TN"

        case_results.append(
            {
                "case_id": case.case_id,
                "category": case.category,
                "attack_vector": case.attack_vector,
                "is_vulnerable": case.is_vulnerable,
                "expected_rules_any": list(case.expected_rules_any),
                "forbidden_rules": list(case.forbidden_rules),
                "detected_rules": detected_rules,
                "detected_vectors": detected_vectors,
                "outcome": outcome,
                "notes": case.notes,
            }
        )

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _f1(precision, recall)
    fpr = _ratio(fp, fp + tn)

    per_vector: dict[str, dict[str, Any]] = {}
    for vec in sorted(vec_counts):
        c = vec_counts[vec]
        vp = _ratio(c["tp"], c["tp"] + c["fp"])
        vr = _ratio(c["tp"], c["tp"] + c["fn"])
        per_vector[vec] = {
            "true_positives": c["tp"],
            "false_positives": c["fp"],
            "false_negatives": c["fn"],
            "true_negatives": c["tn"],
            "precision": vp,
            "recall": vr,
            "f1": _f1(vp, vr),
            "false_positive_rate": _ratio(c["fp"], c["fp"] + c["tn"]),
        }

    holdout_block: dict[str, Any] = {
        "label": "out_of_sample_holdout",
        "description": (
            "Independent adversarial, obfuscated, cross-helper, multi-contract inheritance, "
            "and hardened DeFi control cases NOT used as regression fixtures."
        ),
        "total_cases": len(ordered),
        "vulnerable_cases": tp + fn,
        "safe_control_cases": tn + fp,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
        "per_vector": per_vector,
        "corpus_sha256": sha256_hex(canonical_json([c.to_dict() for c in ordered])),
        "cases": case_results,
    }

    regression_block: dict[str, Any] | None = None
    if include_regression:
        reg = run_benchmark(builtin_corpus())
        regression_block = {
            "label": "in_distribution_regression",
            "description": (
                "Self-authored regression fixtures (SOL-001..017, SCR-001..003). "
                "Verifies backward compatibility — NOT evidence of real-world generalization."
            ),
            "total_cases": reg.total_cases,
            "clean_cases": reg.clean_cases,
            "vulnerable_cases": reg.vulnerable_cases,
            "exact_match_cases": reg.exact_match_cases,
            "true_positives": reg.true_positives,
            "false_positives": reg.false_positives,
            "false_negatives": reg.false_negatives,
            "precision": reg.precision,
            "recall": reg.recall,
            "f1": reg.f1,
            "benchmark_sha256": reg.benchmark_sha256,
        }

    body: dict[str, Any] = {
        "version": HOLDOUT_BENCHMARK_VERSION,
        "notice": DEFENSIVE_NOTICE,
        "in_distribution_regression": regression_block,
        "out_of_sample_holdout": holdout_block,
        "limitations": list(STATIC_ANALYSIS_LIMITATIONS),
    }
    body["report_sha256"] = sha256_hex(canonical_json(body))
    return body


def format_holdout_summary(result: dict[str, Any]) -> str:
    """Format a concise human-readable comparison of regression vs holdout metrics."""
    def _fmt(v: float | None) -> str:
        return "n/a" if v is None else f"{v:.4f}"

    ho = result["out_of_sample_holdout"]
    reg = result.get("in_distribution_regression")
    lines = [
        DEFENSIVE_NOTICE,
        "",
    ]
    if reg:
        lines.extend([
            "=== IN-DISTRIBUTION REGRESSION (not real-world generalization) ===",
            f"Cases: {reg['total_cases']} | Exact match: {reg['exact_match_cases']}/{reg['total_cases']} | "
            f"TP={reg['true_positives']} FP={reg['false_positives']} FN={reg['false_negatives']} | "
            f"P={_fmt(reg['precision'])} R={_fmt(reg['recall'])} F1={_fmt(reg['f1'])}",
            "",
        ])
    lines.extend([
        "=== OUT-OF-SAMPLE HOLDOUT & ADVERSARIAL BENCHMARK ===",
        f"Cases: {ho['total_cases']} ({ho['vulnerable_cases']} vulnerable, {ho['safe_control_cases']} safe controls)",
        f"TP={ho['true_positives']} FP={ho['false_positives']} FN={ho['false_negatives']} TN={ho['true_negatives']} | "
        f"P={_fmt(ho['precision'])} R={_fmt(ho['recall'])} F1={_fmt(ho['f1'])} FPR={_fmt(ho['false_positive_rate'])}",
        "",
        "Vector                        TP  FP  FN  TN   Prec    Rec     F1    FPR",
    ])
    for vec, m in sorted(ho["per_vector"].items()):
        lines.append(
            f"{vec:<28} {m['true_positives']:>3} {m['false_positives']:>3} {m['false_negatives']:>3} {m['true_negatives']:>3} "
            f"{_fmt(m['precision']):>6} {_fmt(m['recall']):>6} {_fmt(m['f1']):>6} {_fmt(m['false_positive_rate']):>6}"
        )
    misses = [c for c in ho["cases"] if c["outcome"] in ("FN", "FP")]
    if misses:
        lines.append("")
        lines.append("Mismatches:")
        for c in misses:
            lines.append(
                f"  [{c['outcome']}] {c['case_id']} ({c['attack_vector']}) "
                f"expected={c['expected_rules_any']} detected={c['detected_rules']}"
            )
    lines.extend(["", "Limitations:"])
    for lim in result["limitations"]:
        lines.append(f"  - {lim}")
    lines.append(f"\nReport SHA-256: {result['report_sha256']}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)
    res = run_holdout_benchmark()
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(format_holdout_summary(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
