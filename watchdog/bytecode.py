"""Pure-Python raw EVM bytecode feature extractor for BlockDawg Watchdog.

Walks raw EVM bytecode linearly, properly skipping PUSH1..PUSH32 immediate
operand bytes so data bytes never trigger false opcode or selector matches.
Extracts protocol-agnostic selector clusters, EIP-1967 proxy slots, linear
CALL-before-SSTORE ordering indicators, and call-complexity ratios.
No Solidity source parsing or regexes; pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import hashlib

from watchdog.models import BytecodeFeatures

# Opcode constants
_OP_SLOAD = 0x54
_OP_SSTORE = 0x55

_OP_PUSH1 = 0x60
_OP_PUSH4 = 0x63
_OP_PUSH20 = 0x73
_OP_PUSH32 = 0x7F

_OP_LOG0 = 0xA0
_OP_LOG4 = 0xA4

_OP_CREATE = 0xF0
_OP_CALL = 0xF1
_OP_CALLCODE = 0xF2
_OP_DELEGATECALL = 0xF4
_OP_CREATE2 = 0xF5
_OP_STATICCALL = 0xFA
_OP_REVERT = 0xFD
_OP_SELFDESTRUCT = 0xFF

_EXTERNAL_CALL_OPS: frozenset[int] = frozenset({_OP_CALL, _OP_CALLCODE, _OP_DELEGATECALL})

_TRACKED_OPCODES: dict[int, str] = {
    _OP_SLOAD: "SLOAD",
    _OP_SSTORE: "SSTORE",
    _OP_CREATE: "CREATE",
    _OP_CALL: "CALL",
    _OP_CALLCODE: "CALLCODE",
    _OP_DELEGATECALL: "DELEGATECALL",
    _OP_CREATE2: "CREATE2",
    _OP_STATICCALL: "STATICCALL",
    _OP_REVERT: "REVERT",
    _OP_SELFDESTRUCT: "SELFDESTRUCT",
}

# EIP-1167 minimal proxy clone runtime bytecode:
# 363d3d373d3d3d363d73<20-byte-target>5af43d82803e903d91602b57fd5bf3
_EIP1167_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
_EIP1167_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
_EIP1167_LEN = len(_EIP1167_PREFIX) + 20 + len(_EIP1167_SUFFIX)

# Keccak-256 verified EIP-1967 proxy storage slots (bytes32 hex, lowercase, no 0x prefix).
EIP1967_SLOTS: dict[str, str] = {
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc": "eip1967_impl",
    "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103": "eip1967_admin",
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50": "eip1967_beacon",
    "4910fdfa16fed3260ed0e7147f7cc6da11a60208b5b9406d12a635614ffd9143": "eip1967_rollback",
}

# Curated map of 4-byte selectors commonly used in flash-loan callbacks,
# DEX swap callbacks, and token/NFT reentrancy hooks.
FLASHLOAN_CALLBACK_SELECTORS: dict[str, str] = {
    "0x920f5c84": "aave_v2_v3:executeOperation(address[],uint256[],uint256[],address,bytes)",
    "0x1b11d0ff": "aave:executeOperation(address,uint256,uint256,address,bytes)",
    "0x23e30c8b": "erc3156:onFlashLoan(address,address,uint256,uint256,bytes)",
    "0x10d1e85c": "uniswap_v2:uniswapV2Call(address,uint256,uint256,bytes)",
    "0xe9cbafb0": "uniswap_v3:uniswapV3FlashCallback(uint256,uint256,bytes)",
    "0xfa461e33": "uniswap_v3:uniswapV3SwapCallback(int256,int256,bytes)",
    "0xf04f2707": "balancer_v2:receiveFlashLoan(address[],uint256[],uint256[],bytes)",
    "0x8b418713": "dydx:callFunction(address,(address,uint256),bytes)",
    "0x31f57072": "morpho_blue:onMorphoFlashLoan(uint256,bytes)",
    "0x44f4294c": "euler:onDeferredLiquidityCheck(bytes)",
    "0x84800812": "pancakeswap_v2:pancakeCall(address,uint256,uint256,bytes)",
    "0xa1d48336": "pancakeswap_v3:pancakeV3FlashCallback(uint256,uint256,bytes)",
    "0x0023de29": "erc777:tokensReceived(address,address,address,uint256,bytes,bytes)",
    "0x150b7a02": "erc721:onERC721Received(address,address,uint256,bytes)",
    "0xf23a6e61": "erc1155:onERC1155Received(address,address,uint256,uint256,bytes)",
}

# Reentrancy-relevant callback hooks (subset of callbacks distinct from benign receipt alone).
CALLBACK_REENTRANCY_SELECTORS: dict[str, str] = {
    "0x0023de29": "tokensReceived(address,address,address,uint256,bytes,bytes)",
    "0x150b7a02": "onERC721Received(address,address,uint256,bytes)",
    "0xf23a6e61": "onERC1155Received(address,address,uint256,uint256,bytes)",
    "0xfa461e33": "uniswapV3SwapCallback(int256,int256,bytes)",
    "0xe9cbafb0": "uniswapV3FlashCallback(uint256,uint256,bytes)",
    "0xf04f2707": "receiveFlashLoan(address[],uint256[],uint256[],bytes)",
    "0x920f5c84": "executeOperation(address[],uint256[],uint256[],address,bytes)",
    "0x23e30c8b": "onFlashLoan(address,address,uint256,uint256,bytes)",
}

# Protocol-agnostic governance / proposal / voting / execution selectors (Keccak-256 verified).
GOVERNANCE_SELECTORS: dict[str, str] = {
    "0xda95691a": "propose(address[],uint256[],string[],bytes[],string)",
    "0x7d5e81e2": "propose(address[],uint256[],bytes[],string)",
    "0x56781388": "castVote(uint256,uint8)",
    "0x7b3c71d3": "castVoteWithReason(uint256,uint8,string)",
    "0x3bccf4fd": "castVoteBySig(uint256,uint8,uint8,bytes32,bytes32)",
    "0x9094c763": "vote(uint32)",
    "0x2656227d": "execute(address[],uint256[],bytes[],bytes32)",
    "0xfe0d94c1": "execute(uint256)",
    "0x73015684": "emergencyCommit(uint32)",
    "0xddf0b009": "queue(uint256)",
    "0x5c19a95c": "delegate(address)",
    "0x9ab24eb0": "getVotes(address)",
    "0x3a46b1a8": "getPastVotes(address,uint256)",
    "0x4ee2cd7e": "balanceOfAt(address,uint256)",
}

# Spot-price & oracle query selectors (Keccak-256 verified).
ORACLE_SELECTORS: dict[str, str] = {
    "0x0902f1ac": "getReserves()",
    "0x3850c7bd": "slot0()",
    "0x883bdbfd": "observe(uint32[])",
    "0x054d50d4": "getAmountOut(uint256,uint256,uint256)",
    "0xd06ca61f": "getAmountsOut(uint256,address[])",
    "0x50d25bcd": "latestAnswer()",
    "0xfeaf968c": "latestRoundData()",
    "0xfc57d4df": "getUnderlyingPrice(address)",
    "0x3ddac953": "consult(address,uint256)",
    "0xbb7b8b80": "get_virtual_price()",
}

# AMM / DEX swap selectors (Keccak-256 verified).
SWAP_SELECTORS: dict[str, str] = {
    "0x022c0d9f": "swap(uint256,uint256,address,bytes)",
    "0x128acb08": "swap(address,bool,int256,uint160,bytes)",
    "0x414bf389": "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
    "0xc04b8d59": "exactInput((bytes,address,uint256,uint256,uint256))",
    "0x3df02124": "exchange(int128,int128,uint256,uint256)",
    "0xa6417ed6": "exchange_underlying(int128,int128,uint256,uint256)",
    "0x38ed1739": "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
}

# Lending, vault, donation, liquidation, and flash-loan initiator selectors (Keccak-256 verified).
LENDING_VAULT_SELECTORS: dict[str, str] = {
    "0x6e553f65": "deposit(uint256,address)",
    "0xb6b55f25": "deposit(uint256)",
    "0xb460af94": "withdraw(uint256,address,address)",
    "0x2e1a7d4d": "withdraw(uint256)",
    "0x94bf804d": "mint(uint256,address)",
    "0x6a627842": "mint(address)",
    "0x89afcb44": "burn(address)",
    "0xba087652": "redeem(uint256,address,address)",
    "0xc5ebeaec": "borrow(uint256)",
    "0xa415bcad": "borrow(address,uint256,uint256,uint16,address)",
    "0x371fd8e6": "repay(uint256)",
    "0x86b9d81f": "liquidate(address,address)",
    "0xf5e3c462": "liquidateBorrow(address,uint256,address)",
    "0x36f022aa": "donateToReserves(uint256,uint256)",
    "0xbc25cf77": "skim(address)",
    "0xfff6cae9": "sync()",
    "0xc6e6f592": "convertToShares(uint256)",
    "0x07a2d13a": "convertToAssets(uint256)",
    "0x5c38449e": "flashLoan(address,address[],uint256[],bytes)",
    "0xab9c4b5d": "flashLoan(address,address[],uint256[],uint256[],address,bytes,uint16)",
    "0x42b0b77c": "flashLoanSimple(address,address,uint256,bytes,uint16)",
}

# Initializer, proxy-upgrade, and admin/ownership selectors (Keccak-256 verified).
ACCESS_CONTROL_SELECTORS: dict[str, str] = {
    "0x8129fc1c": "initialize()",
    "0xc4d66de8": "initialize(address)",
    "0xe1c7392a": "init()",
    "0xb63e800d": "setup(address[],uint256,address,bytes,address,address,uint256,address)",
    "0x3659cfe6": "upgradeTo(address)",
    "0x4f1ef286": "upgradeToAndCall(address,bytes)",
    "0xf2fde38b": "transferOwnership(address)",
    "0x79ba5097": "acceptOwnership()",
    "0x704b6c02": "setAdmin(address)",
    "0x8f283970": "changeAdmin(address)",
    "0x2f2ff15d": "grantRole(bytes32,address)",
    "0x13af4035": "setOwner(address)",
    "0x4dd18bf5": "setPendingAdmin(address)",
    "0xd784d426": "setImplementation(address)",
}

# Approval, permit, and batch/multicall selectors (Keccak-256 verified).
APPROVAL_SELECTORS: dict[str, str] = {
    "0x23b872dd": "transferFrom(address,address,uint256)",
    "0x42842e0e": "safeTransferFrom(address,address,uint256)",
    "0xd505accf": "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    "0xa22cb465": "setApprovalForAll(address,bool)",
    "0xac9650d8": "multicall(bytes[])",
    "0x5ae401dc": "multicall(uint256,bytes[])",
    "0x39509351": "increaseAllowance(address,uint256)",
}

# Standard ERC-20 function selectors used to reduce false positives on normal tokens.
ERC20_SELECTORS: frozenset[str] = frozenset(
    {
        "0xa9059cbb",  # transfer(address,uint256)
        "0x095ea7b3",  # approve(address,uint256)
        "0x23b872dd",  # transferFrom(address,address,uint256)
        "0x70a08231",  # balanceOf(address)
        "0x18160ddd",  # totalSupply()
    }
)

ERC721_SELECTORS: frozenset[str] = frozenset(
    {
        "0x6352211e",  # ownerOf(uint256)
        "0xc87b56dd",  # tokenURI(uint256)
        "0x42842e0e",  # safeTransferFrom(address,address,uint256)
        "0xa22cb465",  # setApprovalForAll(address,bool)
        "0x70a08231",  # balanceOf(address)
    }
)

ERC1155_SELECTORS: frozenset[str] = frozenset(
    {
        "0x00fdd58e",  # balanceOf(address,uint256)
        "0x2eb2c2d6",  # safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)
        "0x0e89341c",  # uri(uint256)
        "0xa22cb465",  # setApprovalForAll(address,bool)
    }
)

_IGNORED_ADDRESSES: frozenset[str] = frozenset(
    {
        "0x0000000000000000000000000000000000000000",
        "0xffffffffffffffffffffffffffffffffffffffff",
        "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    }
)

_CBOR_SOLC_MARKERS: tuple[bytes, ...] = (
    b"\x64ipfs",
    b"\x65bzzr0",
    b"\x65bzzr1",
    b"\x64solc",
)


def parse_hex_bytes(hex_str: str) -> bytes:
    """Parse a 0x-prefixed or raw hex string into bytes gracefully."""
    if not hex_str:
        return b""
    s = hex_str.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    if not s:
        return b""
    # Drop dangling nibble on odd-length hex cleanly.
    if len(s) % 2 == 1:
        s = s[:-1]
    if not s:
        return b""
    try:
        return bytes.fromhex(s)
    except ValueError:
        return b""


def strip_cbor_metadata(code: bytes) -> bytes:
    """Strip Solidity's trailing CBOR metadata suffix if cleanly identifiable."""
    if len(code) < 4:
        return code
    meta_len = int.from_bytes(code[-2:], "big")
    if meta_len == 0 or meta_len >= len(code) - 2:
        return code
    meta_start = len(code) - 2 - meta_len
    first = code[meta_start]
    # CBOR map with 0..23 entries (major type 5: 0xa0..0xb7)
    if not (0xA0 <= first <= 0xB7):
        return code
    suffix = code[meta_start:-2]
    if any(marker in suffix for marker in _CBOR_SOLC_MARKERS):
        return code[:meta_start]
    return code


def _is_filtered_address(addr_bytes: bytes) -> bool:
    if len(addr_bytes) != 20:
        return True
    addr_hex = "0x" + addr_bytes.hex()
    if addr_hex in _IGNORED_ADDRESSES:
        return True
    # Filter Ethereum precompiles 0x0000...0001 through 0x0000...000a.
    int_val = int.from_bytes(addr_bytes, "big")
    if 0 <= int_val <= 10:
        return True
    return False


def detect_eip1167_proxy(code: bytes) -> tuple[bool, str | None]:
    """Return (is_clone, lowercase_target_address) for EIP-1167 minimal proxies."""
    if len(code) == _EIP1167_LEN and code.startswith(_EIP1167_PREFIX) and code.endswith(_EIP1167_SUFFIX):
        target_bytes = code[len(_EIP1167_PREFIX) : len(_EIP1167_PREFIX) + 20]
        return True, "0x" + target_bytes.hex()
    return False, None


def _match_selectors(selector_set: set[str], table: dict[str, str]) -> tuple[str, ...]:
    return tuple(sorted(f"{sel}:{table[sel]}" for sel in selector_set if sel in table))


def _walk_bytecode(
    code: bytes,
) -> tuple[dict[str, int], list[str], list[str], bool, bool]:
    """Linearly disassemble EVM bytecode skipping PUSH1..PUSH32 immediate bytes.

    Returns (opcode_counts, push20_addresses, push4_selectors, has_eip1967_slot,
    has_call_before_sstore). ``has_call_before_sstore`` is a linear bytecode
    ordering heuristic (NOT a full control-flow graph proof).
    """
    counts: dict[str, int] = {name: 0 for name in _TRACKED_OPCODES.values()}
    counts["LOG"] = 0
    addresses: list[str] = []
    selectors: list[str] = []
    has_eip1967_slot = False
    seen_external_call = False
    has_call_before_sstore = False

    pc = 0
    length = len(code)
    while pc < length:
        op = code[pc]
        if _OP_PUSH1 <= op <= _OP_PUSH32:
            push_size = op - 0x5F
            operand_start = pc + 1
            operand_end = operand_start + push_size
            operand = code[operand_start:operand_end]
            if op == _OP_PUSH20 and len(operand) == 20:
                if not _is_filtered_address(operand):
                    addresses.append("0x" + operand.hex())
            elif op == _OP_PUSH4 and len(operand) == 4:
                selectors.append("0x" + operand.hex())
            elif op == _OP_PUSH32 and len(operand) == 32:
                if operand.hex() in EIP1967_SLOTS:
                    has_eip1967_slot = True
            pc += 1 + push_size
            continue

        if _OP_LOG0 <= op <= _OP_LOG4:
            counts["LOG"] += 1
            pc += 1
            continue

        if op in _EXTERNAL_CALL_OPS:
            seen_external_call = True
        elif op == _OP_SSTORE and seen_external_call:
            has_call_before_sstore = True

        name = _TRACKED_OPCODES.get(op)
        if name is not None:
            counts[name] += 1
        pc += 1

    return counts, addresses, selectors, has_eip1967_slot, has_call_before_sstore


def extract_features(creation_bytecode: str, deployed_bytecode: str) -> BytecodeFeatures:
    """Extract deterministic structural and semantic features from raw EVM bytecode."""
    creation_bytes = parse_hex_bytes(creation_bytecode)
    deployed_bytes = parse_hex_bytes(deployed_bytecode)

    code_size = len(deployed_bytes)
    creation_size = len(creation_bytes)

    hash_target = deployed_bytes if deployed_bytes else creation_bytes
    code_sha256 = hashlib.sha256(hash_target).hexdigest()

    is_proxy, proxy_target = detect_eip1167_proxy(deployed_bytes)

    deployed_clean = strip_cbor_metadata(deployed_bytes) if deployed_bytes else b""
    creation_counts, creation_addrs, creation_selectors, creation_eip1967, creation_cbs = _walk_bytecode(
        creation_bytes
    )
    deployed_counts, deployed_addrs, deployed_selectors, deployed_eip1967, deployed_cbs = _walk_bytecode(
        deployed_clean
    )

    # Use deployed opcode counts when runtime bytecode exists; otherwise fall back
    # to creation bytecode (e.g., constructor-only exploit or self-destruct in init).
    opcode_counts = deployed_counts if deployed_bytes else creation_counts
    has_eip1967_slot = deployed_eip1967 or creation_eip1967
    has_call_before_sstore = deployed_cbs if deployed_bytes else creation_cbs

    # Collect embedded PUSH20 addresses from both creation and deployed bytecode.
    addr_set: set[str] = set()
    addr_set.update(creation_addrs)
    addr_set.update(deployed_addrs)
    if proxy_target and not _is_filtered_address(parse_hex_bytes(proxy_target)):
        addr_set.add(proxy_target)
    embedded_addresses = tuple(sorted(addr_set))

    # Extract selectors from deployed bytecode, falling back to creation bytecode
    # for constructor-only contracts.
    selector_set = set(deployed_selectors if deployed_bytes else creation_selectors)
    selectors = tuple(sorted(selector_set))

    matched_flashloan = _match_selectors(selector_set, FLASHLOAN_CALLBACK_SELECTORS)
    matched_governance = _match_selectors(selector_set, GOVERNANCE_SELECTORS)
    matched_oracle = _match_selectors(selector_set, ORACLE_SELECTORS)
    matched_swap = _match_selectors(selector_set, SWAP_SELECTORS)
    matched_lending_vault = _match_selectors(selector_set, LENDING_VAULT_SELECTORS)
    matched_access_control = _match_selectors(selector_set, ACCESS_CONTROL_SELECTORS)
    matched_approval = _match_selectors(selector_set, APPROVAL_SELECTORS)
    matched_callbacks = _match_selectors(selector_set, CALLBACK_REENTRANCY_SELECTORS)

    erc20_hits = selector_set & ERC20_SELECTORS
    is_erc20_like = (
        len(erc20_hits) >= 4
        and "0xa9059cbb" in erc20_hits
        and "0x70a08231" in erc20_hits
    )
    erc721_hits = selector_set & ERC721_SELECTORS
    is_erc721_like = len(erc721_hits) >= 3 and "0x6352211e" in erc721_hits
    erc1155_hits = selector_set & ERC1155_SELECTORS
    is_erc1155_like = len(erc1155_hits) >= 3 and "0x00fdd58e" in erc1155_hits

    has_delegatecall = opcode_counts.get("DELEGATECALL", 0) > 0
    has_storage = (opcode_counts.get("SLOAD", 0) + opcode_counts.get("SSTORE", 0)) > 0
    has_delegatecall_with_storage = has_delegatecall and has_storage

    effective_len = code_size if code_size > 0 else creation_size
    ext_calls = (
        opcode_counts.get("CALL", 0)
        + opcode_counts.get("DELEGATECALL", 0)
        + opcode_counts.get("CALLCODE", 0)
        + opcode_counts.get("STATICCALL", 0)
    )
    call_density = round((ext_calls / effective_len) * 100.0, 3) if effective_len > 0 else 0.0
    creation_to_runtime_ratio = (
        round(creation_size / code_size, 3) if code_size > 0 else float(creation_size)
    )

    cluster_tags: list[str] = []
    if matched_flashloan:
        cluster_tags.append("flashloan_callback")
    if matched_governance:
        cluster_tags.append("governance")
    if matched_oracle:
        cluster_tags.append("oracle")
    if matched_swap:
        cluster_tags.append("swap")
    if matched_lending_vault:
        cluster_tags.append("lending_vault")
    if matched_access_control:
        cluster_tags.append("access_control")
    if matched_approval:
        cluster_tags.append("approval_batch")
    if matched_callbacks:
        cluster_tags.append("callback_hook")
    if has_eip1967_slot:
        cluster_tags.append("eip1967_proxy")

    return BytecodeFeatures(
        code_sha256=code_sha256,
        code_size=code_size,
        creation_size=creation_size,
        embedded_addresses=embedded_addresses,
        selectors=selectors,
        matched_flashloan_selectors=matched_flashloan,
        has_delegatecall=has_delegatecall,
        has_selfdestruct=opcode_counts.get("SELFDESTRUCT", 0) > 0,
        has_create2=opcode_counts.get("CREATE2", 0) > 0,
        has_callcode=opcode_counts.get("CALLCODE", 0) > 0,
        is_eip1167_minimal_proxy=is_proxy,
        proxy_target=proxy_target,
        is_erc20_like=is_erc20_like,
        opcode_counts=opcode_counts,
        matched_governance_selectors=matched_governance,
        matched_oracle_selectors=matched_oracle,
        matched_swap_selectors=matched_swap,
        matched_lending_vault_selectors=matched_lending_vault,
        matched_access_control_selectors=matched_access_control,
        matched_approval_selectors=matched_approval,
        matched_callback_selectors=matched_callbacks,
        has_eip1967_slot=has_eip1967_slot,
        has_delegatecall_with_storage=has_delegatecall_with_storage,
        has_call_before_sstore=has_call_before_sstore,
        is_erc721_like=is_erc721_like,
        is_erc1155_like=is_erc1155_like,
        call_density=call_density,
        creation_to_runtime_ratio=creation_to_runtime_ratio,
        selector_cluster_tags=tuple(cluster_tags),
    )
