"""Pure-Python raw EVM bytecode feature extractor for BlockDawg Watchdog.

Walks raw EVM bytecode linearly, properly skipping PUSH1..PUSH32 immediate
operand bytes so data bytes never trigger false opcode or selector matches.
No Solidity source parsing or regexes; pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import hashlib

from watchdog.models import BytecodeFeatures

# Opcode constants
_OP_PUSH1 = 0x60
_OP_PUSH4 = 0x63
_OP_PUSH20 = 0x73
_OP_PUSH32 = 0x7F

_OP_CREATE = 0xF0
_OP_CALL = 0xF1
_OP_CALLCODE = 0xF2
_OP_DELEGATECALL = 0xF4
_OP_CREATE2 = 0xF5
_OP_STATICCALL = 0xFA
_OP_SELFDESTRUCT = 0xFF

_TRACKED_OPCODES: dict[int, str] = {
    _OP_CREATE: "CREATE",
    _OP_CALL: "CALL",
    _OP_CALLCODE: "CALLCODE",
    _OP_DELEGATECALL: "DELEGATECALL",
    _OP_CREATE2: "CREATE2",
    _OP_STATICCALL: "STATICCALL",
    _OP_SELFDESTRUCT: "SELFDESTRUCT",
}

# EIP-1167 minimal proxy clone runtime bytecode:
# 363d3d373d3d3d363d73<20-byte-target>5af43d82803e903d91602b57fd5bf3
_EIP1167_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
_EIP1167_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
_EIP1167_LEN = len(_EIP1167_PREFIX) + 20 + len(_EIP1167_SUFFIX)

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
    # Pad odd-length hex cleanly by dropping the dangling nibble or left-padding.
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


def _walk_bytecode(
    code: bytes,
) -> tuple[dict[str, int], list[str], list[str]]:
    """Linearly disassemble EVM bytecode skipping PUSH1..PUSH32 immediate bytes.

    Returns (opcode_counts, push20_addresses, push4_selectors).
    """
    counts: dict[str, int] = {name: 0 for name in _TRACKED_OPCODES.values()}
    addresses: list[str] = []
    selectors: list[str] = []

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
            pc += 1 + push_size
            continue

        name = _TRACKED_OPCODES.get(op)
        if name is not None:
            counts[name] += 1
        pc += 1

    return counts, addresses, selectors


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
    creation_counts, creation_addrs, _ = _walk_bytecode(creation_bytes)
    deployed_counts, deployed_addrs, deployed_selectors = _walk_bytecode(deployed_clean)

    # Use deployed opcode counts when runtime bytecode exists; otherwise fall back
    # to creation bytecode (e.g., constructor-only exploit or self-destruct in init).
    opcode_counts = deployed_counts if deployed_bytes else creation_counts

    # Collect embedded PUSH20 addresses from both creation and deployed bytecode.
    addr_set: set[str] = set()
    addr_set.update(creation_addrs)
    addr_set.update(deployed_addrs)
    if proxy_target and not _is_filtered_address(parse_hex_bytes(proxy_target)):
        addr_set.add(proxy_target)
    embedded_addresses = tuple(sorted(addr_set))

    selector_set = set(deployed_selectors)
    selectors = tuple(sorted(selector_set))

    matched_flashloan = tuple(
        sorted(
            f"{sel}:{FLASHLOAN_CALLBACK_SELECTORS[sel]}"
            for sel in selector_set
            if sel in FLASHLOAN_CALLBACK_SELECTORS
        )
    )

    erc20_hits = selector_set & ERC20_SELECTORS
    is_erc20_like = (
        len(erc20_hits) >= 4
        and "0xa9059cbb" in erc20_hits
        and "0x70a08231" in erc20_hits
    )

    return BytecodeFeatures(
        code_sha256=code_sha256,
        code_size=code_size,
        creation_size=creation_size,
        embedded_addresses=embedded_addresses,
        selectors=selectors,
        matched_flashloan_selectors=matched_flashloan,
        has_delegatecall=opcode_counts["DELEGATECALL"] > 0,
        has_selfdestruct=opcode_counts["SELFDESTRUCT"] > 0,
        has_create2=opcode_counts["CREATE2"] > 0,
        has_callcode=opcode_counts["CALLCODE"] > 0,
        is_eip1167_minimal_proxy=is_proxy,
        proxy_target=proxy_target,
        is_erc20_like=is_erc20_like,
        opcode_counts=opcode_counts,
    )
