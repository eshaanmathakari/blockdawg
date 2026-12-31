"""Cross-chain bridge event extraction and deterministic multi-chain correlation.

Pure Python 3.12 standard library. Never uses floating-point arithmetic for
token amounts, never silently discards destination routing data, and never
double-counts source and destination amounts across linked hops.

Supported protocols:
- LayerZero / Stargate V2 OFT (`OFTSent` -> `OFTReceived`)
- Circle CCTP V1 (`DepositForBurn` -> `MessageReceived` / `MintAndWithdraw`)
- Across V3 (`V3FundsDeposited` -> `FilledV3Relay`)
- THORChain router (`Deposit` with safe structured memo parsing -> `OUT:<tx>`)
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import hashlib
import json
import re
from typing import Any, Iterable, Mapping, Sequence

try:
    from networks import NETWORKS
except ImportError:  # pragma: no cover - supports `import tracer.bridge_correlate`
    from tracer.networks import NETWORKS

VERSION = "crosschain-correlation/1"
SUPPORTED_CHAIN_IDS: frozenset[int] = frozenset(NETWORKS.keys())

# Canonical Keccak-256 event topic0 hashes (verified against Solidity ABIs).
TOPIC_OFT_SENT = "0x85496b760a4b7f8d66384b9df21b381f5d1b1e79f229a47aaf4c232edc2fe59a"
TOPIC_OFT_RECEIVED = "0xefed6d3500546b29533b128a29e3a94d70788727f0507505ac12eaf2e578fd9c"
TOPIC_CCTP_DEPOSIT_FOR_BURN = "0x2fa9ca894982930190727e75500a97d8dc500233a5065e0f3126c48fbe0343c0"
TOPIC_CCTP_MESSAGE_RECEIVED = "0x58200b4c34ae05ee816d710053fff3fb75af4395915d3d2a771b24aa10e3cc5d"
TOPIC_CCTP_MINT_AND_WITHDRAW = "0x1b2a7ff080b8cb6ff436ce0372e399692bbfb6d4ae5766fd8d58a7b8cc6142e6"
TOPIC_ACROSS_V3_DEPOSITED = "0xa123dc29aebf7d0c3322c8eeb5b999e859f39937950ed31056532713d0de396f"
TOPIC_ACROSS_V3_FILLED = "0xe1923d1d88ad6b0675de640f4a0b75a33f6b4737d187bc7a9584800113b9a331"
# Across V3SpokePoolInterface.sol, address-based and bytes32 EVM variants.
# Preserve the original tape dialect separately for deterministic replay.
TOPIC_ACROSS_V3_FILLED_LEGACY = "0x571749edf1d5c9599318cdbc4e28a6475d65e87fd3b2ddbe1e9a8d5e7a0f0ff7"
TOPIC_ACROSS_DEPOSITED = "0x32ed1a409ef04c7b0227189c3a103dc5ac10e775a15b785dcc510201f7c25ad3"
TOPIC_ACROSS_FILLED = "0x44b559f101f8fbcc8a0ea43fa91a05a729a5ea6e14a7c75aa750374690137208"
ACROSS_DEPOSIT_TOPICS = (TOPIC_ACROSS_V3_DEPOSITED, TOPIC_ACROSS_DEPOSITED)
ACROSS_FILL_TOPICS = (TOPIC_ACROSS_V3_FILLED, TOPIC_ACROSS_V3_FILLED_LEGACY, TOPIC_ACROSS_FILLED)
TOPIC_THORCHAIN_DEPOSIT = "0xef519b7eb82aaf6ac376a6df2d793843ebfd593de5f1a0601d3cc6ab49ebb395"

PROTOCOL_OFT = "layerzero-oft-v2"
PROTOCOL_CCTP = "cctp-v1"
PROTOCOL_ACROSS = "across-v3"
PROTOCOL_THORCHAIN = "thorchain"

# LayerZero V2 Endpoint IDs (EIDs) for BlockDawg's 5 EVM networks.
LZ_EID_TO_CHAIN_ID: dict[int, int] = {
    30101: 1,      # Ethereum
    30102: 56,     # BNB Chain
    30109: 137,    # Polygon
    30110: 42161,  # Arbitrum One
    30184: 8453,   # Base
}
CHAIN_ID_TO_LZ_EID: dict[int, int] = {v: k for k, v in LZ_EID_TO_CHAIN_ID.items()}

# Circle CCTP domain IDs for BlockDawg's supported EVM networks.
# Note: BNB Chain (56) has no native CCTP V1 USDC domain.
CCTP_DOMAIN_TO_CHAIN_ID: dict[int, int] = {
    0: 1,      # Ethereum
    3: 42161,  # Arbitrum One
    6: 8453,   # Base
    7: 137,    # Polygon PoS
}
CHAIN_ID_TO_CCTP_DOMAIN: dict[int, int] = {v: k for k, v in CCTP_DOMAIN_TO_CHAIN_ID.items()}

# Non-EVM CCTP domains recognized for destination labeling (chain_id stays None).
CCTP_NON_EVM_DOMAINS: dict[int, str] = {
    4: "noble",
    5: "solana",
    8: "sui",
    9: "aptos",
    27: "stellar",
}

# THORChain chain ticker -> EVM chainId (where supported in NETWORKS).
THORCHAIN_TO_CHAIN_ID: dict[str, int] = {
    "ETH": 1,
    "BSC": 56,
    "ARB": 42161,
    "BASE": 8453,
    "MATIC": 137,
    "POL": 137,
}
THORCHAIN_KNOWN_CHAINS: frozenset[str] = frozenset(
    THORCHAIN_TO_CHAIN_ID.keys() | {"BTC", "BCH", "LTC", "DOGE", "AVAX", "GAIA", "THOR", "SOL"}
)

ZERO_ADDRESS = "0x" + "0" * 40
ZERO_BYTES32 = "0x" + "0" * 64
MAX_THORCHAIN_MEMO_BYTES = 1024

_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
_ADDR_RE = re.compile(r"^0x[0-9a-f]{40}$")
_HEX_RE = re.compile(r"^0x(?:[0-9a-f]{2})*$")
_RAW_UINT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,77})$")
_TC_ASSET_RE = re.compile(r"^[A-Z0-9]{1,12}(?:-[0-9A-Za-z]{1,64})?$")
_TC_ADDR_RE = re.compile(r"^[A-Za-z0-9]{16,128}$")
_TC_LIMIT_RE = re.compile(r"^[0-9]{1,78}(?:/[0-9]{1,10}(?:/[0-9]{1,10})?)?$")
_TC_AFFILIATE_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_TC_FEE_RE = re.compile(r"^[0-9]{1,5}$")
_TC_TXID_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")

_ACROSS_FILL_TYPES: dict[int, str] = {
    0: "FastFill",
    1: "ReplacedSlowFill",
    2: "SlowFill",
}


def canonical_json(obj: Any) -> str:
    """Serialize data deterministically for content hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_hex(obj: Any) -> str:
    """Return lowercase SHA-256 hex digest of canonical JSON or raw bytes."""
    data = obj if isinstance(obj, bytes) else canonical_json(obj).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _qty(value: Any, name: str = "quantity") -> int:
    if type(value) is int:
        _require(value >= 0, f"negative {name}")
        return value
    if isinstance(value, str):
        if re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", value):
            return int(value, 16)
        if _RAW_UINT_RE.fullmatch(value):
            return int(value, 10)
    raise ValueError(f"invalid {name}: {value!r}")


def _raw_str(value: Any, name: str = "raw_amount") -> str:
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{name} must be an integer or decimal string, never float/bool")
    n = _qty(value, name)
    _require(n < 2**256, f"{name} exceeds uint256")
    return str(n)


def _chain_id(value: Any) -> int:
    _require(type(value) is int and value in SUPPORTED_CHAIN_IDS, f"unsupported chainId: {value!r}")
    return value


def _hex_hash(value: Any, name: str = "hash") -> str:
    _require(isinstance(value, str), f"invalid {name}")
    low = value.lower()
    _require(bool(_HASH_RE.fullmatch(low)), f"invalid {name}")
    return low


def _address(value: Any, name: str = "address", *, allow_zero: bool = True) -> str:
    _require(isinstance(value, str), f"invalid {name}")
    low = value.lower()
    _require(bool(_ADDR_RE.fullmatch(low)), f"invalid {name}")
    if not allow_zero:
        _require(low != ZERO_ADDRESS, f"zero {name} rejected")
    return low


def _topic_address(topic: Any, name: str = "indexed address") -> str:
    h = _hex_hash(topic, name)
    _require(h.startswith("0x" + "0" * 24), f"non-canonical {name}")
    return "0x" + h[26:]


def _topic_uint(topic: Any, name: str = "indexed uint") -> int:
    h = _hex_hash(topic, name)
    return int(h, 16)


def _bytes32_to_address_or_hex(word_hex: str) -> str:
    h = _hex_hash(word_hex, "bytes32")
    if h.startswith("0x" + "0" * 24) and h != ZERO_BYTES32:
        return "0x" + h[26:]
    return h


def _data_bytes(value: Any) -> str:
    _require(isinstance(value, str), "log data must be hex string")
    low = value.lower()
    _require(bool(_HEX_RE.fullmatch(low)), "invalid hex log data")
    return low[2:]


def _word(raw_hex: str, index: int) -> str:
    start = index * 64
    end = start + 64
    _require(end <= len(raw_hex), f"truncated ABI word {index}")
    return raw_hex[start:end]


def _word_uint(raw_hex: str, index: int) -> int:
    return int(_word(raw_hex, index), 16)


def _word_addr(raw_hex: str, index: int) -> str:
    w = _word(raw_hex, index)
    _require(w[:24] == "0" * 24, f"non-canonical ABI address at word {index}")
    return "0x" + w[24:]


def _read_dynamic_bytes(raw_hex: str, base_offset_bytes: int, ptr_word_index: int) -> bytes:
    rel_offset = _word_uint(raw_hex, base_offset_bytes // 32 + ptr_word_index)
    _require(rel_offset % 32 == 0, "misaligned dynamic bytes offset")
    len_pos = (base_offset_bytes + rel_offset) * 2
    _require(len_pos + 64 <= len(raw_hex), "truncated dynamic bytes length")
    size = int(raw_hex[len_pos : len_pos + 64], 16)
    data_start = len_pos + 64
    padded_hex_len = ((size + 31) // 32) * 64
    _require(data_start + padded_hex_len <= len(raw_hex), "truncated dynamic bytes payload")
    payload_hex = raw_hex[data_start : data_start + size * 2]
    pad_hex = raw_hex[data_start + size * 2 : data_start + padded_hex_len]
    _require(pad_hex.strip("0") == "", "non-zero ABI padding bytes")
    return bytes.fromhex(payload_hex)


def _log_meta(log: Mapping[str, Any], chain_id: int) -> dict[str, Any]:
    _chain_id(chain_id)
    _require(log.get("removed", False) is False, "removed log rejected")
    tx = _hex_hash(log["transactionHash"], "transactionHash")
    block = _qty(log["blockNumber"], "blockNumber")
    _require(block > 0, "invalid blockNumber")
    log_index = _qty(log["logIndex"], "logIndex")
    contract = _address(log["address"], "emitter address", allow_zero=False)
    meta: dict[str, Any] = {
        "tx": tx,
        "block": block,
        "logIndex": log_index,
        "contract": contract,
    }
    if "transactionIndex" in log and log["transactionIndex"] is not None:
        meta["txIndex"] = _qty(log["transactionIndex"], "transactionIndex")
    if "blockHash" in log and log["blockHash"] is not None:
        meta["blockHash"] = _hex_hash(log["blockHash"], "blockHash")
    return meta


@dataclass(frozen=True)
class ThorchainMemo:
    """Safely parsed THORChain router memo."""

    action: str  # "SWAP" or "OUT"
    raw: str
    dest_chain: str | None = None
    dest_chain_id: int | None = None
    dest_asset: str | None = None
    dest_address: str | None = None
    limit_raw: str | None = None
    stream_interval: str | None = None
    stream_quantity: str | None = None
    affiliate: str | None = None
    affiliate_fee_bps: str | None = None
    outbound_tx: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "raw": self.raw,
            "destChain": self.dest_chain,
            "destChainId": self.dest_chain_id,
            "destAsset": self.dest_asset,
            "destAddress": self.dest_address,
            "limitRaw": self.limit_raw,
            "streamInterval": self.stream_interval,
            "streamQuantity": self.stream_quantity,
            "affiliate": self.affiliate,
            "affiliateFeeBps": self.affiliate_fee_bps,
            "outboundTx": self.outbound_tx,
        }


def parse_thorchain_memo(memo: str) -> ThorchainMemo:
    """Parse THORChain `SWAP`/`=` or `OUT` memo strings strictly.

    Accepted forms:
      - `SWAP:<CHAIN>.<ASSET>:<DEST_ADDR>[:<LIMIT>[/<INTERVAL>/<QTY>][:<AFFILIATE>[:<FEE_BPS>]]]`
      - `=:<CHAIN>.<ASSET>:<DEST_ADDR>[...]` (shorthand swap)
      - `s:<CHAIN>.<ASSET>:<DEST_ADDR>[...]` (single-letter shorthand swap)
      - `OUT:<TX_HASH>` (outbound settlement correlation memo)

    Rejects empty, oversized, control-char, whitespace, malformed, or ambiguous memos.
    """
    _require(isinstance(memo, str), "memo must be a string")
    raw_bytes = memo.encode("utf-8")
    _require(1 <= len(raw_bytes) <= MAX_THORCHAIN_MEMO_BYTES, "memo length out of bounds")
    _require(all(32 < ord(ch) < 127 for ch in memo), "memo contains invalid or whitespace characters")

    parts = memo.split(":")
    action_raw = parts[0]

    if action_raw == "OUT":
        _require(len(parts) == 2 and bool(_TC_TXID_RE.fullmatch(parts[1])), "malformed OUT memo")
        txid = parts[1].lower()
        if not txid.startswith("0x"):
            txid = "0x" + txid
        _require(int(txid, 16) > 0, "zero outbound txid")
        return ThorchainMemo(action="OUT", raw=memo, outbound_tx=txid)

    _require(action_raw in ("SWAP", "=", "s"), f"unsupported THORChain memo action: {action_raw!r}")
    _require(3 <= len(parts) <= 6, "invalid THORChain SWAP memo field count")

    pool_spec, dest_addr = parts[1], parts[2]
    _require(pool_spec.count(".") == 1, "invalid THORChain CHAIN.ASSET specifier")
    chain_code, asset_code = pool_spec.split(".", 1)
    chain_upper = chain_code.upper()
    asset_upper = asset_code.upper()
    _require(chain_upper in THORCHAIN_KNOWN_CHAINS, f"unknown THORChain destination chain: {chain_code!r}")
    _require(bool(_TC_ASSET_RE.fullmatch(asset_upper)), f"invalid THORChain asset: {asset_code!r}")

    dest_chain_id = THORCHAIN_TO_CHAIN_ID.get(chain_upper)
    if dest_chain_id is not None:
        dest_addr_norm = _address(dest_addr, "EVM destination address", allow_zero=False)
    else:
        _require(bool(_TC_ADDR_RE.fullmatch(dest_addr)), "invalid non-EVM destination address")
        dest_addr_norm = dest_addr

    # Normalize contract-suffixed assets (e.g. USDC-0xA0B8...) to lowercase hex contract
    if "-" in asset_code:
        sym, suffix = asset_code.split("-", 1)
        if _ADDR_RE.fullmatch(suffix.lower()):
            dest_asset = suffix.lower()
        else:
            dest_asset = f"{sym.upper()}-{suffix}"
    else:
        dest_asset = asset_upper

    limit_raw = stream_interval = stream_quantity = affiliate = affiliate_fee_bps = None
    if len(parts) >= 4 and parts[3] != "":
        _require(bool(_TC_LIMIT_RE.fullmatch(parts[3])), "invalid THORChain limit field")
        lim_parts = parts[3].split("/")
        limit_raw = lim_parts[0]
        if len(lim_parts) >= 2:
            stream_interval = lim_parts[1]
        if len(lim_parts) == 3:
            stream_quantity = lim_parts[2]
    if len(parts) >= 5 and parts[4] != "":
        _require(bool(_TC_AFFILIATE_RE.fullmatch(parts[4])), "invalid THORChain affiliate field")
        affiliate = parts[4]
    if len(parts) == 6 and parts[5] != "":
        _require(bool(_TC_FEE_RE.fullmatch(parts[5])), "invalid THORChain affiliate fee field")
        _require(int(parts[5]) <= 1000, "THORChain affiliate fee exceeds 1000 bps")
        affiliate_fee_bps = parts[5]

    return ThorchainMemo(
        action="SWAP",
        raw=memo,
        dest_chain=chain_upper,
        dest_chain_id=dest_chain_id,
        dest_asset=dest_asset,
        dest_address=dest_addr_norm,
        limit_raw=limit_raw,
        stream_interval=stream_interval,
        stream_quantity=stream_quantity,
        affiliate=affiliate,
        affiliate_fee_bps=affiliate_fee_bps,
    )


@dataclass(frozen=True)
class CrossChainLeg:
    """Canonical JSON-serializable source or destination cross-chain leg."""

    protocol: str
    direction: str  # "source" or "destination"
    chain_id: int
    tx: str
    block: int
    log_index: int
    contract: str
    asset: str
    sender: str
    recipient: str
    raw_amount: str
    correlation_key: str
    source_chain_id: int | None = None
    dest_chain_id: int | None = None
    dest_chain_name: str | None = None
    dest_asset: str | None = None
    expected_amount: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require(
            self.protocol in (PROTOCOL_OFT, PROTOCOL_CCTP, PROTOCOL_ACROSS, PROTOCOL_THORCHAIN),
            f"unsupported protocol: {self.protocol!r}",
        )
        _require(self.direction in ("source", "destination"), f"invalid direction: {self.direction!r}")
        _chain_id(self.chain_id)
        _hex_hash(self.tx, "tx")
        _require(type(self.block) is int and self.block > 0, "block must be positive int")
        _require(type(self.log_index) is int and self.log_index >= 0, "log_index must be non-negative int")
        _address(self.contract, "contract", allow_zero=False)
        _raw_str(self.raw_amount, "raw_amount")
        if self.expected_amount is not None:
            _raw_str(self.expected_amount, "expected_amount")
        _require(isinstance(self.correlation_key, str) and bool(self.correlation_key), "correlation_key required")
        _require(isinstance(self.asset, str) and bool(self.asset), "asset required")
        if self.source_chain_id is not None:
            _chain_id(self.source_chain_id)
        if self.dest_chain_id is not None:
            _chain_id(self.dest_chain_id)
        # Validate metadata contains no floats anywhere.
        _assert_no_floats(self.metadata)

    @property
    def leg_id(self) -> str:
        return f"{self.protocol}:{self.direction}:{self.chain_id}:{self.tx}:{self.log_index}"

    @property
    def leg_hash(self) -> str:
        return sha256_hex(self._payload_without_hash())

    def _payload_without_hash(self) -> dict[str, Any]:
        return {
            "legId": self.leg_id,
            "protocol": self.protocol,
            "direction": self.direction,
            "chainId": self.chain_id,
            "tx": self.tx,
            "block": self.block,
            "logIndex": self.log_index,
            "contract": self.contract,
            "asset": self.asset,
            "sender": self.sender,
            "recipient": self.recipient,
            "rawAmount": self.raw_amount,
            "correlationKey": self.correlation_key,
            "sourceChainId": self.source_chain_id,
            "destChainId": self.dest_chain_id,
            "destChainName": self.dest_chain_name,
            "destAsset": self.dest_asset,
            "expectedAmount": self.expected_amount,
            "metadata": self.metadata,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self._payload_without_hash()
        out["legHash"] = self.leg_hash
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CrossChainLeg:
        leg = cls(
            protocol=data["protocol"],
            direction=data["direction"],
            chain_id=data["chainId"],
            tx=data["tx"],
            block=data["block"],
            log_index=data["logIndex"],
            contract=data["contract"],
            asset=data["asset"],
            sender=data["sender"],
            recipient=data["recipient"],
            raw_amount=data["rawAmount"],
            correlation_key=data["correlationKey"],
            source_chain_id=data.get("sourceChainId"),
            dest_chain_id=data.get("destChainId"),
            dest_chain_name=data.get("destChainName"),
            dest_asset=data.get("destAsset"),
            expected_amount=data.get("expectedAmount"),
            metadata=dict(data.get("metadata") or {}),
        )
        if "legHash" in data:
            _require(data["legHash"] == leg.leg_hash, "CrossChainLeg hash mismatch")
        return leg


def _assert_no_floats(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("floating-point values are forbidden in CrossChainLeg")
    if isinstance(value, dict):
        for k, v in value.items():
            _require(isinstance(k, str), "metadata keys must be strings")
            _assert_no_floats(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_floats(item)


# ---------------------------------------------------------------------------
# Protocol Extractors
# ---------------------------------------------------------------------------

def extract_oft_sent(
    log: Mapping[str, Any],
    chain_id: int,
    *,
    asset: str | None = None,
    recipient: str | None = None,
) -> CrossChainLeg:
    """Extract a LayerZero/Stargate V2 `OFTSent` source leg."""
    meta = _log_meta(log, chain_id)
    topics = log.get("topics") or []
    _require(len(topics) == 3 and _hex_hash(topics[0], "topic0") == TOPIC_OFT_SENT, "not an OFTSent log")
    guid = _hex_hash(topics[1], "guid")
    _require(guid != ZERO_BYTES32, "zero OFT guid")
    sender = _topic_address(topics[2], "fromAddress")
    data = _data_bytes(log.get("data", ""))
    _require(len(data) == 192, "malformed OFTSent data")
    dst_eid = _word_uint(data, 0)
    amount_sent = _word_uint(data, 1)
    amount_received = _word_uint(data, 2)
    _require(0 < dst_eid < 2**32 and amount_sent > 0 and amount_received > 0, "invalid OFTSent amounts or eid")

    dest_chain_id = LZ_EID_TO_CHAIN_ID.get(dst_eid)
    dest_name = NETWORKS[dest_chain_id].name if dest_chain_id is not None else f"lz-eid:{dst_eid}"
    asset_norm = asset.lower() if asset and _ADDR_RE.fullmatch(asset.lower()) else (asset or NETWORKS[chain_id].native)
    recip_norm = _address(recipient, "recipient") if recipient else ZERO_ADDRESS

    leg_meta: dict[str, Any] = {
        "guid": guid,
        "srcEid": CHAIN_ID_TO_LZ_EID.get(chain_id),
        "dstEid": dst_eid,
        "amountSentLD": str(amount_sent),
        "amountReceivedLD": str(amount_received),
    }
    if "txIndex" in meta:
        leg_meta["txIndex"] = meta["txIndex"]
    if "blockHash" in meta:
        leg_meta["blockHash"] = meta["blockHash"]

    return CrossChainLeg(
        protocol=PROTOCOL_OFT,
        direction="source",
        chain_id=chain_id,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset=asset_norm,
        sender=sender,
        recipient=recip_norm,
        raw_amount=str(amount_sent),
        correlation_key=guid,
        source_chain_id=chain_id,
        dest_chain_id=dest_chain_id,
        dest_chain_name=dest_name,
        dest_asset=asset_norm,
        expected_amount=str(amount_received),
        metadata=leg_meta,
    )


def extract_oft_received(
    log: Mapping[str, Any],
    chain_id: int,
    *,
    asset: str | None = None,
) -> CrossChainLeg:
    """Extract a LayerZero/Stargate V2 `OFTReceived` destination leg."""
    meta = _log_meta(log, chain_id)
    topics = log.get("topics") or []
    _require(len(topics) == 3 and _hex_hash(topics[0], "topic0") == TOPIC_OFT_RECEIVED, "not an OFTReceived log")
    guid = _hex_hash(topics[1], "guid")
    _require(guid != ZERO_BYTES32, "zero OFT guid")
    to_addr = _topic_address(topics[2], "toAddress")
    data = _data_bytes(log.get("data", ""))
    _require(len(data) == 128, "malformed OFTReceived data")
    src_eid = _word_uint(data, 0)
    amount_received = _word_uint(data, 1)
    _require(0 < src_eid < 2**32 and amount_received > 0, "invalid OFTReceived amounts or eid")

    source_chain_id = LZ_EID_TO_CHAIN_ID.get(src_eid)
    asset_norm = asset.lower() if asset and _ADDR_RE.fullmatch(asset.lower()) else (asset or NETWORKS[chain_id].native)
    leg_meta: dict[str, Any] = {
        "guid": guid,
        "srcEid": src_eid,
        "dstEid": CHAIN_ID_TO_LZ_EID.get(chain_id),
        "amountReceivedLD": str(amount_received),
    }
    if "txIndex" in meta:
        leg_meta["txIndex"] = meta["txIndex"]
    if "blockHash" in meta:
        leg_meta["blockHash"] = meta["blockHash"]

    return CrossChainLeg(
        protocol=PROTOCOL_OFT,
        direction="destination",
        chain_id=chain_id,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset=asset_norm,
        sender=meta["contract"],
        recipient=to_addr,
        raw_amount=str(amount_received),
        correlation_key=guid,
        source_chain_id=source_chain_id,
        dest_chain_id=chain_id,
        dest_chain_name=NETWORKS[chain_id].name,
        dest_asset=asset_norm,
        expected_amount=str(amount_received),
        metadata=leg_meta,
    )


def extract_cctp_burn(
    log: Mapping[str, Any],
    chain_id: int,
    *,
    source_domain: int | None = None,
) -> CrossChainLeg:
    """Extract a Circle CCTP V1 `DepositForBurn` source leg."""
    meta = _log_meta(log, chain_id)
    topics = log.get("topics") or []
    _require(
        len(topics) == 4 and _hex_hash(topics[0], "topic0") == TOPIC_CCTP_DEPOSIT_FOR_BURN,
        "not a CCTP DepositForBurn log",
    )
    nonce = _topic_uint(topics[1], "nonce")
    burn_token = _topic_address(topics[2], "burnToken")
    depositor = _topic_address(topics[3], "depositor")
    data = _data_bytes(log.get("data", ""))
    _require(len(data) == 320, "malformed DepositForBurn data")
    amount = _word_uint(data, 0)
    mint_recipient = _bytes32_to_address_or_hex("0x" + _word(data, 1))
    dst_domain = _word_uint(data, 2)
    dst_messenger = "0x" + _word(data, 3)
    dst_caller = "0x" + _word(data, 4)
    _require(amount > 0 and dst_domain < 2**32, "invalid DepositForBurn amount or domain")

    src_domain = CHAIN_ID_TO_CCTP_DOMAIN.get(chain_id) if source_domain is None else source_domain
    _require(src_domain is not None and type(src_domain) is int and 0 <= src_domain < 2**32,
             f"unknown CCTP source domain for chainId {chain_id}")

    dest_chain_id = CCTP_DOMAIN_TO_CHAIN_ID.get(dst_domain)
    if dest_chain_id is not None:
        dest_name = NETWORKS[dest_chain_id].name
    else:
        dest_name = CCTP_NON_EVM_DOMAINS.get(dst_domain, f"cctp-domain:{dst_domain}")

    corr_key = f"{src_domain}:{dst_domain}:{nonce}"
    leg_meta: dict[str, Any] = {
        "nonce": str(nonce),
        "sourceDomain": src_domain,
        "destinationDomain": dst_domain,
        "burnToken": burn_token,
        "destinationTokenMessenger": dst_messenger,
        "destinationCaller": dst_caller,
    }
    if "txIndex" in meta:
        leg_meta["txIndex"] = meta["txIndex"]
    if "blockHash" in meta:
        leg_meta["blockHash"] = meta["blockHash"]

    return CrossChainLeg(
        protocol=PROTOCOL_CCTP,
        direction="source",
        chain_id=chain_id,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset="USDC",
        sender=depositor,
        recipient=mint_recipient,
        raw_amount=str(amount),
        correlation_key=corr_key,
        source_chain_id=chain_id,
        dest_chain_id=dest_chain_id,
        dest_chain_name=dest_name,
        dest_asset="USDC",
        expected_amount=str(amount),
        metadata=leg_meta,
    )


def _decode_cctp_burn_body(body: bytes) -> dict[str, Any] | None:
    """Decode Circle CCTP BurnMessage body (version + burnToken + mintRecipient + amount + messageSender)."""
    if len(body) < 132:
        return None
    version = int.from_bytes(body[0:4], "big")
    burn_token = _bytes32_to_address_or_hex("0x" + body[4:36].hex())
    mint_recipient = _bytes32_to_address_or_hex("0x" + body[36:68].hex())
    amount = int.from_bytes(body[68:100], "big")
    message_sender = _bytes32_to_address_or_hex("0x" + body[100:132].hex())
    return {
        "burnBodyVersion": version,
        "burnToken": burn_token,
        "mintRecipient": mint_recipient,
        "amount": str(amount),
        "messageSender": message_sender,
    }


def extract_cctp_received(
    message_log: Mapping[str, Any],
    chain_id: int,
    *,
    mint_log: Mapping[str, Any] | None = None,
    dest_domain: int | None = None,
) -> CrossChainLeg:
    """Extract a Circle CCTP V1 `MessageReceived` (+ optional `MintAndWithdraw`) destination leg."""
    meta = _log_meta(message_log, chain_id)
    topics = message_log.get("topics") or []
    _require(
        len(topics) == 3 and _hex_hash(topics[0], "topic0") == TOPIC_CCTP_MESSAGE_RECEIVED,
        "not a CCTP MessageReceived log",
    )
    caller = _topic_address(topics[1], "caller")
    nonce = _topic_uint(topics[2], "nonce")
    data = _data_bytes(message_log.get("data", ""))
    _require(len(data) >= 192, "malformed MessageReceived data")
    src_domain = _word_uint(data, 0)
    sender = _bytes32_to_address_or_hex("0x" + _word(data, 1))
    body = _read_dynamic_bytes(data, 0, 2)
    decoded_body = _decode_cctp_burn_body(body)

    dst_domain = CHAIN_ID_TO_CCTP_DOMAIN.get(chain_id) if dest_domain is None else dest_domain
    _require(dst_domain is not None and type(dst_domain) is int and 0 <= dst_domain < 2**32,
             f"unknown CCTP destination domain for chainId {chain_id}")

    mint_recipient = decoded_body["mintRecipient"] if decoded_body else ZERO_ADDRESS
    amount_raw = decoded_body["amount"] if decoded_body else None
    mint_token = None

    if mint_log is not None:
        mint_meta = _log_meta(mint_log, chain_id)
        _require(
            mint_meta["tx"] == meta["tx"] and mint_meta["block"] == meta["block"],
            "MintAndWithdraw must belong to same transaction and block as MessageReceived",
        )
        mtopics = mint_log.get("topics") or []
        _require(
            len(mtopics) == 3 and _hex_hash(mtopics[0], "topic0") == TOPIC_CCTP_MINT_AND_WITHDRAW,
            "not a CCTP MintAndWithdraw log",
        )
        mint_recip_ev = _topic_address(mtopics[1], "mintRecipient")
        mint_token = _topic_address(mtopics[2], "mintToken")
        mdata = _data_bytes(mint_log.get("data", ""))
        _require(len(mdata) == 64, "malformed MintAndWithdraw data")
        mint_amt = str(_word_uint(mdata, 0))
        if decoded_body:
            _require(mint_recip_ev == decoded_body["mintRecipient"], "MintAndWithdraw recipient disagrees with MessageReceived")
            _require(mint_amt == decoded_body["amount"], "MintAndWithdraw amount disagrees with MessageReceived")
        mint_recipient = mint_recip_ev
        amount_raw = mint_amt

    _require(amount_raw is not None and int(amount_raw) > 0, "CCTP receive missing positive burn/mint amount")
    corr_key = f"{src_domain}:{dst_domain}:{nonce}"
    leg_meta: dict[str, Any] = {
        "nonce": str(nonce),
        "sourceDomain": src_domain,
        "destinationDomain": dst_domain,
        "caller": caller,
        "messageSender": sender,
    }
    if mint_token is not None:
        leg_meta["mintToken"] = mint_token
    if decoded_body is not None:
        leg_meta["burnBodyVersion"] = decoded_body["burnBodyVersion"]
        leg_meta["burnToken"] = decoded_body["burnToken"]
    if "txIndex" in meta:
        leg_meta["txIndex"] = meta["txIndex"]
    if "blockHash" in meta:
        leg_meta["blockHash"] = meta["blockHash"]

    return CrossChainLeg(
        protocol=PROTOCOL_CCTP,
        direction="destination",
        chain_id=chain_id,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset="USDC",
        sender=sender,
        recipient=mint_recipient,
        raw_amount=amount_raw,
        correlation_key=corr_key,
        source_chain_id=CCTP_DOMAIN_TO_CHAIN_ID.get(src_domain),
        dest_chain_id=chain_id,
        dest_chain_name=NETWORKS[chain_id].name,
        dest_asset="USDC",
        expected_amount=amount_raw,
        metadata=leg_meta,
    )


def extract_across_v3_deposit(log: Mapping[str, Any], chain_id: int) -> CrossChainLeg:
    """Extract an Across V3 `V3FundsDeposited` source leg."""
    meta = _log_meta(log, chain_id)
    topics = log.get("topics") or []
    _require(
        len(topics) == 4 and _hex_hash(topics[0], "topic0") in ACROSS_DEPOSIT_TOPICS,
        "not an Across V3FundsDeposited log",
    )
    dst_chain_id = _topic_uint(topics[1], "destinationChainId")
    deposit_id = _topic_uint(topics[2], "depositId")
    depositor = _topic_address(topics[3], "depositor")
    data = _data_bytes(log.get("data", ""))
    _require(len(data) >= 640, "malformed V3FundsDeposited data")

    input_token = _word_addr(data, 0)
    output_token = _word_addr(data, 1)
    input_amount = _word_uint(data, 2)
    output_amount = _word_uint(data, 3)
    quote_ts = _word_uint(data, 4)
    fill_deadline = _word_uint(data, 5)
    exclusivity_deadline = _word_uint(data, 6)
    recipient = _word_addr(data, 7)
    exclusive_relayer = _word_addr(data, 8)
    message = _read_dynamic_bytes(data, 0, 9)
    _require(input_amount > 0 and output_amount > 0, "invalid Across V3 deposit amounts")

    mapped_dst = dst_chain_id if dst_chain_id in SUPPORTED_CHAIN_IDS else None
    dest_name = NETWORKS[mapped_dst].name if mapped_dst is not None else f"chain:{dst_chain_id}"
    corr_key = f"{chain_id}:{dst_chain_id}:{deposit_id}"

    leg_meta: dict[str, Any] = {
        "depositId": str(deposit_id),
        "originChainId": chain_id,
        "destinationChainId": dst_chain_id,
        "inputToken": input_token,
        "outputToken": output_token,
        "outputAmount": str(output_amount),
        "quoteTimestamp": quote_ts,
        "fillDeadline": fill_deadline,
        "exclusivityDeadline": exclusivity_deadline,
        "exclusiveRelayer": exclusive_relayer,
        "messageBytes": len(message),
        "messageSha256": sha256_hex(message),
    }
    if "txIndex" in meta:
        leg_meta["txIndex"] = meta["txIndex"]
    if "blockHash" in meta:
        leg_meta["blockHash"] = meta["blockHash"]

    return CrossChainLeg(
        protocol=PROTOCOL_ACROSS,
        direction="source",
        chain_id=chain_id,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset=input_token,
        sender=depositor,
        recipient=recipient,
        raw_amount=str(input_amount),
        correlation_key=corr_key,
        source_chain_id=chain_id,
        dest_chain_id=mapped_dst,
        dest_chain_name=dest_name,
        dest_asset=output_token if output_token != ZERO_ADDRESS else None,
        expected_amount=str(output_amount),
        metadata=leg_meta,
    )


def extract_across_v3_fill(log: Mapping[str, Any], chain_id: int) -> CrossChainLeg:
    """Extract an Across V3 `FilledV3Relay` destination leg."""
    meta = _log_meta(log, chain_id)
    topics = log.get("topics") or []
    _require(
        len(topics) == 4 and _hex_hash(topics[0], "topic0") in ACROSS_FILL_TOPICS,
        "not an Across FilledV3Relay log",
    )
    origin_chain_id = _topic_uint(topics[1], "originChainId")
    deposit_id = _topic_uint(topics[2], "depositId")
    relayer = _topic_address(topics[3], "relayer")
    data = _data_bytes(log.get("data", ""))
    _require(len(data) >= 768, "malformed FilledV3Relay data")

    input_token = _word_addr(data, 0)
    output_token = _word_addr(data, 1)
    input_amount = _word_uint(data, 2)
    output_amount = _word_uint(data, 3)
    repayment_chain_id = _word_uint(data, 4)
    fill_deadline = _word_uint(data, 5)
    exclusivity_deadline = _word_uint(data, 6)
    topic = topics[0].lower()
    if topic == TOPIC_ACROSS_V3_FILLED:
        depositor, recipient, exclusive_relayer = (_word_addr(data, i) for i in (7, 8, 9))
    else:
        exclusive_relayer, depositor, recipient = (_word_addr(data, i) for i in (7, 8, 9))
    if topic == TOPIC_ACROSS_FILLED:
        # Static tuple, only hashes of messages are present in this event.
        _require(len(data) == 15 * 64, "malformed FilledRelay")
        exec_word = 11
    else:
        message = _read_dynamic_bytes(data, 0, 10)
        exec_offset = _word_uint(data, 11)
        _require(exec_offset >= 384 and exec_offset % 32 == 0 and
                 (exec_offset + 128) * 2 <= len(data), "malformed relayExecutionInfo offset")
        exec_word = exec_offset // 32
        updated_message = _read_dynamic_bytes(data, exec_offset, 1)
    updated_recipient = _word_addr(data, exec_word)
    updated_output_amount = _word_uint(data, exec_word + 2)
    fill_type_num = _word_uint(data, exec_word + 3)
    _require(fill_type_num in _ACROSS_FILL_TYPES, f"unknown Across FillType: {fill_type_num}")

    effective_recipient = updated_recipient if updated_recipient != ZERO_ADDRESS else recipient
    effective_output = updated_output_amount if updated_output_amount > 0 else output_amount
    _require(effective_output > 0, "invalid Across V3 fill output amount")

    corr_key = f"{origin_chain_id}:{chain_id}:{deposit_id}"
    mapped_src = origin_chain_id if origin_chain_id in SUPPORTED_CHAIN_IDS else None

    leg_meta: dict[str, Any] = {
        "depositId": str(deposit_id),
        "originChainId": origin_chain_id,
        "destinationChainId": chain_id,
        "repaymentChainId": repayment_chain_id,
        "relayer": relayer,
        "depositor": depositor,
        "inputToken": input_token,
        "outputToken": output_token,
        "inputAmount": str(input_amount),
        "quotedOutputAmount": str(output_amount),
        "effectiveOutputAmount": str(effective_output),
        "fillType": _ACROSS_FILL_TYPES[fill_type_num],
        "fillDeadline": fill_deadline,
        "exclusivityDeadline": exclusivity_deadline,
        "exclusiveRelayer": exclusive_relayer,
    }
    if topic == TOPIC_ACROSS_FILLED:
        leg_meta.update(messageHash="0x" + _word(data, 10), updatedMessageHash="0x" + _word(data, 12))
    else:
        leg_meta.update(messageBytes=len(message), updatedMessageBytes=len(updated_message),
                        messageSha256=sha256_hex(updated_message or message))
    if "txIndex" in meta:
        leg_meta["txIndex"] = meta["txIndex"]
    if "blockHash" in meta:
        leg_meta["blockHash"] = meta["blockHash"]

    return CrossChainLeg(
        protocol=PROTOCOL_ACROSS,
        direction="destination",
        chain_id=chain_id,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset=output_token,
        sender=relayer,
        recipient=effective_recipient,
        raw_amount=str(effective_output),
        correlation_key=corr_key,
        source_chain_id=mapped_src,
        dest_chain_id=chain_id,
        dest_chain_name=NETWORKS[chain_id].name,
        dest_asset=output_token,
        expected_amount=str(effective_output),
        metadata=leg_meta,
    )


def extract_thorchain_deposit(
    log: Mapping[str, Any],
    chain_id: int,
    *,
    sender: str | None = None,
) -> CrossChainLeg:
    """Extract a THORChain router `Deposit` log with safe structured memo parsing.

    Unlike `bridge_reads.deposit_log` (which strips the memo to `memoBytes`),
    this parses `SWAP`/`=` routing fields or `OUT:<tx>` correlation memos while
    strictly rejecting malformed or control-character memos.
    """
    meta = _log_meta(log, chain_id)
    topics = log.get("topics") or []
    _require(
        len(topics) == 3 and _hex_hash(topics[0], "topic0") == TOPIC_THORCHAIN_DEPOSIT,
        "not a THORChain Deposit log",
    )
    vault = _topic_address(topics[1], "vault")
    asset_addr = _topic_address(topics[2], "asset")
    data = _data_bytes(log.get("data", ""))
    _require(len(data) >= 192, "malformed THORChain Deposit data")
    amount = _word_uint(data, 0)
    _require(amount > 0, "zero THORChain deposit amount")
    memo_bytes = _read_dynamic_bytes(data, 0, 1)
    try:
        memo_text = memo_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("THORChain memo is not valid UTF-8") from exc
    parsed = parse_thorchain_memo(memo_text)

    native = NETWORKS[chain_id].native
    asset_norm = native if asset_addr == ZERO_ADDRESS else asset_addr
    sender_norm = _address(sender, "sender") if sender else vault

    leg_meta: dict[str, Any] = {
        "vault": vault,
        "memoBytes": len(memo_bytes),
        "memo": parsed.to_dict(),
    }
    if "txIndex" in meta:
        leg_meta["txIndex"] = meta["txIndex"]
    if "blockHash" in meta:
        leg_meta["blockHash"] = meta["blockHash"]

    if parsed.action == "OUT":
        assert parsed.outbound_tx is not None
        return CrossChainLeg(
            protocol=PROTOCOL_THORCHAIN,
            direction="destination",
            chain_id=chain_id,
            tx=meta["tx"],
            block=meta["block"],
            log_index=meta["logIndex"],
            contract=meta["contract"],
            asset=asset_norm,
            sender=vault,
            recipient=sender_norm,
            raw_amount=str(amount),
            correlation_key=parsed.outbound_tx,
            source_chain_id=None,
            dest_chain_id=chain_id,
            dest_chain_name=NETWORKS[chain_id].name,
            dest_asset=asset_norm,
            expected_amount=str(amount),
            metadata=leg_meta,
        )

    assert parsed.dest_address is not None and parsed.dest_chain is not None
    return CrossChainLeg(
        protocol=PROTOCOL_THORCHAIN,
        direction="source",
        chain_id=chain_id,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset=asset_norm,
        sender=sender_norm,
        recipient=parsed.dest_address,
        raw_amount=str(amount),
        correlation_key=meta["tx"],
        source_chain_id=chain_id,
        dest_chain_id=parsed.dest_chain_id,
        dest_chain_name=parsed.dest_chain,
        dest_asset=parsed.dest_asset,
        expected_amount=parsed.limit_raw if parsed.limit_raw and int(parsed.limit_raw) > 0 else None,
        metadata=leg_meta,
    )


def extract_leg_from_log(log: Mapping[str, Any], chain_id: int, **kwargs: Any) -> CrossChainLeg | None:
    """Dispatch a raw EVM log dict to the matching bridge extractor, or return None."""
    topics = log.get("topics") or []
    if not topics or not isinstance(topics[0], str):
        return None
    topic0 = topics[0].lower()
    if topic0 == TOPIC_OFT_SENT:
        return extract_oft_sent(log, chain_id, **kwargs)
    if topic0 == TOPIC_OFT_RECEIVED:
        return extract_oft_received(log, chain_id, **kwargs)
    if topic0 == TOPIC_CCTP_DEPOSIT_FOR_BURN:
        return extract_cctp_burn(log, chain_id, **kwargs)
    if topic0 == TOPIC_CCTP_MESSAGE_RECEIVED:
        return extract_cctp_received(log, chain_id, **kwargs)
    if topic0 in ACROSS_DEPOSIT_TOPICS:
        return extract_across_v3_deposit(log, chain_id)
    if topic0 in ACROSS_FILL_TOPICS:
        return extract_across_v3_fill(log, chain_id)
    if topic0 == TOPIC_THORCHAIN_DEPOSIT:
        return extract_thorchain_deposit(log, chain_id, **kwargs)
    return None


# ---------------------------------------------------------------------------
# Multi-Chain Correlation & Anti-Double-Counting Accounting
# ---------------------------------------------------------------------------

def _same_comparable_unit(src: CrossChainLeg, dst: CrossChainLeg) -> bool:
    """Return True when source and destination raw amounts share exact units."""
    if src.protocol == PROTOCOL_THORCHAIN:
        return False  # Cross-chain swaps convert assets/decimals.
    if src.protocol in (PROTOCOL_OFT, PROTOCOL_CCTP):
        return src.asset == dst.asset
    if src.protocol == PROTOCOL_ACROSS:
        return src.asset == dst.asset and (
            src.dest_asset is None or src.dest_asset == dst.asset
        )
    return src.asset == dst.asset


def _verify_pair(src: CrossChainLeg, dst: CrossChainLeg) -> str | None:
    """Validate protocol-specific invariants between a matched source/destination pair.

    Returns None when valid, otherwise a short mismatch diagnostic string.
    """
    if src.protocol != dst.protocol:
        return "protocol mismatch"
    if src.dest_chain_id is not None and dst.chain_id != src.dest_chain_id:
        return "destination chain mismatch"
    if dst.source_chain_id is not None and dst.source_chain_id != src.chain_id:
        return "source chain mismatch"

    if src.protocol == PROTOCOL_OFT:
        if src.recipient != ZERO_ADDRESS and dst.recipient != src.recipient:
            return "recipient mismatch"
        if int(dst.raw_amount) > int(src.raw_amount):
            return "destination amount exceeds source"
        if src.expected_amount is not None and int(dst.raw_amount) < int(src.expected_amount):
            return "destination amount below quoted amountReceivedLD"
    elif src.protocol == PROTOCOL_CCTP:
        if dst.recipient != src.recipient:
            return "mint recipient mismatch"
        if int(dst.raw_amount) != int(src.raw_amount):
            return "CCTP burn/mint amount mismatch"
    elif src.protocol == PROTOCOL_ACROSS:
        if src.metadata.get("outputToken") not in (None, ZERO_ADDRESS):
            if dst.asset != src.metadata["outputToken"]:
                return "output token mismatch"
        if dst.recipient != src.recipient:
            # Speed-ups can legitimately update recipient via RequestedSpeedUpV3Deposit,
            # so record as mismatch unless caller explicitly reconciled speed-up.
            return "recipient mismatch"
        if src.expected_amount is not None and int(dst.raw_amount) < int(src.expected_amount):
            return "fill amount below deposited outputAmount"
        if _same_comparable_unit(src, dst) and int(dst.raw_amount) > int(src.raw_amount):
            return "destination amount exceeds source"
    elif src.protocol == PROTOCOL_THORCHAIN:
        if dst.recipient != src.recipient and src.metadata.get("memo", {}).get("destChainId") is not None:
            # For THORChain we accept vault->recipient if caller populated recipient,
            # otherwise flag only explicit mismatch when dest address was supplied.
            if dst.recipient != dst.metadata.get("vault"):
                return "THORChain outbound recipient mismatch"
        if src.expected_amount is not None and src.dest_asset == dst.asset:
            if int(dst.raw_amount) < int(src.expected_amount):
                return "THORChain outbound below memo limit"

    return None


@dataclass(frozen=True)
class CorrelatedHop:
    """Linked source-to-destination cross-chain hop with explicit status."""

    status: str  # "matched" | "pending" | "unmatched" | "ambiguous"
    protocol: str
    correlation_key: str
    source: CrossChainLeg
    destination: CrossChainLeg | None = None
    candidates: tuple[CrossChainLeg, ...] = ()
    reason: str = ""
    source_raw: str = "0"
    destination_raw: str | None = None
    fee_delta_raw: str | None = None
    principal_transferred: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "protocol": self.protocol,
            "correlationKey": self.correlation_key,
            "source": self.source.to_dict(),
            "destination": self.destination.to_dict() if self.destination is not None else None,
            "candidates": [c.to_dict() for c in self.candidates],
            "reason": self.reason,
            "sourceRaw": self.source_raw,
            "destinationRaw": self.destination_raw,
            "feeDeltaRaw": self.fee_delta_raw,
            "principalTransferred": self.principal_transferred,
        }


@dataclass(frozen=True)
class CorrelationResult:
    """Deterministic multi-chain correlation output with anti-double-counting totals."""

    version: str
    hops: tuple[CorrelatedHop, ...]
    unmatched_destinations: tuple[CrossChainLeg, ...]
    counts: dict[str, int]
    accounting: dict[str, Any]

    def _payload_without_digest(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "hops": [h.to_dict() for h in self.hops],
            "unmatchedDestinations": [d.to_dict() for d in self.unmatched_destinations],
            "counts": self.counts,
            "accounting": self.accounting,
        }

    @property
    def result_sha256(self) -> str:
        return sha256_hex(self._payload_without_digest())

    def to_dict(self) -> dict[str, Any]:
        out = self._payload_without_digest()
        out["resultSha256"] = self.result_sha256
        return out


def correlate_legs(
    source_legs: Sequence[CrossChainLeg],
    dest_events: Sequence[CrossChainLeg],
    *,
    pending_chains: Iterable[int] | None = None,
) -> CorrelationResult:
    """Correlate source bridge legs with destination events deterministically.

    Anti-double-counting invariant:
    - Each matched source leg is retired from `activeSourceRawByChainAsset` and
      its funds appear in `matchedDestinationRawByChainAsset` instead.
    - When source and destination share exact token units, any positive
      `source_raw - destination_raw` difference is accounted separately under
      `bridgeFeeRawByAsset` so `active + matched_dest + fees == source_total`.
    - Destination events without a matching source leg are surfaced in
      `unmatched_destinations` (critical for catching forged inbound mints).
    """
    _require(all(leg.direction == "source" for leg in source_legs), "source_legs must have direction='source'")
    _require(all(leg.direction == "destination" for leg in dest_events), "dest_events must have direction='destination'")

    # Reject duplicate leg_ids within either input list so accounting stays exact.
    src_ids = [s.leg_id for s in source_legs]
    dst_ids = [d.leg_id for d in dest_events]
    _require(len(src_ids) == len(set(src_ids)), "duplicate source leg_id")
    _require(len(dst_ids) == len(set(dst_ids)), "duplicate destination leg_id")

    pending_set = set(pending_chains) if pending_chains is not None else None
    dest_chains_seen = {d.chain_id for d in dest_events}

    dest_by_key: dict[tuple[str, str], list[CrossChainLeg]] = defaultdict(list)
    for dst in sorted(dest_events, key=lambda x: (x.chain_id, x.block, x.log_index, x.tx)):
        dest_by_key[(dst.protocol, dst.correlation_key)].append(dst)

    src_key_counts = Counter((s.protocol, s.correlation_key) for s in source_legs)

    hops: list[CorrelatedHop] = []
    consumed_dst_ids: set[str] = set()

    source_total: Counter[str] = Counter()
    retired_source: Counter[str] = Counter()
    active_source: Counter[str] = Counter()
    matched_dest: Counter[str] = Counter()
    bridge_fees: Counter[str] = Counter()
    unmatched_dest_totals: Counter[str] = Counter()
    tracked_principal: Counter[str] = Counter()
    cross_asset_matched: list[dict[str, str]] = []
    status_counts: Counter[str] = Counter()

    for src in sorted(source_legs, key=lambda x: (x.chain_id, x.block, x.log_index, x.tx)):
        src_key = f"{src.chain_id}:{src.asset}"
        src_amt = int(src.raw_amount)
        source_total[src_key] += src_amt

        pair_key = (src.protocol, src.correlation_key)
        matches = dest_by_key.get(pair_key, [])

        if src_key_counts[pair_key] > 1:
            hop = CorrelatedHop(
                status="ambiguous",
                protocol=src.protocol,
                correlation_key=src.correlation_key,
                source=src,
                candidates=tuple(matches),
                reason="duplicate source correlation key",
                source_raw=src.raw_amount,
            )
            active_source[src_key] += src_amt
            tracked_principal[src.asset] += src_amt
        elif len(matches) > 1:
            hop = CorrelatedHop(
                status="ambiguous",
                protocol=src.protocol,
                correlation_key=src.correlation_key,
                source=src,
                candidates=tuple(matches),
                reason="multiple destination events match correlation key",
                source_raw=src.raw_amount,
            )
            active_source[src_key] += src_amt
            tracked_principal[src.asset] += src_amt
        elif len(matches) == 1:
            dst = matches[0]
            mismatch = _verify_pair(src, dst)
            if mismatch is not None:
                hop = CorrelatedHop(
                    status="unmatched",
                    protocol=src.protocol,
                    correlation_key=src.correlation_key,
                    source=src,
                    candidates=(dst,),
                    reason=mismatch,
                    source_raw=src.raw_amount,
                )
                active_source[src_key] += src_amt
                tracked_principal[src.asset] += src_amt
            else:
                consumed_dst_ids.add(dst.leg_id)
                dst_amt = int(dst.raw_amount)
                dst_key = f"{dst.chain_id}:{dst.asset}"
                same_unit = _same_comparable_unit(src, dst)
                fee_delta: str | None = None
                if same_unit:
                    delta = src_amt - dst_amt
                    fee_delta = str(delta)
                    bridge_fees[src.asset] += delta
                    tracked_principal[dst.asset] += dst_amt
                else:
                    cross_asset_matched.append(
                        {
                            "correlationKey": src.correlation_key,
                            "sourceAsset": src.asset,
                            "sourceRaw": src.raw_amount,
                            "destAsset": dst.asset,
                            "destRaw": dst.raw_amount,
                        }
                    )
                    tracked_principal[dst.asset] += dst_amt
                retired_source[src_key] += src_amt
                matched_dest[dst_key] += dst_amt
                hop = CorrelatedHop(
                    status="matched",
                    protocol=src.protocol,
                    correlation_key=src.correlation_key,
                    source=src,
                    destination=dst,
                    reason="matched",
                    source_raw=src.raw_amount,
                    destination_raw=dst.raw_amount,
                    fee_delta_raw=fee_delta,
                    principal_transferred=True,
                )
        else:
            is_pending = (
                src.dest_chain_id is None
                or (pending_set is not None and src.dest_chain_id in pending_set)
                or (pending_set is None and src.dest_chain_id not in dest_chains_seen)
            )
            status = "pending" if is_pending else "unmatched"
            reason = (
                "destination chain pending or not yet scanned"
                if is_pending
                else "no matching destination event found"
            )
            hop = CorrelatedHop(
                status=status,
                protocol=src.protocol,
                correlation_key=src.correlation_key,
                source=src,
                reason=reason,
                source_raw=src.raw_amount,
            )
            active_source[src_key] += src_amt
            tracked_principal[src.asset] += src_amt

        status_counts[hop.status] += 1
        hops.append(hop)

    unmatched_dests = tuple(
        d
        for d in sorted(dest_events, key=lambda x: (x.chain_id, x.block, x.log_index, x.tx))
        if d.leg_id not in consumed_dst_ids
    )
    for d in unmatched_dests:
        unmatched_dest_totals[f"{d.chain_id}:{d.asset}"] += int(d.raw_amount)

    def _fmt(counter: Counter[str]) -> dict[str, str]:
        return {k: str(v) for k, v in sorted(counter.items())}

    accounting: dict[str, Any] = {
        "doubleCountPrevented": True,
        "sourceTotalRawByChainAsset": _fmt(source_total),
        "matchedRetiredSourceRawByChainAsset": _fmt(retired_source),
        "activeSourceRawByChainAsset": _fmt(active_source),
        "matchedDestinationRawByChainAsset": _fmt(matched_dest),
        "bridgeFeeRawByAsset": _fmt(bridge_fees),
        "trackedPrincipalByAsset": _fmt(tracked_principal),
        "unmatchedDestinationRawByChainAsset": _fmt(unmatched_dest_totals),
        "crossAssetConversions": cross_asset_matched,
    }
    counts = {
        "matched": status_counts["matched"],
        "pending": status_counts["pending"],
        "unmatched": status_counts["unmatched"],
        "ambiguous": status_counts["ambiguous"],
        "unmatchedDestinations": len(unmatched_dests),
    }

    return CorrelationResult(
        version=VERSION,
        hops=tuple(hops),
        unmatched_destinations=unmatched_dests,
        counts=counts,
        accounting=accounting,
    )
