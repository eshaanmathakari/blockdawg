"""EVM blockchain ingestor supporting all 5 tracer NETWORKS chains with fail-loud errors."""

from __future__ import annotations

import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .base import Ingestor


class IngestionError(RuntimeError):
    """Explicit failure raised when ingestion cannot complete reliably."""

    def __init__(self, message: str, *, code: str = "ingestion_error", chain_id: Optional[int] = None):
        super().__init__(message)
        self.code = code
        self.chain_id = chain_id


# Mirrors tracer/networks.py NETWORKS (all 5 EVM chains).
EVM_CHAIN_CONFIG: Dict[int, Dict[str, Any]] = {
    1: {
        "name": "Ethereum",
        "native": "ETH",
        "alchemy_host": "eth-mainnet.g.alchemy.com",
        "explorer_api": "https://api.etherscan.io/v2/api",
        "public_rpc": "https://ethereum-rpc.publicnode.com",
    },
    56: {
        "name": "BNB Chain",
        "native": "BNB",
        "alchemy_host": "bnb-mainnet.g.alchemy.com",
        "explorer_api": "https://api.bscscan.com/api",
        "public_rpc": "https://bsc-rpc.publicnode.com",
    },
    42161: {
        "name": "Arbitrum",
        "native": "ETH",
        "alchemy_host": "arb-mainnet.g.alchemy.com",
        "explorer_api": "https://api.arbiscan.io/api",
        "public_rpc": "https://arbitrum-one-rpc.publicnode.com",
    },
    8453: {
        "name": "Base",
        "native": "ETH",
        "alchemy_host": "base-mainnet.g.alchemy.com",
        "explorer_api": "https://api.basescan.org/api",
        "public_rpc": "https://base-rpc.publicnode.com",
    },
    137: {
        "name": "Polygon",
        "native": "POL",
        "alchemy_host": "polygon-mainnet.g.alchemy.com",
        "explorer_api": "https://api.polygonscan.com/api",
        "public_rpc": "https://polygon-bor-rpc.publicnode.com",
    },
}

_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504, 529})


def _get_requests():
    try:
        import requests  # type: ignore
    except ImportError as exc:
        raise IngestionError("requests package is required for live EVM ingestion", code="missing_dependency") from exc
    return requests


def _get_db():
    try:
        from graph_db import db  # type: ignore
    except ImportError as exc:
        raise IngestionError("graph_db is required to persist EVM transactions", code="missing_dependency") from exc
    return db


def format_units(raw_value: int | str, decimals: int = 18) -> str:
    """Format an exact integer base-unit value into a decimal string without floats."""
    raw_int = int(raw_value)
    sign = "-" if raw_int < 0 else ""
    digits = str(abs(raw_int))
    if decimals <= 0:
        return f"{sign}{digits}"
    padded = digits.zfill(decimals + 1)
    whole, frac = padded[:-decimals], padded[-decimals:].rstrip("0")
    return f"{sign}{whole}.{frac}" if frac else f"{sign}{whole}"


def _hex_to_int_str(value: Any) -> str:
    if value is None:
        return "0"
    if isinstance(value, bool):
        raise IngestionError(f"Boolean is not a valid integer amount: {value!r}", code="invalid_amount")
    if isinstance(value, int):
        return str(value)
    text = str(value).strip()
    if not text:
        return "0"
    if text.startswith(("0x", "0X")):
        return str(int(text, 16))
    return str(int(text))


class EVMIngestor(Ingestor):
    """Ingestor for the 5 supported EVM chains (Ethereum, BNB, Arbitrum, Base, Polygon)."""

    def __init__(
        self,
        *,
        chain_id: Optional[int] = None,
        alchemy_api_key: Optional[str] = None,
        etherscan_api_key: Optional[str] = None,
        http_post: Optional[Callable[..., Any]] = None,
        http_get: Optional[Callable[..., Any]] = None,
        db_client: Any = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_retries: int = 2,
    ):
        self.api_key = alchemy_api_key if alchemy_api_key is not None else os.getenv("ALCHEMY_API_KEY")
        self.etherscan_key = etherscan_api_key if etherscan_api_key is not None else os.getenv("ETHERSCAN_API_KEY")
        self._http_post = http_post
        self._http_get = http_get
        self._db_client = db_client
        self._sleep = sleep_fn
        self.max_retries = max(0, max_retries)
        self._code_cache: Dict[Tuple[int, str], bool] = {}

        if chain_id is None:
            env_chain = os.getenv("CHAIN_ID", "1")
            try:
                chain_id = int(env_chain)
            except ValueError as exc:
                raise IngestionError(f"Invalid CHAIN_ID={env_chain!r}", code="invalid_chain") from exc
        if chain_id not in EVM_CHAIN_CONFIG:
            supported = sorted(EVM_CHAIN_CONFIG)
            raise IngestionError(
                f"Unsupported EVM chain_id={chain_id}; supported chains: {supported}",
                code="unsupported_chain",
                chain_id=chain_id,
            )
        self.chain_id: int = chain_id
        self.chains: List[Dict[str, Any]] = [
            {
                "id": cid,
                "name": cfg["name"],
                "native": cfg["native"],
                "url": f"https://{cfg['alchemy_host']}/v2/{self.api_key}" if self.api_key else None,
                "explorer_api": cfg["explorer_api"],
                "public_rpc": cfg["public_rpc"],
            }
            for cid, cfg in EVM_CHAIN_CONFIG.items()
        ]
        selected = self.get_chain_config(self.chain_id)
        self.base_url: Optional[str] = selected["url"] or selected["public_rpc"]

    def get_chain_config(self, chain_id: Optional[int] = None) -> Dict[str, Any]:
        cid = self.chain_id if chain_id is None else chain_id
        for chain in self.chains:
            if chain["id"] == cid:
                return chain
        raise IngestionError(
            f"Unsupported EVM chain_id={cid}; supported chains: {sorted(EVM_CHAIN_CONFIG)}",
            code="unsupported_chain",
            chain_id=cid,
        )

    def validate_address(self, address: str) -> bool:
        """Validate EVM address format (0x followed by 40 hex chars)."""
        return bool(isinstance(address, str) and _ADDRESS_RE.match(address))

    def get_chain_name(self) -> str:
        return EVM_CHAIN_CONFIG[self.chain_id]["name"]

    def _require_configured_provider(self, chain_id: Optional[int] = None) -> None:
        if not self.api_key and not self.etherscan_key:
            raise IngestionError(
                "No EVM provider API key configured (set ALCHEMY_API_KEY or ETHERSCAN_API_KEY)",
                code="missing_api_key",
                chain_id=self.chain_id if chain_id is None else chain_id,
            )

    def _post_json(self, url: str, payload: Dict[str, Any], *, timeout: int = 30, chain_id: Optional[int] = None) -> Dict[str, Any]:
        post_fn = self._http_post or _get_requests().post
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                response = post_fn(url, json=payload, timeout=timeout)
                status = getattr(response, "status_code", 200)
                if status in _RETRYABLE_STATUS and attempt < self.max_retries:
                    self._sleep(0.25 * (2**attempt))
                    continue
                if status >= 400:
                    raise IngestionError(
                        f"EVM RPC HTTP {status} from {url}",
                        code=f"http_{status}",
                        chain_id=chain_id,
                    )
                return response.json()
            except IngestionError:
                raise
            except Exception as exc:
                last_err = exc
                if attempt < self.max_retries:
                    self._sleep(0.25 * (2**attempt))
                    continue
        raise IngestionError(f"EVM RPC request failed for {url}: {last_err}", code="rpc_error", chain_id=chain_id) from last_err

    def _get_json(self, url: str, params: Dict[str, Any], *, timeout: int = 30, chain_id: Optional[int] = None) -> Dict[str, Any]:
        get_fn = self._http_get or _get_requests().get
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                response = get_fn(url, params=params, timeout=timeout)
                status = getattr(response, "status_code", 200)
                if status in _RETRYABLE_STATUS and attempt < self.max_retries:
                    self._sleep(0.25 * (2**attempt))
                    continue
                if status >= 400:
                    raise IngestionError(
                        f"EVM explorer HTTP {status} from {url}",
                        code=f"http_{status}",
                        chain_id=chain_id,
                    )
                return response.json()
            except IngestionError:
                raise
            except Exception as exc:
                last_err = exc
                if attempt < self.max_retries:
                    self._sleep(0.25 * (2**attempt))
                    continue
        raise IngestionError(
            f"EVM explorer request failed for {url}: {last_err}",
            code="explorer_error",
            chain_id=chain_id,
        ) from last_err

    def is_contract_address(
        self,
        address: str,
        chain_url: Optional[str] = None,
        *,
        chain_id: Optional[int] = None,
    ) -> bool:
        """Check whether *address* has deployed bytecode, cached per (chain_id, address)."""
        cid = self.chain_id if chain_id is None else chain_id
        cache_key = (cid, address.lower())
        if cache_key in self._code_cache:
            return self._code_cache[cache_key]

        url = chain_url or self.base_url
        if not url:
            raise IngestionError("No RPC URL configured for eth_getCode", code="missing_rpc_url", chain_id=cid)

        payload = {
            "id": 1,
            "jsonrpc": "2.0",
            "method": "eth_getCode",
            "params": [address, "latest"],
        }
        data = self._post_json(url, payload, timeout=10, chain_id=cid)
        if "error" in data:
            raise IngestionError(
                f"eth_getCode error for {address}: {data['error']}",
                code="rpc_error",
                chain_id=cid,
            )
        code = data.get("result", "0x")
        is_contract = bool(code and code not in ("0x", "0x0"))
        self._code_cache[cache_key] = is_contract
        return is_contract

    def _selected_chains(self, chain_ids: Optional[List[int]] = None) -> List[Dict[str, Any]]:
        if chain_ids is None:
            return [self.get_chain_config(self.chain_id)]
        return [self.get_chain_config(cid) for cid in chain_ids]

    def fetch_transactions_metadata(
        self,
        address: str,
        limit: int = 100,
        include_incoming: bool = False,
        *,
        chain_ids: Optional[List[int]] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch transaction metadata across configured EVM chains without mock fallbacks."""
        if not self.validate_address(address):
            raise IngestionError(f"Invalid EVM address: {address!r}", code="invalid_address", chain_id=self.chain_id)
        self._require_configured_provider()

        transactions: List[Dict[str, Any]] = []
        errors: List[str] = []
        target_chains = self._selected_chains(chain_ids)

        for chain in target_chains:
            cid = chain["id"]
            if self.api_key and chain["url"]:
                try:
                    transactions.extend(
                        self._fetch_metadata_from_alchemy(
                            address, limit, chain["url"], chain["name"], cid, incoming=False
                        )
                    )
                    if include_incoming:
                        transactions.extend(
                            self._fetch_metadata_from_alchemy(
                                address, limit, chain["url"], chain["name"], cid, incoming=True
                            )
                        )
                    continue
                except IngestionError as exc:
                    errors.append(f"{chain['name']} alchemy: {exc}")

            if self.etherscan_key:
                try:
                    transactions.extend(
                        self._fetch_metadata_from_etherscan(address, limit, cid, incoming=False)
                    )
                    if include_incoming:
                        transactions.extend(
                            self._fetch_metadata_from_etherscan(address, limit, cid, incoming=True)
                        )
                except IngestionError as exc:
                    errors.append(f"{chain['name']} explorer: {exc}")

        if not transactions and errors:
            raise IngestionError(
                "All EVM providers failed: " + "; ".join(errors),
                code="all_providers_failed",
                chain_id=self.chain_id,
            )

        seen_keys = set()
        unique_txs: List[Dict[str, Any]] = []
        for tx in sorted(transactions, key=lambda x: str(x.get("timestamp", "")), reverse=True):
            dedup_key = (tx.get("chainId"), tx.get("hash"), tx.get("asset"), tx.get("direction"))
            if tx.get("hash") and dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                unique_txs.append(tx)
        return unique_txs[:limit]

    def fetch_incoming_transactions_metadata(
        self,
        address: str,
        limit: int = 100,
        *,
        chain_ids: Optional[List[int]] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch incoming transactions where *address* is the recipient."""
        txs = self.fetch_transactions_metadata(address, limit=limit, include_incoming=True, chain_ids=chain_ids)
        return [tx for tx in txs if tx.get("direction") == "incoming"][:limit]

    def _fetch_metadata_from_alchemy(
        self,
        address: str,
        limit: int,
        base_url: str,
        chain_name: str,
        chain_id: int,
        *,
        incoming: bool = False,
    ) -> List[Dict[str, Any]]:
        params: Dict[str, Any] = {
            "fromBlock": "0x0",
            "toBlock": "latest",
            "category": ["external", "internal", "erc20"],
            "withMetadata": True,
            "excludeZeroValue": True,
            "maxCount": hex(limit),
        }
        if incoming:
            params["toAddress"] = address
        else:
            params["fromAddress"] = address

        payload = {
            "id": 1,
            "jsonrpc": "2.0",
            "method": "alchemy_getAssetTransfers",
            "params": [params],
        }
        data = self._post_json(base_url, payload, timeout=30, chain_id=chain_id)
        if "error" in data:
            raise IngestionError(
                f"Alchemy error on {chain_name}: {data['error']}",
                code="rpc_error",
                chain_id=chain_id,
            )

        transfers = data.get("result", {}).get("transfers", [])
        native_symbol = EVM_CHAIN_CONFIG[chain_id]["native"]
        transactions: List[Dict[str, Any]] = []
        for tx in transfers:
            tx_hash = tx.get("hash", "")
            from_addr = tx.get("from", "")
            to_addr = tx.get("to", "")
            if not (tx_hash and from_addr and to_addr):
                continue

            raw_contract = tx.get("rawContract") or {}
            decimals_raw = raw_contract.get("decimal")
            decimals = int(decimals_raw, 16) if isinstance(decimals_raw, str) and decimals_raw.startswith("0x") else int(decimals_raw or 18)
            raw_value = _hex_to_int_str(raw_contract.get("value")) if raw_contract.get("value") is not None else str(tx.get("value", "0"))
            display_value = format_units(raw_value, decimals) if raw_value.isdigit() else str(tx.get("value", "0"))
            asset = tx.get("asset") or raw_contract.get("address") or native_symbol
            metadata = tx.get("metadata") or {}
            is_contract = self.is_contract_address(to_addr, base_url, chain_id=chain_id)

            transactions.append(
                {
                    "hash": tx_hash,
                    "from": from_addr,
                    "to": to_addr,
                    "value": display_value,
                    "raw_value": raw_value,
                    "decimals": decimals,
                    "asset": asset,
                    "timestamp": metadata.get("blockTimestamp", ""),
                    "blockNumber": tx.get("blockNum") or metadata.get("blockNum", ""),
                    "chain": chain_name,
                    "chainId": chain_id,
                    "is_contract": is_contract,
                    "direction": "incoming" if incoming else "outgoing",
                }
            )
        return transactions

    def _fetch_metadata_from_etherscan(
        self,
        address: str,
        limit: int,
        chain_id: int,
        *,
        incoming: bool = False,
    ) -> List[Dict[str, Any]]:
        cfg = EVM_CHAIN_CONFIG[chain_id]
        action = "txlistinternal" if incoming else "txlist"
        params: Dict[str, Any] = {
            "module": "account",
            "action": action,
            "address": address,
            "startblock": 0,
            "endblock": 99999999,
            "page": 1,
            "offset": limit,
            "sort": "desc",
            "apikey": self.etherscan_key,
        }
        if chain_id == 1:
            params["chainid"] = chain_id

        data = self._get_json(cfg["explorer_api"], params, timeout=30, chain_id=chain_id)
        if data.get("status") != "1":
            msg = str(data.get("message", "Unknown error"))
            if "no transactions found" in msg.lower():
                return []
            raise IngestionError(
                f"Explorer error on {cfg['name']}: {msg}",
                code="explorer_error",
                chain_id=chain_id,
            )

        transactions: List[Dict[str, Any]] = []
        for tx in data.get("result", []):
            tx_hash = tx.get("hash", "")
            from_addr = tx.get("from", "")
            to_addr = tx.get("to", "")
            if not (tx_hash and from_addr and to_addr):
                continue
            raw_wei = _hex_to_int_str(tx.get("value", "0"))
            display_val = format_units(raw_wei, 18)
            transactions.append(
                {
                    "hash": tx_hash,
                    "from": from_addr,
                    "to": to_addr,
                    "value": display_val,
                    "raw_value": raw_wei,
                    "decimals": 18,
                    "asset": cfg["native"],
                    "timestamp": str(tx.get("timeStamp", "")),
                    "blockNumber": str(tx.get("blockNumber", "")),
                    "chain": cfg["name"],
                    "chainId": chain_id,
                    "is_contract": bool(tx.get("input", "0x") not in ("", "0x")),
                    "direction": "incoming" if incoming else "outgoing",
                }
            )
        return transactions

    def fetch_transactions(self, address: str, limit: int = 20) -> int:
        """Fetch transactions for *address* and store them in Neo4j. Never returns mock data."""
        txs = self.fetch_transactions_metadata(address, limit=limit, include_incoming=False)
        db = self._db_client or _get_db()
        added = 0
        for tx in txs:
            ok = db.add_transaction(
                tx["hash"],
                tx["from"],
                tx["to"],
                f"{tx['value']} {tx['asset']}",
                tx["timestamp"],
                is_contract=tx["is_contract"],
                direction=tx["direction"],
            )
            if ok is not False:
                added += 1
        return added
