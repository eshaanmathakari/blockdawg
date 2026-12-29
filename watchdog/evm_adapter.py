"""Pure-stdlib EVM JSON-RPC client and chain deployment adapter with explicit coverage tracking."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import json
import os
import re
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .models import (
    CoverageGap,
    CoverageReport,
    DeploymentEvent,
    build_coverage_report,
    make_coverage_gap,
)

CHAIN_CONFIGS: dict[str, dict[str, Any]] = {
    "ethereum": {
        "chain_id": 1,
        "rpcs": (
            "https://eth.drpc.org",
            "https://ethereum-rpc.publicnode.com",
        ),
        "alchemy_subdomain": "eth-mainnet",
    },
    "base": {
        "chain_id": 8453,
        "rpcs": (
            "https://base.drpc.org",
            "https://base-rpc.publicnode.com",
        ),
        "alchemy_subdomain": "base-mainnet",
    },
    "arbitrum": {
        "chain_id": 42161,
        "rpcs": (
            "https://arbitrum.drpc.org",
            "https://arbitrum-one-rpc.publicnode.com",
        ),
        "alchemy_subdomain": "arb-mainnet",
    },
    "optimism": {
        "chain_id": 10,
        "rpcs": (
            "https://optimism.drpc.org",
            "https://optimism-rpc.publicnode.com",
        ),
        "alchemy_subdomain": "opt-mainnet",
    },
    "polygon": {
        "chain_id": 137,
        "rpcs": (
            "https://polygon.drpc.org",
            "https://polygon-bor-rpc.publicnode.com",
        ),
        "alchemy_subdomain": "polygon-mainnet",
    },
    "bsc": {
        "chain_id": 56,
        "rpcs": (
            "https://bsc.drpc.org",
            "https://bsc-rpc.publicnode.com",
        ),
        "alchemy_subdomain": None,
    },
}

_API_KEY_PATH_RE = re.compile(r"(/v2/)[^/?#]+")
_USER_AGENT = "blockdawg-watchdog/2"


class EvmRpcError(RuntimeError):
    """Raised when an EVM JSON-RPC call fails."""


def redact_url(url: str) -> str:
    """Redact credentials, API keys, and query tokens from an RPC URL."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return "<redacted>"
    netloc = parsed.hostname or ""
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    if parsed.username or parsed.password:
        netloc = f"<redacted>@{netloc}"
    path = _API_KEY_PATH_RE.sub(r"\1<redacted>", parsed.path)
    query = "<redacted>" if parsed.query else ""
    return urllib.parse.urlunsplit((parsed.scheme, netloc, path, query, ""))


def _parse_hex_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text or text == "0x":
        return default
    return int(text, 16)


def _normalize_hex(value: Any) -> str:
    if value is None:
        return "0x"
    text = str(value).strip().lower()
    if not text or text == "0x":
        return "0x"
    if not text.startswith("0x"):
        return f"0x{text}"
    return text


def _is_creation_tx(tx: dict[str, Any]) -> bool:
    return tx.get("to") in (None, "", "0x")


def resolve_rpc_urls(
    chain: str,
    rpc_urls: Sequence[str] | None = None,
    rpc_source: str | None = None,
    environ: dict[str, str] | None = None,
) -> tuple[str, ...]:
    """Resolve ordered RPC URLs for a configured EVM chain."""
    if chain not in CHAIN_CONFIGS:
        raise ValueError(f"Unsupported chain {chain!r}; configured: {sorted(CHAIN_CONFIGS)}")
    if rpc_urls:
        return tuple(rpc_urls)
    if rpc_source == "alchemy":
        env = environ if environ is not None else os.environ
        api_key = env.get("ALCHEMY_API_KEY", "").strip()
        if not api_key:
            raise ValueError("ALCHEMY_API_KEY environment variable is required for --rpc-source alchemy")
        subdomain = CHAIN_CONFIGS[chain]["alchemy_subdomain"]
        if not subdomain:
            raise ValueError(f"Alchemy RPC is not configured for chain {chain!r}")
        return (f"https://{subdomain}.g.alchemy.com/v2/{api_key}",)
    if rpc_source not in (None, "public", "default"):
        raise ValueError(f"Unsupported rpc_source {rpc_source!r}")
    return tuple(CHAIN_CONFIGS[chain]["rpcs"])


def _default_transport(url: str, payload: bytes, timeout: float) -> bytes:
    req = urllib.request.Request(
        url=url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": _USER_AGENT,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


class EvmRpcClient:
    """Minimal JSON-RPC 2.0 client with retry/backoff and URL failover."""

    def __init__(
        self,
        rpc_urls: Sequence[str],
        *,
        timeout: float = 15.0,
        max_retries: int = 2,
        backoff_seconds: float = 0.25,
        transport: Callable[[str, bytes, float], bytes] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if not rpc_urls:
            raise ValueError("At least one RPC URL is required")
        self.rpc_urls = tuple(rpc_urls)
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self._transport = transport or _default_transport
        self._sleep = sleep_fn
        self._next_id = 1

    def _alloc_id(self) -> int:
        req_id = self._next_id
        self._next_id += 1
        return req_id

    def _post_with_failover(self, payload: bytes) -> Any:
        errors: list[str] = []
        for url in self.rpc_urls:
            safe_url = redact_url(url)
            for attempt in range(self.max_retries + 1):
                try:
                    raw = self._transport(url, payload, self.timeout)
                    return json.loads(raw.decode("utf-8"))
                except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    errors.append(f"{safe_url} (attempt {attempt + 1}): {exc}")
                    if attempt < self.max_retries and self.backoff_seconds > 0:
                        self._sleep(self.backoff_seconds * (2 ** attempt))
        raise EvmRpcError("All RPC endpoints failed: " + "; ".join(errors))

    def call(self, method: str, params: list[Any]) -> Any:
        """Issue a single JSON-RPC request and return its result."""
        req_id = self._alloc_id()
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        ).encode("utf-8")
        data = self._post_with_failover(payload)
        if not isinstance(data, dict):
            raise EvmRpcError(f"Unexpected RPC response type for {method}: {type(data).__name__}")
        if "error" in data and data["error"] is not None:
            raise EvmRpcError(f"RPC error for {method}: {data['error']}")
        return data.get("result")

    def batch_call_safe(
        self,
        requests: Sequence[tuple[str, list[Any]]],
    ) -> list[tuple[Any, str | None]]:
        """Issue a batch JSON-RPC request and return (result, error) pairs in order."""
        if not requests:
            return []
        body: list[dict[str, Any]] = []
        id_to_index: dict[int, int] = {}
        for idx, (method, params) in enumerate(requests):
            req_id = self._alloc_id()
            id_to_index[req_id] = idx
            body.append({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        payload = json.dumps(body).encode("utf-8")
        data = self._post_with_failover(payload)
        if not isinstance(data, list):
            raise EvmRpcError(f"Expected JSON-RPC batch list response, got {type(data).__name__}")
        results: list[tuple[Any, str | None]] = [(None, "missing batch response") for _ in requests]
        for item in data:
            if not isinstance(item, dict):
                continue
            item_id = item.get("id")
            if item_id not in id_to_index:
                continue
            idx = id_to_index[item_id]
            if item.get("error") is not None:
                results[idx] = (None, str(item["error"]))
            else:
                results[idx] = (item.get("result"), None)
        return results

    def batch_call(self, requests: Sequence[tuple[str, list[Any]]]) -> list[Any]:
        """Issue a batch JSON-RPC request, raising EvmRpcError if any entry errors."""
        pairs = self.batch_call_safe(requests)
        out: list[Any] = []
        for idx, (res, err) in enumerate(pairs):
            if err is not None:
                method = requests[idx][0]
                raise EvmRpcError(f"Batch RPC error for {method}[{idx}]: {err}")
            out.append(res)
        return out


class EvmChainAdapter:
    """Ingests contract deployment events from any configured EVM chain with explicit CoverageGaps."""

    def __init__(
        self,
        chain: str = "ethereum",
        *,
        rpc_urls: Sequence[str] | None = None,
        rpc_source: str | None = None,
        client: EvmRpcClient | None = None,
        include_reverted: bool = False,
        timeout: float = 15.0,
    ) -> None:
        if chain not in CHAIN_CONFIGS:
            raise ValueError(f"Unsupported chain {chain!r}; configured: {sorted(CHAIN_CONFIGS)}")
        self.chain = chain
        self.chain_id = int(CHAIN_CONFIGS[chain]["chain_id"])
        self.include_reverted = include_reverted
        self.last_errors: list[dict[str, Any]] = []
        self.last_gaps: list[CoverageGap] = []
        self.last_block_observed: bool = True
        if client is not None:
            self.client = client
        else:
            urls = resolve_rpc_urls(chain, rpc_urls=rpc_urls, rpc_source=rpc_source)
            self.client = EvmRpcClient(urls, timeout=timeout)

    def _record_error(
        self,
        stage: str,
        context: str,
        error: str,
        *,
        block_number: int | None = None,
        error_type: str = "EvmRpcError",
        tx_hash: str | None = None,
    ) -> None:
        self.last_errors.append({"stage": stage, "context": context, "error": error})
        self.last_gaps.append(
            make_coverage_gap(
                self.chain,
                block_number,
                stage,
                error_type,
                error,
                tx_hash=tx_hash,
            )
        )

    def get_latest_block(self) -> int:
        res = self.client.call("eth_blockNumber", [])
        return _parse_hex_int(res)

    def _enrich_deployments(
        self,
        block_number: int,
        block_timestamp: int,
        candidates: list[tuple[dict[str, Any], dict[str, Any]]],
    ) -> list[DeploymentEvent]:
        if not candidates:
            return []
        block_hex = hex(block_number)
        prev_block_hex = hex(max(0, block_number - 1))
        batch_reqs: list[tuple[str, list[Any]]] = []
        for tx, receipt in candidates:
            contract_addr = _normalize_hex(receipt.get("contractAddress"))
            deployer = _normalize_hex(tx.get("from"))
            batch_reqs.append(("eth_getCode", [contract_addr, block_hex]))
            batch_reqs.append(("eth_getTransactionCount", [deployer, prev_block_hex]))
            batch_reqs.append(("eth_getBalance", [deployer, prev_block_hex]))

        try:
            responses = self.client.batch_call_safe(batch_reqs)
        except Exception as exc:
            self._record_error(
                "enrich_batch",
                block_hex,
                str(exc),
                block_number=block_number,
                error_type=type(exc).__name__,
            )
            responses = [(None, str(exc)) for _ in batch_reqs]

        events: list[DeploymentEvent] = []
        for i, (tx, receipt) in enumerate(candidates):
            tx_hash = _normalize_hex(tx.get("hash"))
            deployer = _normalize_hex(tx.get("from"))
            contract_addr = _normalize_hex(receipt.get("contractAddress"))
            code_res, code_err = responses[i * 3]
            nonce_res, nonce_err = responses[i * 3 + 1]
            bal_res, bal_err = responses[i * 3 + 2]

            if code_err is not None:
                self._record_error(
                    "eth_getCode",
                    tx_hash,
                    code_err,
                    block_number=block_number,
                    error_type="RpcFieldError",
                    tx_hash=tx_hash,
                )
                deployed_bytecode = "0x"
            else:
                deployed_bytecode = _normalize_hex(code_res)

            if nonce_err is not None:
                self._record_error(
                    "eth_getTransactionCount",
                    tx_hash,
                    nonce_err,
                    block_number=block_number,
                    error_type="RpcFieldError",
                    tx_hash=tx_hash,
                )
                deployer_nonce: int | None = None
            elif nonce_res is None:
                deployer_nonce = None
            else:
                deployer_nonce = _parse_hex_int(nonce_res)

            if bal_err is not None:
                self._record_error(
                    "eth_getBalance",
                    tx_hash,
                    bal_err,
                    block_number=block_number,
                    error_type="RpcFieldError",
                    tx_hash=tx_hash,
                )
                deployer_balance_wei: str | None = None
            elif bal_res is None:
                deployer_balance_wei = None
            else:
                deployer_balance_wei = str(_parse_hex_int(bal_res))

            logs_raw = receipt.get("logs")
            if logs_raw is None:
                self._record_error(
                    "eth_getLogs",
                    tx_hash,
                    "missing logs field in transaction receipt",
                    block_number=block_number,
                    error_type="MissingFieldError",
                    tx_hash=tx_hash,
                )
                logs: tuple[dict[str, Any], ...] = ()
            else:
                logs = tuple(log for log in logs_raw if isinstance(log, dict))

            events.append(
                DeploymentEvent(
                    chain=self.chain,
                    chain_id=self.chain_id,
                    block_number=block_number,
                    block_timestamp=block_timestamp,
                    tx_hash=tx_hash,
                    tx_index=_parse_hex_int(tx.get("transactionIndex")),
                    deployer=deployer,
                    contract_address=contract_addr,
                    creation_bytecode=_normalize_hex(tx.get("input")),
                    deployed_bytecode=deployed_bytecode,
                    deployer_nonce=deployer_nonce,
                    deployer_balance_wei=deployer_balance_wei,
                    deploy_status=_parse_hex_int(receipt.get("status"), default=1),
                    deploy_gas_used=_parse_hex_int(receipt.get("gasUsed")),
                    deploy_logs=logs,
                    is_factory_clone=False,
                    factory_address=None,
                )
            )
        return events

    def get_block_deployments(self, block_number: int) -> list[DeploymentEvent]:
        """Fetch deployment events for a block, tracking explicit CoverageGaps.

        Sets ``self.last_block_observed = False`` when the block itself could not
        be retrieved or receipts could not be fetched as a batch. Never silently
        treats an unretrieved block as an observed empty block.
        """
        self.last_errors = []
        self.last_gaps = []
        self.last_block_observed = False
        block_hex = hex(block_number)
        try:
            block = self.client.call("eth_getBlockByNumber", [block_hex, True])
        except Exception as exc:
            self._record_error(
                "eth_getBlockByNumber",
                block_hex,
                str(exc),
                block_number=block_number,
                error_type=type(exc).__name__,
            )
            raise

        if not isinstance(block, dict):
            self._record_error(
                "eth_getBlockByNumber",
                block_hex,
                "block not found",
                block_number=block_number,
                error_type="BlockNotFoundError",
            )
            return []

        self.last_block_observed = True
        block_timestamp = _parse_hex_int(block.get("timestamp"))
        txs = [tx for tx in (block.get("transactions") or []) if isinstance(tx, dict)]
        creation_txs = [tx for tx in txs if _is_creation_tx(tx) and tx.get("hash")]
        if not creation_txs:
            return []

        receipt_reqs = [("eth_getTransactionReceipt", [tx["hash"]]) for tx in creation_txs]
        try:
            receipt_pairs = self.client.batch_call_safe(receipt_reqs)
        except Exception as exc:
            self.last_block_observed = False
            self._record_error(
                "eth_getTransactionReceipt_batch",
                block_hex,
                str(exc),
                block_number=block_number,
                error_type=type(exc).__name__,
            )
            return []

        candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for tx, (receipt, err) in zip(creation_txs, receipt_pairs):
            tx_hash = _normalize_hex(tx.get("hash"))
            if err is not None:
                self._record_error(
                    "eth_getTransactionReceipt",
                    tx_hash,
                    err,
                    block_number=block_number,
                    error_type="RpcFieldError",
                    tx_hash=tx_hash,
                )
                continue
            if not isinstance(receipt, dict):
                self._record_error(
                    "eth_getTransactionReceipt",
                    tx_hash,
                    "missing receipt",
                    block_number=block_number,
                    error_type="MissingReceiptError",
                    tx_hash=tx_hash,
                )
                continue
            status = _parse_hex_int(receipt.get("status"), default=1)
            if status != 1 and not self.include_reverted:
                continue
            contract_addr = receipt.get("contractAddress")
            if not contract_addr:
                self._record_error(
                    "eth_getTransactionReceipt",
                    tx_hash,
                    "missing contractAddress",
                    block_number=block_number,
                    error_type="MissingFieldError",
                    tx_hash=tx_hash,
                )
                continue
            candidates.append((tx, receipt))

        return self._enrich_deployments(block_number, block_timestamp, candidates)

    def get_block_deployments_with_coverage(
        self,
        block_number: int,
    ) -> tuple[list[DeploymentEvent], list[CoverageGap]]:
        """Non-raising coverage-aware block fetch returning (events, gaps)."""
        try:
            events = self.get_block_deployments(block_number)
            return events, list(self.last_gaps)
        except Exception:
            # last_gaps and last_block_observed=False were already recorded.
            return [], list(self.last_gaps)

    def scan_block_range(
        self,
        from_block: int,
        to_block: int,
    ) -> tuple[list[DeploymentEvent], CoverageReport]:
        """Scan an inclusive block range and return (deployments, CoverageReport)."""
        if to_block < from_block:
            raise ValueError("to_block must be >= from_block")
        all_events: list[DeploymentEvent] = []
        all_gaps: list[CoverageGap] = []
        blocks_attempted = 0
        blocks_failed = 0
        for blk in range(from_block, to_block + 1):
            blocks_attempted += 1
            events, gaps = self.get_block_deployments_with_coverage(blk)
            if not self.last_block_observed:
                blocks_failed += 1
            all_events.extend(events)
            all_gaps.extend(gaps)
        report = build_coverage_report(self.chain, blocks_attempted, blocks_failed, all_gaps)
        return all_events, report

    def get_tx_deployment(self, tx_hash: str) -> DeploymentEvent | None:
        """Fetch a single contract deployment event by transaction hash."""
        self.last_errors = []
        self.last_gaps = []
        self.last_block_observed = False
        norm_hash = _normalize_hex(tx_hash)
        try:
            pairs = self.client.batch_call_safe(
                [
                    ("eth_getTransactionByHash", [norm_hash]),
                    ("eth_getTransactionReceipt", [norm_hash]),
                ]
            )
        except Exception as exc:
            self._record_error(
                "get_tx_deployment",
                norm_hash,
                str(exc),
                error_type=type(exc).__name__,
                tx_hash=norm_hash,
            )
            return None

        tx, tx_err = pairs[0]
        receipt, receipt_err = pairs[1]
        if tx_err is not None or not isinstance(tx, dict):
            self._record_error(
                "eth_getTransactionByHash",
                norm_hash,
                tx_err or "tx not found",
                error_type="RpcFieldError" if tx_err else "TxNotFoundError",
                tx_hash=norm_hash,
            )
            return None
        if receipt_err is not None or not isinstance(receipt, dict):
            self._record_error(
                "eth_getTransactionReceipt",
                norm_hash,
                receipt_err or "receipt not found",
                error_type="RpcFieldError" if receipt_err else "MissingReceiptError",
                tx_hash=norm_hash,
            )
            return None
        self.last_block_observed = True
        if not _is_creation_tx(tx):
            return None
        status = _parse_hex_int(receipt.get("status"), default=1)
        if status != 1 and not self.include_reverted:
            return None
        if not receipt.get("contractAddress"):
            self._record_error(
                "eth_getTransactionReceipt",
                norm_hash,
                "missing contractAddress",
                error_type="MissingFieldError",
                tx_hash=norm_hash,
            )
            return None

        block_number = _parse_hex_int(receipt.get("blockNumber") or tx.get("blockNumber"))
        block_timestamp = 0
        try:
            block = self.client.call("eth_getBlockByNumber", [hex(block_number), False])
            if isinstance(block, dict):
                block_timestamp = _parse_hex_int(block.get("timestamp"))
            else:
                self._record_error(
                    "eth_getBlockByNumber",
                    hex(block_number),
                    "block header not found for timestamp",
                    block_number=block_number,
                    error_type="BlockNotFoundError",
                    tx_hash=norm_hash,
                )
        except Exception as exc:
            self._record_error(
                "eth_getBlockByNumber",
                hex(block_number),
                str(exc),
                block_number=block_number,
                error_type=type(exc).__name__,
                tx_hash=norm_hash,
            )

        events = self._enrich_deployments(block_number, block_timestamp, [(tx, receipt)])
        return events[0] if events else None
