"""Solana blockchain ingestor with exact SOL/SPL + inner-instruction parsing."""

from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, List, Optional

from .base import Ingestor

SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"
SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SPL_TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
_TOKEN_PROGRAMS = frozenset({SPL_TOKEN_PROGRAM_ID, SPL_TOKEN_2022_PROGRAM_ID})
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504, 529})


class IngestionError(RuntimeError):
    """Explicit failure raised when Solana ingestion cannot complete reliably."""

    def __init__(self, message: str, *, code: str = "ingestion_error"):
        super().__init__(message)
        self.code = code


def _get_requests():
    try:
        import requests  # type: ignore
    except ImportError as exc:
        raise IngestionError("requests package is required for live Solana ingestion", code="missing_dependency") from exc
    return requests


def _get_db():
    try:
        from graph_db import db  # type: ignore
    except ImportError as exc:
        raise IngestionError("graph_db is required to persist Solana transactions", code="missing_dependency") from exc
    return db


def _format_units(raw_value: int | str, decimals: int) -> str:
    raw_int = int(raw_value)
    sign = "-" if raw_int < 0 else ""
    digits = str(abs(raw_int))
    if decimals <= 0:
        return f"{sign}{digits}"
    padded = digits.zfill(decimals + 1)
    whole, frac = padded[:-decimals], padded[-decimals:].rstrip("0")
    return f"{sign}{whole}.{frac}" if frac else f"{sign}{whole}"


def _extract_instruction_transfer(
    ix: Dict[str, Any],
    *,
    signature: str,
    location: str,
    block_time: str,
    focus_address: Optional[str],
    token_owners: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    parsed = ix.get("parsed")
    if not isinstance(parsed, dict):
        return None
    ix_type = parsed.get("type")
    info = parsed.get("info")
    if not isinstance(info, dict):
        return None

    program = str(ix.get("program") or "")
    program_id = str(ix.get("programId") or "")

    # Native SOL system transfers
    if program == "system" or program_id == SYSTEM_PROGRAM_ID:
        if ix_type not in ("transfer", "transferWithSeed"):
            return None
        source = str(info.get("source") or "")
        destination = str(info.get("destination") or "")
        lamports = info.get("lamports")
        if not (source and destination and lamports is not None) or isinstance(lamports, bool):
            return None
        raw_amount = str(int(lamports))
        direction = "context"
        if focus_address:
            if source == focus_address:
                direction = "outgoing"
            elif destination == focus_address:
                direction = "incoming"
        return {
            "hash": signature,
            "location": location,
            "from": source,
            "to": destination,
            "asset": "SOL",
            "raw_value": raw_amount,
            "decimals": 9,
            "value": _format_units(raw_amount, 9),
            "program": SYSTEM_PROGRAM_ID,
            "instruction_type": ix_type,
            "timestamp": block_time,
            "chain": "Solana",
            "direction": direction,
        }

    # SPL Token / Token-2022 transfers
    if program in ("spl-token", "spl-token-2022") or program_id in _TOKEN_PROGRAMS:
        if ix_type not in ("transfer", "transferChecked"):
            return None
        source = str(info.get("source") or "")
        destination = str(info.get("destination") or "")
        authority = str(info.get("authority") or info.get("multisigAuthority") or "")
        if not (source and destination):
            return None

        token_amount = info.get("tokenAmount")
        if isinstance(token_amount, dict) and token_amount.get("amount") is not None:
            raw_amount = str(int(token_amount["amount"]))
            decimals = int(token_amount.get("decimals", 0))
        elif info.get("amount") is not None and not isinstance(info.get("amount"), bool):
            raw_amount = str(int(info["amount"]))
            decimals = int(token_owners.get(source, {}).get("decimals", 0))
        else:
            return None

        mint = str(
            info.get("mint")
            or token_owners.get(source, {}).get("mint")
            or token_owners.get(destination, {}).get("mint")
            or ""
        )
        source_owner = str(token_owners.get(source, {}).get("owner") or authority or source)
        dest_owner = str(token_owners.get(destination, {}).get("owner") or destination)

        direction = "context"
        if focus_address:
            if focus_address in (source, source_owner, authority):
                direction = "outgoing"
            elif focus_address in (destination, dest_owner):
                direction = "incoming"

        return {
            "hash": signature,
            "location": location,
            "from": source,
            "to": destination,
            "source_owner": source_owner,
            "destination_owner": dest_owner,
            "authority": authority,
            "asset": mint or "SPL",
            "mint": mint,
            "raw_value": raw_amount,
            "decimals": decimals,
            "value": _format_units(raw_amount, decimals),
            "program": program_id or SPL_TOKEN_PROGRAM_ID,
            "instruction_type": ix_type,
            "timestamp": block_time,
            "chain": "Solana",
            "direction": direction,
        }

    return None


def _build_token_account_map(tx_data: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    meta = tx_data.get("meta") or {}
    account_keys = tx_data.get("transaction", {}).get("message", {}).get("accountKeys", [])
    keys: List[str] = [acc.get("pubkey", "") if isinstance(acc, dict) else str(acc) for acc in account_keys]
    mapping: Dict[str, Dict[str, Any]] = {}
    for section in ("preTokenBalances", "postTokenBalances"):
        for entry in meta.get(section) or []:
            idx = entry.get("accountIndex")
            if isinstance(idx, int) and 0 <= idx < len(keys):
                ui_amt = entry.get("uiTokenAmount") or {}
                mapping[keys[idx]] = {
                    "owner": entry.get("owner", ""),
                    "mint": entry.get("mint", ""),
                    "decimals": int(ui_amt.get("decimals", 0)),
                }
    return mapping


def parse_solana_transaction(
    signature: str,
    tx_data: Dict[str, Any],
    focus_address: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Extract exact-integer native SOL and SPL transfers including inner instructions."""
    if not isinstance(tx_data, dict):
        raise IngestionError(f"Malformed Solana transaction payload for {signature}", code="invalid_payload")
    meta = tx_data.get("meta") or {}
    if meta.get("err") is not None:
        return []

    block_time = str(tx_data.get("blockTime", ""))
    token_owners = _build_token_account_map(tx_data)
    transfers: List[Dict[str, Any]] = []

    top_instructions = tx_data.get("transaction", {}).get("message", {}).get("instructions") or []
    for idx, ix in enumerate(top_instructions):
        if isinstance(ix, dict):
            parsed = _extract_instruction_transfer(
                ix,
                signature=signature,
                location=f"ix:{idx}",
                block_time=block_time,
                focus_address=focus_address,
                token_owners=token_owners,
            )
            if parsed is not None:
                transfers.append(parsed)

    for inner_group in meta.get("innerInstructions") or []:
        parent_idx = inner_group.get("index", 0)
        for inner_idx, inner_ix in enumerate(inner_group.get("instructions") or []):
            if isinstance(inner_ix, dict):
                parsed = _extract_instruction_transfer(
                    inner_ix,
                    signature=signature,
                    location=f"ix:{parent_idx}.inner:{inner_idx}",
                    block_time=block_time,
                    focus_address=focus_address,
                    token_owners=token_owners,
                )
                if parsed is not None:
                    transfers.append(parsed)

    return transfers


class SolanaIngestor(Ingestor):
    """Ingestor for Solana blockchain using jsonParsed RPC with retry/backoff."""

    def __init__(
        self,
        *,
        rpc_url: Optional[str] = None,
        api_key: Optional[str] = None,
        http_post: Optional[Callable[..., Any]] = None,
        db_client: Any = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_retries: int = 3,
    ):
        self.rpc_url = rpc_url or os.getenv("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
        self.api_key = api_key if api_key is not None else os.getenv("SOLANA_API_KEY")
        self._http_post = http_post
        self._db_client = db_client
        self._sleep = sleep_fn
        self.max_retries = max(0, max_retries)

    def validate_address(self, address: str) -> bool:
        """Validate Solana address format (Base58, 32 bytes / 32-44 chars)."""
        if not isinstance(address, str) or not address:
            return False
        try:
            import base58  # type: ignore

            return len(base58.b58decode(address)) == 32
        except ImportError:
            if len(address) < 32 or len(address) > 44:
                return False
            invalid_chars = set("0OIl")
            return not any(c in invalid_chars for c in address) and address.isalnum()
        except Exception:
            return False

    def get_chain_name(self) -> str:
        return "Solana"

    def _rpc_call(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        post_fn = self._http_post or _get_requests().post
        headers: Dict[str, str] = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                response = post_fn(self.rpc_url, json=payload, headers=headers, timeout=30)
                status = getattr(response, "status_code", 200)
                if status in _RETRYABLE_STATUS and attempt < self.max_retries:
                    self._sleep(0.25 * (2**attempt))
                    continue
                if status >= 400:
                    raise IngestionError(f"Solana RPC HTTP {status}", code=f"http_{status}")
                data = response.json()
                if "error" in data:
                    raise IngestionError(f"Solana RPC error: {data['error']}", code="rpc_error")
                return data
            except IngestionError:
                raise
            except Exception as exc:
                last_err = exc
                if attempt < self.max_retries:
                    self._sleep(0.25 * (2**attempt))
                    continue
        raise IngestionError(f"Solana RPC request failed: {last_err}", code="rpc_error") from last_err

    def fetch_parsed_transfers(self, address: str, limit: int = 20) -> List[Dict[str, Any]]:
        """Fetch and parse exact-integer SOL/SPL transfers for *address*."""
        if not self.validate_address(address):
            raise IngestionError(f"Invalid Solana address format: {address!r}", code="invalid_address")

        sig_data = self._rpc_call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getSignaturesForAddress",
                "params": [address, {"limit": limit}],
            }
        )
        signatures = sig_data.get("result") or []
        all_transfers: List[Dict[str, Any]] = []
        for sig_info in signatures[:limit]:
            sig = sig_info.get("signature")
            if not sig:
                continue
            tx_resp = self._rpc_call(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getTransaction",
                    "params": [sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}],
                }
            )
            tx_data = tx_resp.get("result")
            if tx_data:
                all_transfers.extend(parse_solana_transaction(sig, tx_data, focus_address=address))
        return all_transfers

    def fetch_transactions(self, address: str, limit: int = 20) -> int:
        """Fetch Solana transfers and store them in the graph DB."""
        transfers = self.fetch_parsed_transfers(address, limit=limit)
        db = self._db_client or _get_db()
        stored = 0
        for transfer in transfers:
            ok = db.add_transaction(
                transfer["hash"],
                transfer["from"],
                transfer["to"],
                f"{transfer['value']} {transfer['asset']}",
                transfer["timestamp"],
                direction=transfer["direction"],
            )
            if ok is not False:
                stored += 1
        return stored
