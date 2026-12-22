"""Internet Computer Protocol (ICP) ingestor with fail-loud errors and exact e8s amounts."""

from __future__ import annotations

import os
import re
from typing import Any, Callable, Dict, List, Optional

from .base import Ingestor

_ICP_ADDRESS_RE = re.compile(r"^[a-z0-9-]+$", re.IGNORECASE)


class IngestionError(RuntimeError):
    """Explicit failure raised when ICP ingestion cannot complete reliably."""

    def __init__(self, message: str, *, code: str = "ingestion_error"):
        super().__init__(message)
        self.code = code


def _get_requests():
    try:
        import requests  # type: ignore
    except ImportError as exc:
        raise IngestionError("requests package is required for live ICP ingestion", code="missing_dependency") from exc
    return requests


def _get_db():
    try:
        from graph_db import db  # type: ignore
    except ImportError as exc:
        raise IngestionError("graph_db is required to persist ICP transactions", code="missing_dependency") from exc
    return db


def _format_e8s(raw_e8s: int | str) -> str:
    amount = int(raw_e8s)
    sign = "-" if amount < 0 else ""
    digits = str(abs(amount)).zfill(9)
    whole, frac = digits[:-8], digits[-8:].rstrip("0")
    return f"{sign}{whole}.{frac}" if frac else f"{sign}{whole}"


class ICPIngestor(Ingestor):
    """Ingestor for Internet Computer Protocol (ICP) blockchain."""

    def __init__(
        self,
        *,
        icp_api_url: Optional[str] = None,
        http_get: Optional[Callable[..., Any]] = None,
        db_client: Any = None,
    ):
        self.icp_api_url = (icp_api_url or os.getenv("ICP_API_URL", "https://icp-api.io/v2")).rstrip("/")
        self._http_get = http_get
        self._db_client = db_client

    def validate_address(self, address: str) -> bool:
        """Validate ICP principal/account format."""
        if not isinstance(address, str) or len(address) < 50:
            return False
        return bool(_ICP_ADDRESS_RE.match(address))

    def get_chain_name(self) -> str:
        return "Internet Computer (ICP)"

    def fetch_parsed_transfers(self, address: str, limit: int = 20) -> List[Dict[str, Any]]:
        """Fetch and normalize ICP transactions with exact integer e8s raw values."""
        if not self.validate_address(address):
            raise IngestionError(f"Invalid ICP address format: {address!r}", code="invalid_address")

        get_fn = self._http_get or _get_requests().get
        url = f"{self.icp_api_url}/accounts/{address}/transactions"
        try:
            response = get_fn(url, params={"limit": limit}, timeout=30)
            status = getattr(response, "status_code", 200)
            if status >= 400:
                raise IngestionError(f"ICP API HTTP {status} from {url}", code=f"http_{status}")
            data = response.json()
        except IngestionError:
            raise
        except Exception as exc:
            raise IngestionError(f"ICP API request failed for {url}: {exc}", code="api_error") from exc

        if not isinstance(data, dict):
            raise IngestionError("ICP API returned a non-object payload", code="invalid_payload")
        if "error" in data:
            raise IngestionError(f"ICP API error: {data['error']}", code="api_error")

        transactions = data.get("data", [])
        if not isinstance(transactions, list):
            raise IngestionError("ICP API returned non-list 'data' field", code="invalid_payload")

        normalized: List[Dict[str, Any]] = []
        for tx in transactions:
            if not isinstance(tx, dict):
                continue
            tx_hash = str(tx.get("hash", ""))
            from_addr = str(tx.get("from") or address)
            to_addr = str(tx.get("to", ""))
            raw_val = tx.get("amount", 0)
            if isinstance(raw_val, bool):
                raise IngestionError(f"Invalid boolean ICP amount in tx {tx_hash}", code="invalid_amount")
            raw_e8s = str(int(raw_val))
            normalized.append(
                {
                    "hash": tx_hash,
                    "from": from_addr,
                    "to": to_addr,
                    "raw_value": raw_e8s,
                    "decimals": 8,
                    "value": _format_e8s(raw_e8s),
                    "asset": "ICP",
                    "timestamp": str(tx.get("timestamp", "")),
                    "chain": self.get_chain_name(),
                    "direction": "outgoing" if from_addr == address else "incoming",
                }
            )
        return normalized

    def fetch_transactions(self, address: str, limit: int = 20) -> int:
        """Fetch ICP transactions and store them in Neo4j. Never returns mock data."""
        transfers = self.fetch_parsed_transfers(address, limit=limit)
        db = self._db_client or _get_db()
        stored = 0
        for tx in transfers:
            ok = db.add_transaction(
                tx["hash"],
                tx["from"],
                tx["to"],
                f"{tx['value']} ICP",
                tx["timestamp"],
                direction=tx["direction"],
            )
            if ok is not False:
                stored += 1
        return stored
