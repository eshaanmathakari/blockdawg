"""Tracer-backed Incident & Defensive Scanner API (v2).

Pure Python 3.12 stdlib core (`IncidentStore`, `IncidentService`, SSE formatter)
with an optional FastAPI router (`create_fastapi_router`) mounted by `main.py`.
No LLM calls, Neo4j connection, or mock fallbacks are required.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import threading
from typing import Any, Mapping, Sequence
import uuid

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TRACER_DIR = _REPO_ROOT / "tracer"
for _p in (str(_REPO_ROOT), str(_TRACER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from bridge_correlate import CrossChainLeg, correlate_legs  # noqa: E402
from networks import NETWORKS  # noqa: E402
from post_conversion import allocate_downstream  # noqa: E402
from reorg_guard import BlockHeader, ReorgTracker  # noqa: E402
from scanner.detectors import scan_source  # noqa: E402
from scanner.schema import (  # noqa: E402
    build_scan_report,
    build_watchlist,
    canonical_json,
    sha256_hex,
)
from service_registry import resolve_tiered  # noqa: E402

INCIDENT_RECORD_VERSION = "incident-record/1"
_INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class IncidentNotFoundError(KeyError):
    """Raised when an incident ID does not exist in the store."""


class IncidentValidationError(ValueError):
    """Raised when an incident or scan request payload is invalid."""


def _validate_incident_id(incident_id: str) -> str:
    if not isinstance(incident_id, str) or not _INCIDENT_ID_RE.fullmatch(incident_id):
        raise IncidentValidationError(
            f"Invalid incident_id={incident_id!r}; expected 1-64 chars matching [A-Za-z0-9_-]"
        )
    return incident_id


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _compute_manifest_pin(manifest_body: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 content pin for an incident manifest."""
    return sha256_hex(canonical_json(manifest_body))


@dataclass(frozen=True)
class IncidentEvent:
    """Single immutable event suitable for SSE streaming."""

    seq: int
    incident_id: str
    event_type: str
    timestamp: str
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_sse(self) -> str:
        data = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return f"id: {self.seq}\nevent: {self.event_type}\ndata: {data}\n\n"


@dataclass
class IncidentRecord:
    """Persisted content-pinned incident record backed by tracer Wave 1 modules."""

    incident_id: str
    chain_id: int
    seed: dict[str, Any]
    finality_mode: str
    status: str
    manifest_pin: str
    manifest: dict[str, Any]
    trace: dict[str, Any]
    created_at: str
    revision: int = 1
    version: str = INCIDENT_RECORD_VERSION
    scan_report_pin: str | None = None
    watchlist: dict[str, Any] | None = None
    events: list[IncidentEvent] = field(default_factory=list)

    def to_dict(self, *, include_events: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "version": self.version,
            "incident_id": self.incident_id,
            "chain_id": self.chain_id,
            "network": NETWORKS[self.chain_id].name,
            "seed": self.seed,
            "finality_mode": self.finality_mode,
            "status": self.status,
            "manifest_pin": self.manifest_pin,
            "manifest": self.manifest,
            "trace": self.trace,
            "revision": self.revision,
            "created_at": self.created_at,
            "scan_report_pin": self.scan_report_pin,
            "watchlist": self.watchlist,
        }
        if include_events:
            out["events"] = [ev.to_dict() for ev in self.events]
        return out


class IncidentStore:
    """Thread-safe in-memory incident store with optional JSON file persistence."""

    def __init__(self, storage_dir: Path | str | None = None):
        self._lock = threading.Lock()
        self._records: dict[str, IncidentRecord] = {}
        self.storage_dir = Path(storage_dir) if storage_dir is not None else None
        if self.storage_dir is not None:
            self.storage_dir.mkdir(parents=True, exist_ok=True)
            self._load_existing()

    def _load_existing(self) -> None:
        if self.storage_dir is None:
            return
        for path in sorted(self.storage_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                events = [IncidentEvent(**ev) for ev in data.get("events", [])]
                record = IncidentRecord(
                    incident_id=data["incident_id"],
                    chain_id=int(data["chain_id"]),
                    seed=data["seed"],
                    finality_mode=data["finality_mode"],
                    status=data["status"],
                    manifest_pin=data["manifest_pin"],
                    manifest=data["manifest"],
                    trace=data["trace"],
                    created_at=data["created_at"],
                    revision=int(data.get("revision", 1)),
                    version=data.get("version", INCIDENT_RECORD_VERSION),
                    scan_report_pin=data.get("scan_report_pin"),
                    watchlist=data.get("watchlist"),
                    events=events,
                )
                self._records[record.incident_id] = record
            except Exception:
                continue

    def _persist(self, record: IncidentRecord) -> None:
        if self.storage_dir is None:
            return
        safe_id = _validate_incident_id(record.incident_id)
        base = self.storage_dir.resolve()
        path = (base / f"{safe_id}.json").resolve()
        if path.parent != base:
            raise IncidentValidationError(f"Unsafe incident storage path for {record.incident_id!r}")
        path.write_text(
            json.dumps(record.to_dict(include_events=True), sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )

    def save(self, record: IncidentRecord) -> IncidentRecord:
        _validate_incident_id(record.incident_id)
        with self._lock:
            self._records[record.incident_id] = record
            self._persist(record)
        return record

    def get(self, incident_id: str) -> IncidentRecord:
        with self._lock:
            if incident_id not in self._records:
                raise IncidentNotFoundError(f"Incident not found: {incident_id}")
            return self._records[incident_id]

    def list(self) -> list[IncidentRecord]:
        with self._lock:
            return list(self._records.values())

    def append_event(self, incident_id: str, event_type: str, payload: dict[str, Any]) -> IncidentEvent:
        with self._lock:
            if incident_id not in self._records:
                raise IncidentNotFoundError(f"Incident not found: {incident_id}")
            record = self._records[incident_id]
            seq = len(record.events) + 1
            ev = IncidentEvent(
                seq=seq,
                incident_id=incident_id,
                event_type=event_type,
                timestamp=_utc_now_iso(),
                payload=payload,
            )
            record.events.append(ev)
            self._persist(record)
            return ev

    @staticmethod
    def verify_pin(record: IncidentRecord | Mapping[str, Any]) -> bool:
        if isinstance(record, IncidentRecord):
            manifest = record.manifest
            pin = record.manifest_pin
        else:
            manifest = record.get("manifest", {})
            pin = record.get("manifest_pin", "")
        if not isinstance(pin, str) or not isinstance(manifest, Mapping):
            return False
        return _compute_manifest_pin(manifest) == pin


class IncidentService:
    """Orchestrates deterministic tracer modules and defensive scanner reports."""

    def __init__(self, store: IncidentStore | None = None):
        self.store = store or IncidentStore()

    def create_incident(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Validate, execute Wave 1 tracer modules, pin manifest SHA-256, and persist."""
        if not isinstance(payload, Mapping):
            raise IncidentValidationError("Incident payload must be a JSON object")

        chain_id = payload.get("chain_id")
        if type(chain_id) is not int or chain_id not in NETWORKS:
            raise IncidentValidationError(
                f"Unsupported chain_id={chain_id!r}; expected one of {sorted(NETWORKS)}"
            )

        seed = payload.get("seed")
        if not isinstance(seed, Mapping) or not seed:
            raise IncidentValidationError("seed must be a non-empty object")
        for req_key in ("tx", "asset", "raw", "recipient"):
            if req_key not in seed or not str(seed[req_key]).strip():
                raise IncidentValidationError(f"seed missing required field: {req_key}")
        if isinstance(seed["raw"], (bool, float)):
            raise IncidentValidationError("seed.raw must be an exact integer string or int (no floats)")
        try:
            raw_int = int(str(seed["raw"]))
            if raw_int < 0:
                raise ValueError("negative raw amount")
        except ValueError as exc:
            raise IncidentValidationError(f"Invalid seed.raw amount: {seed['raw']!r}") from exc

        finality_mode = str(payload.get("finality_mode", "provisional"))
        if finality_mode not in ("provisional", "finalized"):
            raise IncidentValidationError(f"Invalid finality_mode={finality_mode!r}")

        raw_id = payload.get("incident_id")
        incident_id = _validate_incident_id(
            str(raw_id) if raw_id is not None else f"inc-{uuid.uuid4().hex[:12]}"
        )
        normalized_seed = {**dict(seed), "raw": str(raw_int)}
        trace: dict[str, Any] = {}
        staged_events: list[tuple[str, dict[str, Any]]] = [
            ("incident_created", {"chain_id": chain_id, "finality_mode": finality_mode, "seed_tx": normalized_seed["tx"]})
        ]
        status = "active"

        # 1. Reorg tracking / finality snapshot
        headers_input = payload.get("headers") or []
        if headers_input:
            finality_depth = payload.get("finality_depth")
            tracker = ReorgTracker(chain_id, mode=finality_mode, finality_depth=finality_depth)
            updates = []
            reorg_count = 0
            for raw_hdr in headers_input:
                hdr = BlockHeader(
                    blockNumber=int(raw_hdr.get("blockNumber", raw_hdr.get("block_number"))),
                    blockHash=str(raw_hdr.get("blockHash", raw_hdr.get("block_hash"))),
                    parentHash=str(raw_hdr.get("parentHash", raw_hdr.get("parent_hash"))),
                )
                upd = tracker.ingest_header(hdr)
                if upd.reorg is not None:
                    reorg_count += 1
                    staged_events.append(("reorg_detected", upd.reorg.to_dict()))
                updates.append(upd.to_dict())
            trace["headers"] = tracker.snapshot()
            trace["header_updates"] = updates
            staged_events.append(
                ("headers_ingested", {"count": len(headers_input), "reorgs": reorg_count, "head": tracker.head})
            )

        # 2. Cross-chain bridge correlation
        src_legs_raw = payload.get("bridge_source_legs")
        dst_legs_raw = payload.get("bridge_dest_events")
        if src_legs_raw is not None or dst_legs_raw is not None:
            try:
                src_legs = [CrossChainLeg.from_dict(x) if isinstance(x, Mapping) else x for x in (src_legs_raw or [])]
                dst_legs = [CrossChainLeg.from_dict(x) if isinstance(x, Mapping) else x for x in (dst_legs_raw or [])]
                pending_chains = payload.get("pending_chains")
                corr = correlate_legs(src_legs, dst_legs, pending_chains=pending_chains)
                corr_dict = corr.to_dict()
            except Exception as exc:
                raise IncidentValidationError(f"Bridge correlation failed: {exc}") from exc
            trace["bridge_correlation"] = corr_dict
            staged_events.append(
                (
                    "bridge_correlated",
                    {
                        "result_sha256": corr_dict["resultSha256"],
                        "matched": corr_dict["counts"]["matched"],
                        "pending": corr_dict["counts"]["pending"],
                        "unmatched": corr_dict["counts"]["unmatched"],
                    },
                )
            )

        # 3. Post-conversion downstream FIFO allocation
        conv_lots = payload.get("conversion_lots")
        conv_events = payload.get("conversion_events")
        if conv_lots is not None and conv_events is not None:
            try:
                alloc = allocate_downstream(
                    conv_lots,
                    conv_events,
                    conversions=payload.get("conversions") or (),
                    max_hops=int(payload.get("max_hops", 8)),
                )
                conserved = bool(alloc.get("conserved", False))
            except Exception as exc:
                raise IncidentValidationError(f"Post-conversion allocation failed: {exc}") from exc
            trace["post_conversion"] = {
                "conserved": conserved,
                "allocation": alloc,
            }
            staged_events.append(
                (
                    "conversion_allocated",
                    {
                        "conserved": conserved,
                        "flows": len(alloc.get("flows", [])),
                        "endpoints": len(alloc.get("endpoints", [])),
                    },
                )
            )
            if not conserved:
                status = "held"

        # 4. Tiered service registry resolution
        svc_reg = payload.get("service_registry")
        svc_obj = payload.get("service_snapshot")
        if svc_reg is not None and svc_obj is not None:
            try:
                labels, excluded = resolve_tiered(svc_reg, svc_obj)
            except Exception as exc:
                raise IncidentValidationError(f"Service registry resolution failed: {exc}") from exc
            trace["service_labels"] = {"labels": labels, "excluded": excluded}
            staged_events.append(
                (
                    "services_resolved",
                    {
                        "labeled": len(labels),
                        "excluded": len(excluded),
                    },
                )
            )

        scan_report_pin = payload.get("scan_report_pin")
        watchlist = payload.get("watchlist")
        if watchlist is not None and not isinstance(watchlist, Mapping):
            raise IncidentValidationError("watchlist must be an object if provided")

        manifest: dict[str, Any] = {
            "version": INCIDENT_RECORD_VERSION,
            "chain_id": chain_id,
            "finality_mode": finality_mode,
            "seed": normalized_seed,
            "scan_report_pin": scan_report_pin,
            "trace_sha256": sha256_hex(canonical_json(trace)),
        }
        manifest_pin = _compute_manifest_pin(manifest)
        created_at = _utc_now_iso()

        has_reorg = bool(trace.get("headers", {}).get("reorgCount", 0))
        bridge_counts = trace.get("bridge_correlation", {}).get("counts", {})
        has_unresolved_bridge = any(
            bridge_counts.get(k, 0) > 0 for k in ("pending", "unmatched", "ambiguous")
        )
        if status == "active" and finality_mode == "finalized" and headers_input and not has_reorg and not has_unresolved_bridge:
            status = "reconciled"

        record = IncidentRecord(
            incident_id=incident_id,
            chain_id=chain_id,
            seed=normalized_seed,
            finality_mode=finality_mode,
            status=status,
            manifest_pin=manifest_pin,
            manifest=manifest,
            trace=trace,
            created_at=created_at,
            revision=1,
            scan_report_pin=str(scan_report_pin) if scan_report_pin else None,
            watchlist=dict(watchlist) if isinstance(watchlist, Mapping) else None,
        )
        self.store.save(record)
        for ev_type, ev_payload in staged_events:
            self.store.append_event(incident_id, ev_type, ev_payload)
        return record.to_dict(include_events=True)

    def list_incidents(self) -> dict[str, Any]:
        items = [r.to_dict(include_events=False) for r in self.store.list()]
        items.sort(key=lambda r: (r["created_at"], r["incident_id"]), reverse=True)
        return {"count": len(items), "incidents": items}

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        record = self.store.get(incident_id)
        return record.to_dict(include_events=True)

    def get_incident_events(self, incident_id: str, *, since_seq: int = 0) -> list[IncidentEvent]:
        record = self.store.get(incident_id)
        return [ev for ev in record.events if ev.seq > since_seq]

    def format_incident_sse(self, incident_id: str, *, since_seq: int = 0) -> str:
        events = self.get_incident_events(incident_id, since_seq=since_seq)
        return "".join(ev.to_sse() for ev in events)

    def scan_code(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Run defensive static scanner on submitted Solidity or Web3 script source."""
        if not isinstance(payload, Mapping):
            raise IncidentValidationError("Scan payload must be a JSON object")
        source = payload.get("source")
        if not isinstance(source, str) or not source.strip():
            raise IncidentValidationError("source must be a non-empty string")
        file_path = str(payload.get("file_path") or "Target.sol").strip()
        chain_id = payload.get("chain_id", 1)
        if type(chain_id) is not int or chain_id <= 0:
            raise IncidentValidationError(f"chain_id must be a positive int, got {chain_id!r}")
        min_severity = str(payload.get("min_severity") or "low")
        include_watchlist = bool(payload.get("include_watchlist", True))
        address = str(payload.get("address") or "")

        try:
            meta, findings = scan_source(source, file_path)
            report = build_scan_report(
                target=file_path,
                files_scanned=[meta],
                findings=findings,
                chain_id=chain_id,
                min_severity=min_severity,
            )
            result: dict[str, Any] = {"report": report.to_dict()}
            if include_watchlist:
                addr_map = {file_path: address} if address else None
                wl = build_watchlist(report, address_map=addr_map, min_severity=min_severity)
                result["watchlist"] = wl.to_dict()
            return result
        except ValueError as exc:
            raise IncidentValidationError(str(exc)) from exc


default_incident_service = IncidentService()


def create_fastapi_router(service: IncidentService | None = None):
    """Build a FastAPI APIRouter for /api/v2/* if FastAPI is installed, else return None."""
    try:
        from fastapi import APIRouter, HTTPException, Query  # type: ignore
        from fastapi.responses import StreamingResponse  # type: ignore
    except ImportError:
        return None

    svc = service or default_incident_service
    router = APIRouter(prefix="/api/v2", tags=["incidents-v2"])

    @router.post("/incidents")
    def create_incident(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return svc.create_incident(payload)
        except IncidentValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/incidents")
    def list_incidents() -> dict[str, Any]:
        return svc.list_incidents()

    @router.get("/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        try:
            return svc.get_incident(incident_id)
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/incidents/{incident_id}/events")
    def stream_incident_events(incident_id: str, since: int = Query(0, ge=0)):
        try:
            sse_payload = svc.format_incident_sse(incident_id, since_seq=since)
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        def _gen():
            if sse_payload:
                yield sse_payload

        return StreamingResponse(_gen(), media_type="text/event-stream")

    @router.post("/scan")
    def scan_endpoint(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return svc.scan_code(payload)
        except IncidentValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return router
