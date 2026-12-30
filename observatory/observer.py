"""Durable, read-only EVM observation pipeline for BlockDawg Observatory.

Pure Python 3.12 stdlib. Reuses ``watchdog.evm_adapter.EvmChainAdapter`` (or any
pluggable RPC client) strictly in read-only mode (no wallet, no signing, no
transaction broadcast).

Guarantees:
  - Durable per-chain checkpoints in SQLite enabling clean restart/resume.
  - Bounded retries with exponential backoff; exhausted failures persist as
    explicit ``unavailable`` coverage ranges (never disguised as clean).
  - Reorganization-aware versioning: detects both hash changes at re-observed
    heights and ``parent_hash`` breaks, marks superseded envelopes with
    ``verification_status="superseded_reorg"`` via ``parent_revision``.
  - Idempotent re-scans: identical ``(chain, block_number, block_hash)`` blocks
    skip duplicate writes and increment ``duplicates_skipped``.
  - Honest safety rule: unreviewed live Watchdog alerts are NEVER classified
    as confirmed malicious activity.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import json
import sys
import threading
import time
from typing import Any, Mapping
import urllib.parse
import uuid

from observatory.evidence_envelope import (
    EvidenceEnvelope,
    build_evidence_envelope,
    mark_reorg_superseded,
)
from observatory.incident_model import (
    AlertRecord,
    ObservationRecord,
    compute_event_fingerprint,
    iso_utc_from_ts,
    sha256_hex,
)
from observatory.store import ObservatoryStore

# Lazy/optional import helper so observatory core stays decoupled until needed
def _load_watchdog_components():
    from watchdog.bytecode import extract_features
    from watchdog.evm_adapter import CHAIN_CONFIGS, EvmChainAdapter, EvmRpcClient, redact_url
    from watchdog.models import DeploymentEvent
    from watchdog.scorer import HeuristicDecisionModel

    return CHAIN_CONFIGS, EvmChainAdapter, EvmRpcClient, redact_url, DeploymentEvent, extract_features, HeuristicDecisionModel


def _parse_hex_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text or text == "0x":
        return default
    return int(text, 16)


def _norm_hex(value: Any) -> str:
    if value is None:
        return "0x"
    text = str(value).strip().lower()
    if not text or text == "0x":
        return "0x"
    return text if text.startswith("0x") else f"0x{text}"


def _derive_provider_name(url: str) -> str:
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        host = ""
    return host or "custom_rpc"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 2)


class DurableObserver:
    """Read-only, checkpointed, reorg-aware EVM block & deployment observer."""

    def __init__(
        self,
        store: ObservatoryStore,
        *,
        chain: str = "ethereum",
        rpc_urls: Sequence[str] | None = None,
        client: Any | None = None,
        provider_name: str | None = None,
        max_retries: int = 2,
        base_backoff_s: float = 0.25,
        max_backoff_s: float = 4.0,
        timeout_s: float = 15.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.time,
        log_fn: Callable[[dict[str, Any]], None] | None = None,
        score_alerts: bool = True,
        on_observation: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        CHAIN_CONFIGS, EvmChainAdapter, EvmRpcClient, redact_url, _Dep, _extract, HeuristicDecisionModel = (
            _load_watchdog_components()
        )
        norm_chain = chain.strip().lower()
        if norm_chain not in CHAIN_CONFIGS:
            raise ValueError(f"Unsupported chain {chain!r}; expected one of {sorted(CHAIN_CONFIGS)}")

        self.store = store
        self.chain = norm_chain
        self.chain_id = int(CHAIN_CONFIGS[norm_chain]["chain_id"])
        self.max_retries = max(0, int(max_retries))
        self.base_backoff_s = max(0.0, float(base_backoff_s))
        self.max_backoff_s = max(0.0, float(max_backoff_s))
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._log_fn = log_fn
        self.score_alerts = score_alerts
        self._on_observation = on_observation
        self.observation_callback_errors = 0

        if client is not None:
            self.client = client
            urls = tuple(getattr(client, "rpc_urls", ("custom://client",)))
        else:
            chosen_urls = tuple(rpc_urls) if rpc_urls else tuple(CHAIN_CONFIGS[norm_chain]["rpcs"])
            self.client = EvmRpcClient(
                chosen_urls,
                timeout=timeout_s,
                max_retries=0,  # DurableObserver manages retries/backoff & telemetry explicitly
                backoff_seconds=0.0,
            )
            urls = chosen_urls

        self.provider_url = redact_url(urls[0]) if urls else "unknown"
        self.provider_name = provider_name or _derive_provider_name(urls[0] if urls else "")
        self.adapter = EvmChainAdapter(norm_chain, client=self.client, timeout=timeout_s)
        self.scorer = HeuristicDecisionModel()

    def _emit_log(self, event: str, **fields: Any) -> None:
        record = {
            "ts": int(self._clock()),
            "event": event,
            "chain": self.chain,
            "chain_id": self.chain_id,
            "provider": self.provider_name,
            **fields,
        }
        if self._log_fn is not None:
            self._log_fn(record)

    def _notify_observation(self, event_kind: str, payload: Mapping[str, Any]) -> None:
        if self._on_observation is None:
            return
        try:
            self._on_observation(
                {
                    "event_kind": event_kind,
                    "chain": self.chain,
                    "chain_id": self.chain_id,
                    **dict(payload),
                }
            )
        except Exception as exc:
            self.observation_callback_errors += 1
            self._emit_log(
                "observation_callback_error",
                event_kind=event_kind,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _fetch_block_with_retry(self, block_number: int) -> tuple[dict[str, Any] | None, float, int, str | None]:
        """Return ``(block_dict, latency_ms, error_count, last_error_msg)``."""
        last_err: str | None = None
        errors = 0
        t_start = time.monotonic()
        for attempt in range(self.max_retries + 1):
            try:
                raw = self.client.call("eth_getBlockByNumber", [hex(block_number), True])
                latency_ms = (time.monotonic() - t_start) * 1000.0
                if raw is None:
                    raise RuntimeError(f"Block {block_number} returned null")
                if not isinstance(raw, Mapping):
                    raise RuntimeError(f"Block {block_number} returned unexpected type {type(raw).__name__}")
                return dict(raw), round(latency_ms, 2), errors, None
            except Exception as exc:
                errors += 1
                last_err = f"{type(exc).__name__}: {exc}"
                self._emit_log(
                    "block_fetch_retry",
                    block_number=block_number,
                    attempt=attempt + 1,
                    max_attempts=self.max_retries + 1,
                    error=last_err,
                )
                if attempt < self.max_retries:
                    delay = min(self.max_backoff_s, self.base_backoff_s * (2 ** attempt))
                    if delay > 0:
                        self._sleep(delay)
        latency_ms = (time.monotonic() - t_start) * 1000.0
        return None, round(latency_ms, 2), errors, last_err

    def _supersede_block_envelopes(self, block_number: int, new_block_hash: str, now_ts: int) -> int:
        exact_ref = f"rpc:{self.chain}:{block_number}"
        candidates = self.store.list_evidence_envelopes(
            chain_id=self.chain_id,
            source_reference_prefix=exact_ref,
        )
        existing = [
            e
            for e in candidates
            if e.source_reference == exact_ref or e.source_reference.startswith(exact_ref + ":")
        ]
        superseded_count = 0
        for env in existing:
            if env.verification_status == "superseded_reorg":
                continue
            # Avoid superseding an envelope that already matches the replacement block_hash
            if str(env.payload.get("block_hash", "")).lower() == new_block_hash.lower():
                continue
            child_id = f"{env.evidence_id}-reorg-{sha256_hex(new_block_hash)[:6]}"
            if self.store.get_evidence_envelope(child_id) is not None:
                continue
            child = mark_reorg_superseded(
                env,
                new_evidence_id=child_id,
                replacement_block_hash=new_block_hash,
                timestamp=now_ts,
                actor="observatory.observer",
            )
            self.store.save_evidence_envelope(child)
            superseded_count += 1
        return superseded_count

    def _process_deployments(
        self,
        block_number: int,
        block_hash: str,
        block_ts: int,
        block_dict: Mapping[str, Any],
        obs_ts: int,
        acq_ts: int,
        block_version: int,
    ) -> tuple[int, int, int]:
        """Extract contract creations in block; return ``(deployments_observed, alerts_emitted, receipt_errors)``."""
        txs = [tx for tx in (block_dict.get("transactions") or ()) if isinstance(tx, Mapping)]
        creations = [tx for tx in txs if tx.get("to") in (None, "", "0x")]
        if not creations:
            return 0, 0, 0

        receipt_reqs = [("eth_getTransactionReceipt", [tx.get("hash")]) for tx in creations]
        try:
            receipt_pairs = self.client.batch_call_safe(receipt_reqs)
        except Exception as exc:
            err_msg = f"receipt_batch_error: {type(exc).__name__}: {exc}"
            self.store.record_coverage_range(
                range_id=f"{self.chain}:{block_number}:unavailable:receipt_batch",
                chain=self.chain,
                chain_id=self.chain_id,
                from_block=block_number,
                to_block=block_number,
                status="unavailable",
                provider_name=self.provider_name,
                provider_url=self.provider_url,
                observed_at=obs_ts,
                error_detail=err_msg,
            )
            self._emit_log(
                "receipt_batch_error",
                block_number=block_number,
                count=len(creations),
                error=err_msg,
            )
            return 0, 0, 1

        candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
        receipt_errors = 0
        for tx, (rcpt, err) in zip(creations, receipt_pairs):
            if err is not None or not isinstance(rcpt, Mapping):
                receipt_errors += 1
                tx_h = _norm_hex(tx.get("hash"))
                err_msg = f"receipt_error ({tx_h}): {err if err is not None else 'missing_or_invalid_receipt'}"
                self.store.record_coverage_range(
                    range_id=f"{self.chain}:{block_number}:unavailable:receipt:{tx_h[2:12]}",
                    chain=self.chain,
                    chain_id=self.chain_id,
                    from_block=block_number,
                    to_block=block_number,
                    status="unavailable",
                    provider_name=self.provider_name,
                    provider_url=self.provider_url,
                    observed_at=obs_ts,
                    error_detail=err_msg,
                )
                self._emit_log(
                    "receipt_fetch_error",
                    block_number=block_number,
                    tx_hash=tx_h,
                    error=err_msg,
                )
                continue
            if not rcpt.get("contractAddress"):
                continue
            candidates.append((dict(tx), dict(rcpt)))

        if not candidates:
            return 0, 0, receipt_errors

        _, _, _, _, _Dep, extract_features, _ = _load_watchdog_components()
        self.adapter.last_errors = []
        self.adapter.last_gaps = []
        events = self.adapter._enrich_deployments(block_number, block_ts, candidates)
        deployments_count = 0
        alerts_count = 0

        for ev in events:
            deployments_count += 1
            tx_hash = _norm_hex(ev.tx_hash)
            contract_addr = _norm_hex(ev.contract_address)
            feats = extract_features(ev.creation_bytecode, ev.deployed_bytecode)
            fp = compute_event_fingerprint(
                "watchdog_deployment",
                self.chain,
                tx_hash=tx_hash,
                contract_address=contract_addr,
                bytecode_sha256=feats.code_sha256,
            )
            obs_id = f"obs-{self.chain}-{block_number}-v{block_version}-{tx_hash[2:12]}"
            obs_payload = {
                "chain": self.chain,
                "chain_id": self.chain_id,
                "block_number": block_number,
                "block_hash": block_hash,
                "block_timestamp": block_ts,
                "tx_hash": tx_hash,
                "deployer": _norm_hex(ev.deployer),
                "contract_address": contract_addr,
                "deployer_nonce": ev.deployer_nonce,
                "deployer_balance_wei": ev.deployer_balance_wei,
                "code_sha256": feats.code_sha256,
                "code_size": feats.code_size,
                "creation_size": feats.creation_size,
                "provider_name": self.provider_name,
                "provider_url": self.provider_url,
                "observation_verified_by_runtime": True,
                "unreviewed_heuristic_alert": True,
            }
            obs_rec = ObservationRecord(
                observation_id=obs_id,
                event_fingerprint=fp,
                chain=self.chain,
                source_type="rpc_deployment_observation",
                provenance="live_observed",
                observed_at=iso_utc_from_ts(obs_ts),
                observed_ts=obs_ts,
                payload=obs_payload,
            )

            alert_rec: AlertRecord | None = None
            verdict_summary: dict[str, Any] = {}
            if self.score_alerts:
                triage = self.scorer.score(ev, feats, as_of=block_ts)
                verdict_summary = {
                    "label": triage.label,
                    "score": triage.score,
                    "scorer_id": triage.scorer_id,
                    "attack_vectors": list(triage.attack_vectors),
                    "uncertainty_reasons": list(triage.uncertainty_reasons),
                    "established_deployer_context": bool(getattr(triage, "established_deployer_context", False)),
                }
                if triage.label in {"WATCH", "SUSPICIOUS", "CRITICAL"}:
                    alert_id = f"alert-{self.chain}-{block_number}-v{block_version}-{tx_hash[2:12]}"
                    alert_rec = AlertRecord(
                        alert_id=alert_id,
                        observation_id=obs_id,
                        event_fingerprint=fp,
                        verdict=triage.label,
                        score=triage.score,
                        vectors=tuple(dict(v) for v in triage.attack_vectors),
                        created_at=iso_utc_from_ts(obs_ts),
                    )
                    alerts_count += 1

            self.store.record_observation(obs_rec, alert=alert_rec)

            env_id = f"env-dep-{self.chain}-{block_number}-v{block_version}-{tx_hash[2:12]}"
            if self.store.get_evidence_envelope(env_id) is None:
                env_payload = {**obs_payload, "triage": verdict_summary}
                env = build_evidence_envelope(
                    evidence_id=env_id,
                    source_type="rpc_deployment_observation",
                    source_reference=f"rpc:{self.chain}:{block_number}:tx:{tx_hash}",
                    chain_id=self.chain_id,
                    event_time=block_ts,
                    observation_time=obs_ts,
                    publication_time=None,  # On-chain deployment has no public disclosure timestamp
                    acquisition_time=acq_ts,
                    verification_status="runtime_observed",
                    uncertainty={
                        "unreviewed_heuristic_alert": True,
                        "confirmed_malicious": False,
                        "publication_time_unavailable": True,
                    },
                    payload=env_payload,
                )
                self.store.save_evidence_envelope(env)
                self._notify_observation(
                    "deployment_observation",
                    {
                        "observation_id": obs_id,
                        "envelope_id": env_id,
                        "event_fingerprint": fp,
                        "block_number": block_number,
                        "block_hash": block_hash,
                        "block_timestamp": block_ts,
                        "observation_time": obs_ts,
                        "payload": env_payload,
                        "alert": alert_rec.to_dict() if alert_rec is not None else None,
                    },
                )

        return deployments_count, alerts_count, receipt_errors

    def scan_range(
        self,
        from_block: int,
        to_block: int,
        *,
        stop_event: threading.Event | None = None,
        skip_blocks: Sequence[int] = (),
        reprocess: bool = False,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        """Scan an inclusive block range ``[from_block, to_block]`` durably and idempotently."""
        start_b = int(from_block)
        end_b = int(to_block)
        if end_b < start_b:
            raise ValueError(f"to_block ({end_b}) < from_block ({start_b})")

        rid = run_id or f"run-{self.chain}-{uuid.uuid4().hex[:10]}"
        started_wall = self._clock()
        started_mono = time.monotonic()
        skip_set = {int(b) for b in skip_blocks}

        blocks_attempted = 0
        blocks_observed = 0
        blocks_unavailable = 0
        blocks_skipped = 0
        deployments_observed = 0
        alerts_emitted = 0
        duplicates_skipped = 0
        reorgs_detected = 0
        provider_errors = 0
        latencies_ms: list[float] = []
        stopped_early = False

        self._emit_log("run_start", run_id=rid, from_block=start_b, to_block=end_b)

        for bn in range(start_b, end_b + 1):
            if stop_event is not None and stop_event.is_set():
                stopped_early = True
                self._emit_log("run_graceful_stop", run_id=rid, stopped_before_block=bn)
                break

            now_ts = int(self._clock())
            if bn in skip_set:
                blocks_skipped += 1
                self.store.record_coverage_range(
                    range_id=f"{self.chain}:{bn}:skipped:{rid}",
                    chain=self.chain,
                    chain_id=self.chain_id,
                    from_block=bn,
                    to_block=bn,
                    status="skipped",
                    provider_name=self.provider_name,
                    provider_url=self.provider_url,
                    observed_at=now_ts,
                    error_detail="explicitly skipped by operator configuration",
                )
                continue

            blocks_attempted += 1
            block_dict, latency_ms, err_cnt, last_err = self._fetch_block_with_retry(bn)
            provider_errors += err_cnt
            latencies_ms.append(latency_ms)
            obs_ts = int(self._clock())

            if block_dict is None:
                blocks_unavailable += 1
                self.store.record_coverage_range(
                    range_id=f"{self.chain}:{bn}:unavailable",
                    chain=self.chain,
                    chain_id=self.chain_id,
                    from_block=bn,
                    to_block=bn,
                    status="unavailable",
                    provider_name=self.provider_name,
                    provider_url=self.provider_url,
                    observed_at=obs_ts,
                    error_detail=last_err or "rpc_unavailable",
                    latency_ms=latency_ms,
                )
                self._emit_log("block_unavailable", run_id=rid, block_number=bn, error=last_err, latency_ms=latency_ms)
                continue

            block_hash = _norm_hex(block_dict.get("hash"))
            parent_hash = _norm_hex(block_dict.get("parentHash"))
            raw_ts = block_dict.get("timestamp")
            event_ts = _parse_hex_int(raw_ts) if raw_ts is not None else None

            prior_same = self.store.get_latest_block_hash(self.chain, bn)
            if prior_same is not None and str(prior_same["block_hash"]).lower() == block_hash and not reprocess:
                duplicates_skipped += 1
                self.store.record_coverage_range(
                    range_id=f"{self.chain}:{bn}:observed",
                    chain=self.chain,
                    chain_id=self.chain_id,
                    from_block=bn,
                    to_block=bn,
                    status="observed",
                    provider_name=self.provider_name,
                    provider_url=self.provider_url,
                    observed_at=obs_ts,
                    latency_ms=latency_ms,
                )
                self._emit_log("block_duplicate_skipped", run_id=rid, block_number=bn, block_hash=block_hash)
                continue

            # Check parent linkage against previously observed height (bn - 1)
            prev_height = self.store.get_latest_block_hash(self.chain, bn - 1)
            parent_mismatch = (
                prev_height is not None
                and parent_hash != "0x"
                and str(prev_height["block_hash"]).lower() != parent_hash
            )

            version, hash_changed = self.store.record_block_hash(
                self.chain,
                bn,
                block_hash,
                parent_hash,
                observed_at=obs_ts,
                provider_url=self.provider_url,
            )
            is_reorg = bool(hash_changed or parent_mismatch)
            if is_reorg:
                reorgs_detected += 1
                if hash_changed:
                    self._supersede_block_envelopes(bn, block_hash, obs_ts)
                self._emit_log(
                    "reorg_detected",
                    run_id=rid,
                    block_number=bn,
                    version=version,
                    block_hash=block_hash,
                    parent_hash=parent_hash,
                    hash_changed=hash_changed,
                    parent_mismatch=parent_mismatch,
                )

            lag_s = (obs_ts - event_ts) if event_ts is not None else None
            block_env_id = f"env-blk-{self.chain}-{bn}-v{version}-{block_hash[2:10]}"
            if self.store.get_evidence_envelope(block_env_id) is None:
                block_env = build_evidence_envelope(
                    evidence_id=block_env_id,
                    source_type="rpc_block_observation",
                    source_reference=f"rpc:{self.chain}:{bn}",
                    chain_id=self.chain_id,
                    event_time=event_ts,
                    observation_time=obs_ts,
                    publication_time=None,
                    acquisition_time=obs_ts,
                    verification_status="runtime_observed",
                    uncertainty={
                        "reorg_detected": is_reorg,
                        "publication_time_unavailable": True,
                        **({"event_time_unavailable": True} if event_ts is None else {}),
                    },
                    payload={
                        "chain": self.chain,
                        "block_number": bn,
                        "block_hash": block_hash,
                        "parent_hash": parent_hash,
                        "version": version,
                        "tx_count": len(block_dict.get("transactions") or ()),
                        "provider_name": self.provider_name,
                        "provider_url": self.provider_url,
                        "fetch_latency_ms": latency_ms,
                        "observation_lag_s": lag_s,
                    },
                )
                self.store.save_evidence_envelope(block_env)
                self._notify_observation(
                    "block_envelope",
                    {
                        "envelope_id": block_env_id,
                        "block_number": bn,
                        "block_hash": block_hash,
                        "parent_hash": parent_hash,
                        "version": version,
                        "event_time": event_ts,
                        "observation_time": obs_ts,
                        "reorg_detected": is_reorg,
                        "payload": dict(block_env.payload),
                    },
                )

            dep_cnt, alert_cnt, rcpt_errs = self._process_deployments(
                bn,
                block_hash,
                event_ts if event_ts is not None else obs_ts,
                block_dict,
                obs_ts,
                obs_ts,
                version,
            )
            deployments_observed += dep_cnt
            alerts_emitted += alert_cnt
            provider_errors += rcpt_errs
            blocks_observed += 1

            cov_status = "reorg_reprocessed" if is_reorg else "observed"
            self.store.record_coverage_range(
                range_id=f"{self.chain}:{bn}:{'reorg:v' + str(version) if is_reorg else 'observed'}",
                chain=self.chain,
                chain_id=self.chain_id,
                from_block=bn,
                to_block=bn,
                status=cov_status,
                provider_name=self.provider_name,
                provider_url=self.provider_url,
                observed_at=obs_ts,
                latency_ms=latency_ms,
            )
            self.store.save_observation_checkpoint(
                chain=self.chain,
                chain_id=self.chain_id,
                last_observed_block=bn,
                last_block_hash=block_hash,
                last_parent_hash=parent_hash,
                updated_at=obs_ts,
                provider_name=self.provider_name,
                provider_url=self.provider_url,
                status="stopped" if stopped_early else "active",
            )

        ended_wall = self._clock()
        elapsed_s = max(0.001, time.monotonic() - started_mono)
        avg_lat = round(sum(latencies_ms) / len(latencies_ms), 2) if latencies_ms else 0.0
        p95_lat = _percentile(latencies_ms, 95)

        if stopped_early:
            status = "stopped"
        elif blocks_attempted > 0 and blocks_observed == 0 and duplicates_skipped == 0:
            status = "unavailable"
        elif blocks_unavailable > 0:
            status = "partial"
        else:
            status = "ok"

        run_summary: dict[str, Any] = {
            "run_id": rid,
            "chain": self.chain,
            "chain_id": self.chain_id,
            "provider_name": self.provider_name,
            "provider_url": self.provider_url,
            "from_block": start_b,
            "to_block": end_b,
            "started_at": int(started_wall),
            "ended_at": int(ended_wall),
            "elapsed_s": round(elapsed_s, 3),
            "blocks_attempted": blocks_attempted,
            "blocks_observed": blocks_observed,
            "blocks_unavailable": blocks_unavailable,
            "blocks_skipped": blocks_skipped,
            "deployments_observed": deployments_observed,
            "alerts_emitted": alerts_emitted,
            "duplicates_skipped": duplicates_skipped,
            "reorgs_detected": reorgs_detected,
            "provider_errors": provider_errors,
            "avg_latency_ms": avg_lat,
            "p95_latency_ms": p95_lat,
            "blocks_per_sec": round(blocks_observed / elapsed_s, 3),
            "availability": round((blocks_observed + duplicates_skipped) / blocks_attempted, 4) if blocks_attempted > 0 else None,
            "stopped_early": stopped_early,
            "status": status,
        }
        self.store.save_observation_run(run_summary)
        self._emit_log("run_complete", **run_summary)
        return run_summary

    def resume(
        self,
        *,
        to_block: int | None = None,
        max_blocks: int = 50,
        stop_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Resume scanning cleanly from ``checkpoint.last_observed_block + 1``."""
        cp = self.store.get_observation_checkpoint(self.chain)
        latest = to_block if to_block is not None else int(self.adapter.get_latest_block())
        if cp is None:
            start = max(0, latest - max_blocks + 1)
        else:
            start = int(cp["last_observed_block"]) + 1
        if start > latest:
            return {
                "run_id": f"run-{self.chain}-noop",
                "chain": self.chain,
                "status": "up_to_date",
                "from_block": start,
                "to_block": latest,
                "blocks_attempted": 0,
                "blocks_observed": 0,
                "blocks_unavailable": 0,
                "blocks_skipped": 0,
                "duplicates_skipped": 0,
            }
        end = min(latest, start + max_blocks - 1) if max_blocks > 0 else latest
        return self.scan_range(start, end, stop_event=stop_event)

    def get_health_metrics(self, chain: str | None = None) -> dict[str, Any]:
        """Return operational health metrics (observation coverage separated from incident coverage)."""
        return self.store.observation_health_summary(chain or self.chain)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -B -S -m observatory.observer",
        description="Read-only durable EVM observation pipeline for BlockDawg Observatory.",
    )
    parser.add_argument("--db", required=True, help="SQLite database path")
    parser.add_argument("--chain", default="ethereum", help="EVM chain name (default: ethereum)")
    parser.add_argument("--rpc", action="append", default=None, help="Optional RPC URL (repeatable)")
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=15.0)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan-range", help="Observe an inclusive block range")
    p_scan.add_argument("--from-block", type=int, required=True)
    p_scan.add_argument("--to-block", type=int, required=True)
    p_scan.add_argument("--reprocess", action="store_true")

    p_resume = sub.add_parser("resume", help="Resume from stored checkpoint")
    p_resume.add_argument("--to-block", type=int, default=None)
    p_resume.add_argument("--max-blocks", type=int, default=50)

    sub.add_parser("health", help="Print operational health metrics JSON")

    args = parser.parse_args(argv)
    store = ObservatoryStore(args.db)
    try:
        observer = DurableObserver(
            store,
            chain=args.chain,
            rpc_urls=args.rpc,
            max_retries=args.max_retries,
            timeout_s=args.timeout,
            log_fn=lambda rec: print(json.dumps(rec, sort_keys=True), file=sys.stderr),
        )
        if args.cmd == "scan-range":
            result = observer.scan_range(args.from_block, args.to_block, reprocess=args.reprocess)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["status"] in {"ok", "up_to_date"} else 3
        if args.cmd == "resume":
            result = observer.resume(to_block=args.to_block, max_blocks=args.max_blocks)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["status"] in {"ok", "up_to_date"} else 3
        health = observer.get_health_metrics(args.chain)
        print(json.dumps(health, indent=2, sort_keys=True))
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
