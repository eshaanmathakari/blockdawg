"""Thread-safe SQLite-backed persistence store for BlockDawg Observatory.

Pure Python 3.12 stdlib (``sqlite3``). Supports ``:memory:`` mode for tests and
file-backed paths for the server.

Phase 0 guarantees:
  - Production databases start EMPTY by default (``auto_seed=False``). Call
    ``seed_demo_corpus()`` explicitly for demo/test environments.
  - Versioned schema migrations (``schema_migrations`` table) with
    ``migrate()`` and ``rollback_to()``.
  - Database-level immutability triggers (``BEFORE UPDATE`` / ``BEFORE DELETE``)
    preventing silent overwrite or deletion of ``revisions`` and ``evidence``.
  - ``BEGIN IMMEDIATE`` transactional optimistic concurrency control (OCC)
    requiring matching ``expected_parent_revision_id`` and
    ``expected_record_sha256`` on every update to an existing incident.
  - First-class ``observations`` and ``alerts`` tables plus fingerprint-based
    idempotent deduplication via ``ingest_observation_for_incident()``.
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any
import uuid

from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    DEMONSTRATION_PROVENANCES,
    OPERATIONAL_PROVENANCES,
    AlertRecord,
    EvidenceItem,
    IncidentRecord,
    ObservationRecord,
    RevisionEntry,
    append_revision,
    canonical_json,
    reconstruct_incident_as_of,
    sha256_hex,
    utc_now_iso,
    verify_record_pin,
)
from observatory.evidence_envelope import EvidenceEnvelope, verify_envelope_integrity
from observatory.knowledge_graph import (
    GraphSnapshot,
    TemporalKnowledgeGraph,
    build_corpus_graph,
)

CURRENT_SCHEMA_VERSION = 5
EVIDENCE_BUNDLE_VERSION = "evidence-bundle/1"

VISIBILITY_LEVELS: tuple[str, ...] = (
    "public_reviewed",
    "private_unreviewed",
    "private_restricted",
)
REVIEW_STATUSES: tuple[str, ...] = (
    "unreviewed",
    "approved_public",
    "kept_private",
    "disputed",
    "false_positive",
)
REVIEW_DECISIONS: tuple[str, ...] = (
    "approve_public",
    "keep_private",
    "restrict_private",
    "dispute",
    "mark_false_positive",
)
_DECISION_MAP: dict[str, tuple[str, str]] = {
    "approve_public": ("public_reviewed", "approved_public"),
    "keep_private": ("private_unreviewed", "kept_private"),
    "restrict_private": ("private_restricted", "kept_private"),
    "dispute": ("public_reviewed", "disputed"),
    "mark_false_positive": ("public_reviewed", "false_positive"),
}


class IncidentNotFoundError(KeyError):
    """Raised when an incident_id does not exist in ObservatoryStore."""


class StaleRevisionError(ValueError):
    """Raised when an update fails optimistic concurrency control checks."""


class ImmutableHistoryError(ValueError):
    """Raised when attempting to mutate or delete persisted revisions or evidence."""


def _translate_sqlite_error(exc: sqlite3.Error) -> Exception:
    msg = str(exc)
    if "immutable history" in msg.lower():
        return ImmutableHistoryError(msg)
    return exc


class ObservatoryStore:
    """Thread-safe SQLite store with migrations, immutability triggers, OCC, and dedup."""

    def __init__(self, db_path: str | Path = ":memory:", *, auto_seed: bool = False) -> None:
        self._lock = threading.RLock()
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # isolation_level=None gives explicit control over BEGIN IMMEDIATE / COMMIT / ROLLBACK
        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._ensure_migrations_table()
        self.migrate(CURRENT_SCHEMA_VERSION)
        if auto_seed:
            self.seed_demo_corpus()

    def _ensure_migrations_table(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                );
                """
            )

    def schema_version(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
            return int(row[0]) if row else 0

    def _table_columns(self, table_name: str) -> set[str]:
        rows = self._conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(r["name"]) for r in rows}

    def migrate(self, target_version: int | None = None) -> int:
        """Apply forward schema migrations up to ``target_version`` (default: latest)."""
        target = CURRENT_SCHEMA_VERSION if target_version is None else int(target_version)
        if target < 0 or target > CURRENT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported target schema version {target}; expected 0..{CURRENT_SCHEMA_VERSION}")
        with self._lock:
            current = self.schema_version()
            if current < target:
                if current < 1 <= target:
                    self._apply_v1()
                if current < 2 <= target:
                    self._apply_v2()
                if current < 3 <= target:
                    self._apply_v3()
                if current < 4 <= target:
                    self._apply_v4()
                if current < 5 <= target:
                    self._apply_v5()
            return self.schema_version()

    def rollback_to(self, target_version: int) -> int:
        """Roll back schema migrations down to ``target_version``."""
        target = int(target_version)
        if target < 0 or target > CURRENT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported rollback target {target}; expected 0..{CURRENT_SCHEMA_VERSION}")
        with self._lock:
            current = self.schema_version()
            if current >= 5 > target:
                self._rollback_v5()
            if current >= 4 > target:
                self._rollback_v4()
            if current >= 3 > target:
                self._rollback_v3()
            if current >= 2 > target:
                self._rollback_v2()
            if current >= 1 > target:
                self._rollback_v1()
            return self.schema_version()

    def _apply_v1(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    chain TEXT NOT NULL,
                    status TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    first_observed_ts INTEGER NOT NULL,
                    first_observed_at TEXT NOT NULL,
                    primary_vector TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revisions (
                    incident_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    timestamp_ts INTEGER NOT NULL,
                    timestamp_iso TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL,
                    revision_json TEXT NOT NULL,
                    PRIMARY KEY (incident_id, revision_id),
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence (
                    incident_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    fact_type TEXT NOT NULL,
                    observed_at_ts INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    PRIMARY KEY (incident_id, evidence_id),
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS graph_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    as_of_ts INTEGER NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    node_count INTEGER NOT NULL,
                    edge_count INTEGER NOT NULL,
                    snapshot_json TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, name) VALUES (1, 'initial_observatory_schema')"
            )
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _apply_v2(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            cols = self._table_columns("incidents")
            if "event_fingerprint" not in cols:
                self._conn.execute("ALTER TABLE incidents ADD COLUMN event_fingerprint TEXT;")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_event_fingerprint ON incidents(event_fingerprint);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observations (
                    observation_id TEXT PRIMARY KEY,
                    event_fingerprint TEXT NOT NULL,
                    incident_id TEXT,
                    chain TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    observed_at_ts INTEGER NOT NULL,
                    observed_at_iso TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    observation_json TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE SET NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_observations_event_fingerprint ON observations(event_fingerprint);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_observations_incident_id ON observations(incident_id);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    observation_id TEXT NOT NULL,
                    event_fingerprint TEXT NOT NULL,
                    incident_id TEXT,
                    verdict TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    created_at_iso TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    alert_json TEXT NOT NULL,
                    FOREIGN KEY (observation_id) REFERENCES observations(observation_id) ON DELETE CASCADE,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE SET NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_event_fingerprint ON alerts(event_fingerprint);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_incident_id ON alerts(incident_id);"
            )
            # Database-level immutability triggers on append-only history tables
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_revisions_no_update
                BEFORE UPDATE ON revisions
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: revisions cannot be updated');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_revisions_no_delete
                BEFORE DELETE ON revisions
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: revisions cannot be deleted');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_evidence_no_update
                BEFORE UPDATE ON evidence
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: evidence cannot be updated');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_evidence_no_delete
                BEFORE DELETE ON evidence
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: evidence cannot be deleted');
                END;
                """
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, name) VALUES (2, 'dedup_entities_and_immutability_triggers')"
            )
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _rollback_v2(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            for trig in (
                "trg_revisions_no_update",
                "trg_revisions_no_delete",
                "trg_evidence_no_update",
                "trg_evidence_no_delete",
            ):
                self._conn.execute(f"DROP TRIGGER IF EXISTS {trig};")
            self._conn.execute("DROP TABLE IF EXISTS alerts;")
            self._conn.execute("DROP TABLE IF EXISTS observations;")
            self._conn.execute("DROP INDEX IF EXISTS idx_incidents_event_fingerprint;")
            self._conn.execute("DELETE FROM schema_migrations WHERE version = 2;")
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _apply_v3(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_envelopes (
                    evidence_id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    source_reference TEXT NOT NULL,
                    chain_id INTEGER NOT NULL,
                    event_time INTEGER,
                    observation_time INTEGER NOT NULL,
                    publication_time INTEGER,
                    acquisition_time INTEGER NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    parent_revision TEXT,
                    verification_status TEXT NOT NULL,
                    envelope_sha256 TEXT NOT NULL,
                    envelope_json TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_envelopes_source_type ON evidence_envelopes(source_type);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_envelopes_chain_id ON evidence_envelopes(chain_id);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_envelopes_parent ON evidence_envelopes(parent_revision);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_envelopes_content_sha ON evidence_envelopes(content_sha256);"
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_envelopes_no_update
                BEFORE UPDATE ON evidence_envelopes
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: evidence_envelopes cannot be updated');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_envelopes_no_delete
                BEFORE DELETE ON evidence_envelopes
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: evidence_envelopes cannot be deleted');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observation_checkpoints (
                    chain TEXT PRIMARY KEY,
                    chain_id INTEGER NOT NULL,
                    last_observed_block INTEGER NOT NULL,
                    last_block_hash TEXT,
                    last_parent_hash TEXT,
                    updated_at INTEGER NOT NULL,
                    provider_name TEXT NOT NULL,
                    provider_url TEXT NOT NULL,
                    status TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observation_coverage_ranges (
                    range_id TEXT PRIMARY KEY,
                    chain TEXT NOT NULL,
                    chain_id INTEGER NOT NULL,
                    from_block INTEGER NOT NULL,
                    to_block INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    provider_name TEXT NOT NULL,
                    provider_url TEXT NOT NULL,
                    error_detail TEXT,
                    observed_at INTEGER NOT NULL,
                    latency_ms REAL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cov_ranges_chain_blocks ON observation_coverage_ranges(chain, from_block, to_block);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cov_ranges_status ON observation_coverage_ranges(status);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observation_block_hashes (
                    chain TEXT NOT NULL,
                    block_number INTEGER NOT NULL,
                    version INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    parent_hash TEXT NOT NULL,
                    superseded_by_version INTEGER,
                    observed_at INTEGER NOT NULL,
                    provider_url TEXT NOT NULL,
                    PRIMARY KEY (chain, block_number, version)
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_block_hashes_lookup ON observation_block_hashes(chain, block_number, block_hash);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observation_runs (
                    run_id TEXT PRIMARY KEY,
                    chain TEXT NOT NULL,
                    started_at INTEGER NOT NULL,
                    ended_at INTEGER NOT NULL,
                    blocks_attempted INTEGER NOT NULL,
                    blocks_observed INTEGER NOT NULL,
                    blocks_unavailable INTEGER NOT NULL,
                    blocks_skipped INTEGER NOT NULL,
                    deployments_observed INTEGER NOT NULL,
                    alerts_emitted INTEGER NOT NULL,
                    duplicates_skipped INTEGER NOT NULL,
                    reorgs_detected INTEGER NOT NULL,
                    provider_errors INTEGER NOT NULL,
                    avg_latency_ms REAL NOT NULL,
                    p95_latency_ms REAL NOT NULL,
                    status TEXT NOT NULL,
                    metrics_json TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, name) VALUES (3, 'phase1_observation_pipeline_and_envelopes')"
            )
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _rollback_v3(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute("DROP TRIGGER IF EXISTS trg_envelopes_no_update;")
            self._conn.execute("DROP TRIGGER IF EXISTS trg_envelopes_no_delete;")
            self._conn.execute("DROP TABLE IF EXISTS observation_runs;")
            self._conn.execute("DROP INDEX IF EXISTS idx_block_hashes_lookup;")
            self._conn.execute("DROP TABLE IF EXISTS observation_block_hashes;")
            self._conn.execute("DROP INDEX IF EXISTS idx_cov_ranges_status;")
            self._conn.execute("DROP INDEX IF EXISTS idx_cov_ranges_chain_blocks;")
            self._conn.execute("DROP TABLE IF EXISTS observation_coverage_ranges;")
            self._conn.execute("DROP TABLE IF EXISTS observation_checkpoints;")
            self._conn.execute("DROP INDEX IF EXISTS idx_envelopes_content_sha;")
            self._conn.execute("DROP INDEX IF EXISTS idx_envelopes_parent;")
            self._conn.execute("DROP INDEX IF EXISTS idx_envelopes_chain_id;")
            self._conn.execute("DROP INDEX IF EXISTS idx_envelopes_source_type;")
            self._conn.execute("DROP TABLE IF EXISTS evidence_envelopes;")
            self._conn.execute("DELETE FROM schema_migrations WHERE version = 3;")
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _apply_v4(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_review_state (
                    incident_id TEXT PRIMARY KEY,
                    visibility TEXT NOT NULL,
                    review_status TEXT NOT NULL,
                    reviewed_by TEXT,
                    reviewed_at TEXT,
                    rationale TEXT,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_review_state_visibility ON incident_review_state(visibility);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS review_audit_log (
                    audit_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    prior_visibility TEXT NOT NULL,
                    new_visibility TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    audit_sha256 TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_review_audit_incident ON review_audit_log(incident_id, created_at);"
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_review_audit_no_update
                BEFORE UPDATE ON review_audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: review_audit_log cannot be updated');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_review_audit_no_delete
                BEFORE DELETE ON review_audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: review_audit_log cannot be deleted');
                END;
                """
            )
            # Backfill any pre-existing incidents cleanly so visibility queries are always exact
            existing = self._conn.execute(
                "SELECT incident_id, provenance FROM incidents WHERE incident_id NOT IN (SELECT incident_id FROM incident_review_state)"
            ).fetchall()
            now_iso = utc_now_iso()
            for r in existing:
                prov = str(r["provenance"])
                vis = "private_unreviewed" if prov == "user_submitted_unverified" else "public_reviewed"
                rev_st = "unreviewed" if vis == "private_unreviewed" else "approved_public"
                self._conn.execute(
                    """
                    INSERT INTO incident_review_state (
                        incident_id, visibility, review_status, reviewed_by,
                        reviewed_at, rationale, updated_at
                    ) VALUES (?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        str(r["incident_id"]),
                        vis,
                        rev_st,
                        "Backfilled during schema v4 migration",
                        now_iso,
                    ),
                )
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, name) VALUES (4, 'review_governance_and_visibility')"
            )
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _rollback_v4(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute("DROP TRIGGER IF EXISTS trg_review_audit_no_update;")
            self._conn.execute("DROP TRIGGER IF EXISTS trg_review_audit_no_delete;")
            self._conn.execute("DROP INDEX IF EXISTS idx_review_audit_incident;")
            self._conn.execute("DROP TABLE IF EXISTS review_audit_log;")
            self._conn.execute("DROP INDEX IF EXISTS idx_review_state_visibility;")
            self._conn.execute("DROP TABLE IF EXISTS incident_review_state;")
            self._conn.execute("DELETE FROM schema_migrations WHERE version = 4;")
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _apply_v5(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intelligence_baselines (
                    baseline_id TEXT PRIMARY KEY,
                    scope TEXT NOT NULL,
                    model_version TEXT NOT NULL,
                    feature_schema TEXT NOT NULL,
                    stats_json TEXT NOT NULL,
                    sample_count INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL,
                    content_sha256 TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_intel_baselines_scope ON intelligence_baselines(scope);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intelligence_verdicts (
                    verdict_id TEXT PRIMARY KEY,
                    subject_id TEXT NOT NULL,
                    observation_id TEXT NOT NULL,
                    as_of_ts INTEGER NOT NULL,
                    model_bundle_id TEXT NOT NULL,
                    subsystem_verdicts_json TEXT NOT NULL,
                    disagreement_score REAL NOT NULL,
                    disagreement_json TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    overall_risk_score REAL NOT NULL,
                    overall_label TEXT NOT NULL,
                    verdict_sha256 TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_intel_verdicts_subject ON intelligence_verdicts(subject_id, as_of_ts);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_intel_verdicts_bundle ON intelligence_verdicts(model_bundle_id);"
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_intel_verdicts_no_update
                BEFORE UPDATE ON intelligence_verdicts
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: intelligence_verdicts cannot be updated');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_intel_verdicts_no_delete
                BEFORE DELETE ON intelligence_verdicts
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: intelligence_verdicts cannot be deleted');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS semantic_memory_entries (
                    memory_id TEXT PRIMARY KEY,
                    memory_kind TEXT NOT NULL,
                    source_envelope_id TEXT,
                    publication_time INTEGER,
                    observation_time INTEGER NOT NULL,
                    adjudication_id TEXT,
                    adjudication_status TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    text TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    superseded_by TEXT,
                    entry_json TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sem_mem_kind_status ON semantic_memory_entries(memory_kind, adjudication_status);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sem_mem_obs_pub ON semantic_memory_entries(observation_time, publication_time);"
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_sem_mem_admission_insert
                BEFORE INSERT ON semantic_memory_entries
                WHEN (
                    (NEW.provenance = 'ai_hypothesis' AND NEW.adjudication_status = 'validated')
                    OR (
                        NEW.memory_kind = 'conceptual'
                        AND NEW.provenance IN ('ai_hypothesis', 'adjudicated_hypothesis')
                        AND NEW.adjudication_status = 'validated'
                    )
                ) AND (NEW.adjudication_id IS NULL OR TRIM(NEW.adjudication_id) = '')
                BEGIN
                    SELECT RAISE(ABORT, 'admission gate: AI hypothesis or AI-derived conceptual memory cannot be validated without adjudication_id');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_sem_mem_admission_update
                BEFORE UPDATE ON semantic_memory_entries
                WHEN (
                    (NEW.provenance = 'ai_hypothesis' AND NEW.adjudication_status = 'validated')
                    OR (
                        NEW.memory_kind = 'conceptual'
                        AND NEW.provenance IN ('ai_hypothesis', 'adjudicated_hypothesis')
                        AND NEW.adjudication_status = 'validated'
                    )
                ) AND (NEW.adjudication_id IS NULL OR TRIM(NEW.adjudication_id) = '')
                BEGIN
                    SELECT RAISE(ABORT, 'admission gate: AI hypothesis or AI-derived conceptual memory cannot be validated without adjudication_id');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS adjudication_records (
                    adjudication_id TEXT PRIMARY KEY,
                    verdict_id TEXT NOT NULL,
                    incident_id TEXT,
                    observation_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    adjudication_sha256 TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_adjudications_verdict ON adjudication_records(verdict_id);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_adjudications_obs ON adjudication_records(observation_id);"
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_adjudications_no_update
                BEFORE UPDATE ON adjudication_records
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: adjudication_records cannot be updated');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_adjudications_no_delete
                BEFORE DELETE ON adjudication_records
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: adjudication_records cannot be deleted');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS model_bundles (
                    bundle_id TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    parent_bundle_id TEXT,
                    status TEXT NOT NULL,
                    training_cutoff_ts INTEGER NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    metrics_json TEXT NOT NULL,
                    artifact_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    promoted_at INTEGER,
                    rolled_back_at INTEGER
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_model_bundles_status ON model_bundles(status);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS model_promotions_log (
                    log_id TEXT PRIMARY KEY,
                    bundle_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    metrics_snapshot_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    log_sha256 TEXT NOT NULL,
                    FOREIGN KEY (bundle_id) REFERENCES model_bundles(bundle_id) ON DELETE CASCADE
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_model_promo_bundle ON model_promotions_log(bundle_id, created_at);"
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_model_promo_no_update
                BEFORE UPDATE ON model_promotions_log
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: model_promotions_log cannot be updated');
                END;
                """
            )
            self._conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_model_promo_no_delete
                BEFORE DELETE ON model_promotions_log
                BEGIN
                    SELECT RAISE(ABORT, 'immutable history: model_promotions_log cannot be deleted');
                END;
                """
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, name) VALUES (5, 'v05_continual_intelligence_tables')"
            )
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _rollback_v5(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            for trig in (
                "trg_model_promo_no_update",
                "trg_model_promo_no_delete",
                "trg_adjudications_no_update",
                "trg_adjudications_no_delete",
                "trg_sem_mem_admission_insert",
                "trg_sem_mem_admission_update",
                "trg_intel_verdicts_no_update",
                "trg_intel_verdicts_no_delete",
            ):
                self._conn.execute(f"DROP TRIGGER IF EXISTS {trig};")
            for idx in (
                "idx_model_promo_bundle",
                "idx_model_bundles_status",
                "idx_adjudications_obs",
                "idx_adjudications_verdict",
                "idx_sem_mem_obs_pub",
                "idx_sem_mem_kind_status",
                "idx_intel_verdicts_bundle",
                "idx_intel_verdicts_subject",
                "idx_intel_baselines_scope",
            ):
                self._conn.execute(f"DROP INDEX IF EXISTS {idx};")
            for tbl in (
                "model_promotions_log",
                "model_bundles",
                "adjudication_records",
                "semantic_memory_entries",
                "intelligence_verdicts",
                "intelligence_baselines",
            ):
                self._conn.execute(f"DROP TABLE IF EXISTS {tbl};")
            self._conn.execute("DELETE FROM schema_migrations WHERE version = 5;")
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def _rollback_v1(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            self._conn.execute("DROP TABLE IF EXISTS graph_snapshots;")
            self._conn.execute("DROP TABLE IF EXISTS evidence;")
            self._conn.execute("DROP TABLE IF EXISTS revisions;")
            self._conn.execute("DROP TABLE IF EXISTS incidents;")
            self._conn.execute("DELETE FROM schema_migrations WHERE version = 1;")
            self._conn.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def seed_demo_corpus(self) -> int:
        """Explicitly load the demonstration corpus idempotently (demo/test use only)."""
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            if count > 0:
                return 0
            seeded = build_seed_corpus()
            for inc in seeded:
                self.save_incident(inc)
            if seeded:
                kg = build_corpus_graph(seeded)
                max_ts = max(
                    max(i.first_observed_ts, i.revisions[-1].timestamp_ts if i.revisions else i.first_observed_ts)
                    for i in seeded
                )
                self.save_graph_snapshot("corpus-baseline", kg.snapshot_as_of(max_ts))
            return len(seeded)

    def seed_corpus_if_empty(self) -> int:
        """Deprecated alias for ``seed_demo_corpus()``."""
        return self.seed_demo_corpus()

    def _primary_vector(self, record: IncidentRecord) -> str:
        return next(
            (v.vector_id for v in record.attack_vectors if v.primary),
            record.attack_vectors[0].vector_id if record.attack_vectors else "unknown_anomalous_behavior",
        )

    def _default_visibility_for(self, record: IncidentRecord) -> str:
        # Preserve public visibility for curated/verified/demo/confirmed records;
        # keep user_submitted_unverified private until explicitly reviewed.
        if record.provenance == "user_submitted_unverified":
            return "private_unreviewed"
        return "public_reviewed"

    def _save_incident_in_tx(
        self,
        record: IncidentRecord,
        *,
        expected_parent_revision_id: str | None = None,
        expected_record_sha256: str | None = None,
        visibility: str | None = None,
    ) -> IncidentRecord:
        """Internal transactional incident write (caller holds lock + BEGIN IMMEDIATE)."""
        if not verify_record_pin(record):
            raise ValueError(f"Refusing to persist incident {record.incident_id!r} with invalid record_sha256 pin")

        if visibility is not None and visibility not in VISIBILITY_LEVELS:
            raise ValueError(f"Invalid visibility {visibility!r}; expected {VISIBILITY_LEVELS}")

        row = self._conn.execute(
            "SELECT record_sha256, record_json FROM incidents WHERE incident_id = ?",
            (record.incident_id,),
        ).fetchone()

        primary_vec = self._primary_vector(record)
        record_json = canonical_json(record.to_dict()).decode("utf-8")

        if row is None:
            # Brand-new incident insertion
            self._conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, title, protocol, chain, status, provenance,
                    first_observed_ts, first_observed_at, primary_vector,
                    record_sha256, record_json, event_fingerprint
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.incident_id,
                    record.title,
                    record.protocol,
                    record.chain,
                    record.status,
                    record.provenance,
                    record.first_observed_ts,
                    record.first_observed_at,
                    primary_vec,
                    record.record_sha256,
                    record_json,
                    record.event_fingerprint,
                ),
            )
            for rev in record.revisions:
                self._conn.execute(
                    """
                    INSERT INTO revisions (
                        incident_id, revision_id, timestamp_ts, timestamp_iso,
                        actor, reason, record_sha256, revision_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.incident_id,
                        rev.revision_id,
                        rev.timestamp_ts,
                        rev.timestamp,
                        rev.actor,
                        rev.reason,
                        rev.record_sha256,
                        canonical_json(rev.to_dict()).decode("utf-8"),
                    ),
                )
            for ev in record.evidence:
                self._conn.execute(
                    """
                    INSERT INTO evidence (
                        incident_id, evidence_id, kind, fact_type,
                        observed_at_ts, sha256, evidence_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.incident_id,
                        ev.evidence_id,
                        ev.kind,
                        ev.fact_type,
                        ev.observed_at_ts,
                        ev.sha256,
                        canonical_json(ev.to_dict()).decode("utf-8"),
                    ),
                )
            eff_vis = visibility if visibility is not None else self._default_visibility_for(record)
            init_rev_status = "approved_public" if eff_vis == "public_reviewed" else "unreviewed"
            now_iso = utc_now_iso()
            self._conn.execute(
                """
                INSERT INTO incident_review_state (
                    incident_id, visibility, review_status, reviewed_by,
                    reviewed_at, rationale, updated_at
                ) VALUES (?, ?, ?, NULL, NULL, ?, ?)
                """,
                (
                    record.incident_id,
                    eff_vis,
                    init_rev_status,
                    f"Initial visibility assigned from provenance={record.provenance}",
                    now_iso,
                ),
            )
            return record

        # Existing incident: enforce strict Optimistic Concurrency Control + append-only history
        existing = IncidentRecord.from_dict(json.loads(row["record_json"]))
        cur_sha = str(row["record_sha256"])
        cur_head_rev_id = existing.revisions[-1].revision_id if existing.revisions else None

        if expected_parent_revision_id is None or expected_record_sha256 is None:
            raise StaleRevisionError(
                f"Updating existing incident {record.incident_id!r} requires both "
                "expected_parent_revision_id and expected_record_sha256"
            )
        if expected_parent_revision_id != cur_head_rev_id or expected_record_sha256 != cur_sha:
            raise StaleRevisionError(
                f"Stale revision conflict for {record.incident_id!r}: "
                f"expected head ({expected_parent_revision_id}, {expected_record_sha256[:12]}), "
                f"actual head ({cur_head_rev_id}, {cur_sha[:12]})"
            )

        # Verify revisions are a strict append-only superset
        if len(record.revisions) < len(existing.revisions):
            raise ImmutableHistoryError(
                f"Cannot truncate revisions for {record.incident_id!r}: "
                f"{len(record.revisions)} < {len(existing.revisions)}"
            )
        for idx, old_rev in enumerate(existing.revisions):
            new_rev = record.revisions[idx]
            if new_rev.to_dict() != old_rev.to_dict():
                raise ImmutableHistoryError(
                    f"Cannot mutate persisted revision {old_rev.revision_id!r} on {record.incident_id!r}"
                )

        # Verify evidence is a strict append-only superset
        old_ev_map = {e.evidence_id: e for e in existing.evidence}
        new_ev_map = {e.evidence_id: e for e in record.evidence}
        for ev_id, old_ev in old_ev_map.items():
            if ev_id not in new_ev_map:
                raise ImmutableHistoryError(
                    f"Cannot delete persisted evidence {ev_id!r} on {record.incident_id!r}"
                )
            if new_ev_map[ev_id].to_dict() != old_ev.to_dict():
                raise ImmutableHistoryError(
                    f"Cannot mutate persisted evidence {ev_id!r} on {record.incident_id!r}"
                )

        # Append ONLY new revisions and evidence rows (never REPLACE/UPDATE/DELETE)
        for rev in record.revisions[len(existing.revisions):]:
            self._conn.execute(
                """
                INSERT INTO revisions (
                    incident_id, revision_id, timestamp_ts, timestamp_iso,
                    actor, reason, record_sha256, revision_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.incident_id,
                    rev.revision_id,
                    rev.timestamp_ts,
                    rev.timestamp,
                    rev.actor,
                    rev.reason,
                    rev.record_sha256,
                    canonical_json(rev.to_dict()).decode("utf-8"),
                ),
            )
        for ev in record.evidence:
            if ev.evidence_id in old_ev_map:
                continue
            self._conn.execute(
                """
                INSERT INTO evidence (
                    incident_id, evidence_id, kind, fact_type,
                    observed_at_ts, sha256, evidence_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.incident_id,
                    ev.evidence_id,
                    ev.kind,
                    ev.fact_type,
                    ev.observed_at_ts,
                    ev.sha256,
                    canonical_json(ev.to_dict()).decode("utf-8"),
                ),
            )

        self._conn.execute(
            """
            UPDATE incidents SET
                title = ?,
                protocol = ?,
                chain = ?,
                status = ?,
                provenance = ?,
                first_observed_ts = ?,
                first_observed_at = ?,
                primary_vector = ?,
                record_sha256 = ?,
                record_json = ?,
                event_fingerprint = COALESCE(?, event_fingerprint)
            WHERE incident_id = ?
            """,
            (
                record.title,
                record.protocol,
                record.chain,
                record.status,
                record.provenance,
                record.first_observed_ts,
                record.first_observed_at,
                primary_vec,
                record.record_sha256,
                record_json,
                record.event_fingerprint,
                record.incident_id,
            ),
        )
        return record

    def save_incident(
        self,
        record: IncidentRecord,
        *,
        expected_parent_revision_id: str | None = None,
        expected_record_sha256: str | None = None,
        visibility: str | None = None,
    ) -> IncidentRecord:
        """Persist a new incident or atomically append a revision under OCC."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                result = self._save_incident_in_tx(
                    record,
                    expected_parent_revision_id=expected_parent_revision_id,
                    expected_record_sha256=expected_record_sha256,
                    visibility=visibility,
                )
                self._conn.execute("COMMIT;")
                return result
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def _insert_observation_in_tx(self, obs: ObservationRecord, incident_id: str | None) -> None:
        linked = ObservationRecord(
            observation_id=obs.observation_id,
            event_fingerprint=obs.event_fingerprint,
            chain=obs.chain,
            source_type=obs.source_type,
            provenance=obs.provenance,
            observed_at=obs.observed_at,
            observed_ts=obs.observed_ts,
            payload=obs.payload,
            content_sha256=obs.content_sha256,
            incident_id=incident_id,
        )
        self._conn.execute(
            """
            INSERT OR IGNORE INTO observations (
                observation_id, event_fingerprint, incident_id, chain,
                source_type, provenance, observed_at_ts, observed_at_iso,
                content_sha256, observation_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                linked.observation_id,
                linked.event_fingerprint,
                linked.incident_id,
                linked.chain,
                linked.source_type,
                linked.provenance,
                linked.observed_ts,
                linked.observed_at,
                linked.content_sha256,
                canonical_json(linked.to_dict()).decode("utf-8"),
            ),
        )

    def _insert_alert_in_tx(self, alert: AlertRecord, incident_id: str | None) -> None:
        linked = AlertRecord(
            alert_id=alert.alert_id,
            observation_id=alert.observation_id,
            event_fingerprint=alert.event_fingerprint,
            verdict=alert.verdict,
            score=alert.score,
            vectors=alert.vectors,
            created_at=alert.created_at,
            content_sha256=alert.content_sha256,
            incident_id=incident_id,
        )
        self._conn.execute(
            """
            INSERT OR IGNORE INTO alerts (
                alert_id, observation_id, event_fingerprint, incident_id,
                verdict, score, created_at_iso, content_sha256, alert_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                linked.alert_id,
                linked.observation_id,
                linked.event_fingerprint,
                linked.incident_id,
                linked.verdict,
                linked.score,
                linked.created_at,
                linked.content_sha256,
                canonical_json(linked.to_dict()).decode("utf-8"),
            ),
        )

    def record_observation(
        self,
        observation: ObservationRecord,
        alert: AlertRecord | None = None,
    ) -> ObservationRecord:
        """Persist a standalone ObservationRecord (and optional AlertRecord)."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._insert_observation_in_tx(observation, observation.incident_id)
                if alert is not None:
                    self._insert_alert_in_tx(alert, observation.incident_id)
                self._conn.execute("COMMIT;")
                return observation
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def ingest_observation_for_incident(
        self,
        observation: ObservationRecord,
        candidate_incident: IncidentRecord,
        alert: AlertRecord | None = None,
        *,
        visibility: str | None = None,
    ) -> tuple[IncidentRecord, bool]:
        """Idempotently ingest an observation (and optional alert) into an incident.

        Returns ``(incident_record, created_new)``.
        - If no incident with matching ``event_fingerprint`` exists, creates the
          incident atomically and links the observation (and alert).
        - If an incident with the same ``event_fingerprint`` already exists, attaches
          the observation (and alert) WITHOUT duplicating the incident. If the
          observation brings new or conflicting evidence (distinct ``sha256``),
          appends an audited revision preserving it.
        """
        fp = observation.event_fingerprint or candidate_incident.event_fingerprint
        if not fp:
            raise ValueError("ingest_observation_for_incident requires a non-empty event_fingerprint")

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing_row = self._conn.execute(
                    "SELECT record_json FROM incidents WHERE event_fingerprint = ? LIMIT 1",
                    (fp,),
                ).fetchone()

                if existing_row is None:
                    to_save = candidate_incident
                    if to_save.event_fingerprint != fp:
                        raise ValueError(
                            f"candidate_incident.event_fingerprint ({to_save.event_fingerprint!r}) "
                            f"does not match observation.event_fingerprint ({fp!r})"
                        )
                    saved = self._save_incident_in_tx(to_save, visibility=visibility)
                    self._insert_observation_in_tx(observation, saved.incident_id)
                    if alert is not None:
                        self._insert_alert_in_tx(alert, saved.incident_id)
                    self._conn.execute("COMMIT;")
                    return saved, True

                existing = IncidentRecord.from_dict(json.loads(existing_row["record_json"]))
                prior_obs_hashes = {
                    str(r["content_sha256"])
                    for r in self._conn.execute(
                        "SELECT content_sha256 FROM observations WHERE incident_id = ?",
                        (existing.incident_id,),
                    ).fetchall()
                }
                self._insert_observation_in_tx(observation, existing.incident_id)
                if alert is not None:
                    self._insert_alert_in_tx(alert, existing.incident_id)

                existing_ev_hashes = {e.sha256 for e in existing.evidence}
                existing_ev_ids = {e.evidence_id for e in existing.evidence}
                new_items: list[EvidenceItem] = []
                for idx, ev in enumerate(candidate_incident.evidence, start=1):
                    if ev.sha256 in existing_ev_hashes:
                        continue
                    ev_id = ev.evidence_id
                    if ev_id in existing_ev_ids:
                        ev_id = f"{existing.incident_id}-obs-{observation.observation_id[:8]}-{idx}"
                        while ev_id in existing_ev_ids:
                            ev_id = f"{ev_id}-x"
                    existing_ev_ids.add(ev_id)
                    existing_ev_hashes.add(ev.sha256)
                    new_items.append(
                        EvidenceItem(
                            evidence_id=ev_id,
                            kind=ev.kind,
                            fact_type=ev.fact_type,
                            source=ev.source,
                            observed_at=ev.observed_at,
                            summary=ev.summary,
                            data=dict(ev.data),
                        )
                    )

                if new_items and observation.content_sha256 not in prior_obs_hashes:
                    head_rev_id = existing.revisions[-1].revision_id if existing.revisions else "rev-001"
                    updated = append_revision(
                        existing,
                        actor="observatory.dedup",
                        reason=(
                            f"Attached deduplicated observation {observation.observation_id} "
                            f"with {len(new_items)} new/conflicting evidence item(s)"
                        ),
                        timestamp=observation.observed_at,
                        new_evidence=new_items,
                        changes={
                            "deduplicated_observation_id": observation.observation_id,
                            "observation_content_sha256": observation.content_sha256,
                        },
                        recompute_defenses=False,
                    )
                    existing = self._save_incident_in_tx(
                        updated,
                        expected_parent_revision_id=head_rev_id,
                        expected_record_sha256=existing.record_sha256,
                    )

                self._conn.execute("COMMIT;")
                return existing, False
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def find_incident_by_fingerprint(self, event_fingerprint: str) -> IncidentRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT record_json FROM incidents WHERE event_fingerprint = ? LIMIT 1",
                (event_fingerprint,),
            ).fetchone()
            return IncidentRecord.from_dict(json.loads(row["record_json"])) if row is not None else None

    def get_incident(self, incident_id: str) -> IncidentRecord:
        with self._lock:
            row = self._conn.execute(
                "SELECT record_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                raise IncidentNotFoundError(f"Incident not found: {incident_id}")
            return IncidentRecord.from_dict(json.loads(row["record_json"]))

    def get_incident_at_revision(self, incident_id: str, revision_id: str) -> IncidentRecord:
        """Deterministically reconstruct an incident strictly at ``revision_id``."""
        record = self.get_incident(incident_id)
        target_rev = next((r for r in record.revisions if r.revision_id == revision_id), None)
        if target_rev is None:
            raise KeyError(f"Revision {revision_id!r} not found on incident {incident_id!r}")
        idx = record.revisions.index(target_rev)
        truncated = IncidentRecord(
            schema_version=record.schema_version,
            incident_id=record.incident_id,
            title=record.title,
            protocol=record.protocol,
            chain=record.chain,
            status=record.status,
            first_observed_at=record.first_observed_at,
            first_observed_ts=record.first_observed_ts,
            first_observed_block=record.first_observed_block,
            coverage=record.coverage,
            attack_vectors=record.attack_vectors,
            financial_impact=record.financial_impact,
            evidence=record.evidence,
            attributions=record.attributions,
            defensive_plan=record.defensive_plan,
            revisions=record.revisions[: idx + 1],
            record_sha256=record.record_sha256,
            provenance=record.provenance,
            metadata=record.metadata,
            event_fingerprint=record.event_fingerprint,
        )
        return reconstruct_incident_as_of(truncated, target_rev.timestamp_ts)

    def get_incident_as_of(self, incident_id: str, as_of_ts: int) -> IncidentRecord:
        """Deterministically reconstruct an incident strictly as of ``as_of_ts``."""
        record = self.get_incident(incident_id)
        return reconstruct_incident_as_of(record, int(as_of_ts))

    def delete_incident(self, incident_id: str) -> bool:
        """Attempt to delete an incident; raises ``ImmutableHistoryError`` if it has history."""
        with self._lock:
            try:
                cur = self._conn.execute("DELETE FROM incidents WHERE incident_id = ?", (incident_id,))
                return cur.rowcount > 0
            except sqlite3.Error as exc:
                raise _translate_sqlite_error(exc) from exc

    def list_incidents(
        self,
        *,
        chain: str | None = None,
        status: str | None = None,
        vector_id: str | None = None,
        provenance: str | None = None,
        as_of_ts: int | None = None,
        search: str | None = None,
        include_private: bool = False,
    ) -> list[IncidentRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if not include_private:
            clauses.append("COALESCE(r.visibility, 'public_reviewed') = 'public_reviewed'")
        if chain:
            clauses.append("LOWER(i.chain) = LOWER(?)")
            params.append(chain)
        if status:
            clauses.append("LOWER(i.status) = LOWER(?)")
            params.append(status)
        if vector_id:
            clauses.append("i.primary_vector = ?")
            params.append(vector_id)
        if provenance:
            clauses.append("i.provenance = ?")
            params.append(provenance)
        if as_of_ts is not None:
            clauses.append("i.first_observed_ts <= ?")
            params.append(int(as_of_ts))
        if search:
            clauses.append("(LOWER(i.title) LIKE ? OR LOWER(i.protocol) LIKE ? OR LOWER(i.incident_id) LIKE ?)")
            pat = f"%{search.lower()}%"
            params.extend([pat, pat, pat])

        sql = (
            "SELECT i.record_json FROM incidents i "
            "LEFT JOIN incident_review_state r ON r.incident_id = i.incident_id"
        )
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY i.first_observed_ts DESC, i.incident_id ASC"

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            records = [IncidentRecord.from_dict(json.loads(r["record_json"])) for r in rows]
            if as_of_ts is not None:
                return [reconstruct_incident_as_of(r, int(as_of_ts)) for r in records]
            return records

    def list_revisions(self, incident_id: str) -> list[RevisionEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT revision_json FROM revisions WHERE incident_id = ? ORDER BY timestamp_ts ASC, revision_id ASC",
                (incident_id,),
            ).fetchall()
            if not rows:
                exists = self._conn.execute("SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
                if exists is None:
                    raise IncidentNotFoundError(f"Incident not found: {incident_id}")
            return [RevisionEntry.from_dict(json.loads(r["revision_json"])) for r in rows]

    def list_evidence(self, incident_id: str, *, fact_type: str | None = None) -> list[EvidenceItem]:
        with self._lock:
            if fact_type:
                rows = self._conn.execute(
                    "SELECT evidence_json FROM evidence WHERE incident_id = ? AND fact_type = ? ORDER BY observed_at_ts ASC, evidence_id ASC",
                    (incident_id, fact_type),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT evidence_json FROM evidence WHERE incident_id = ? ORDER BY observed_at_ts ASC, evidence_id ASC",
                    (incident_id,),
                ).fetchall()
            if not rows and not fact_type:
                exists = self._conn.execute("SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
                if exists is None:
                    raise IncidentNotFoundError(f"Incident not found: {incident_id}")
            return [EvidenceItem.from_dict(json.loads(r["evidence_json"])) for r in rows]

    def list_observations(
        self,
        incident_id: str | None = None,
        *,
        event_fingerprint: str | None = None,
    ) -> list[ObservationRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if incident_id is not None:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if event_fingerprint is not None:
            clauses.append("event_fingerprint = ?")
            params.append(event_fingerprint)
        sql = "SELECT observation_json FROM observations"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY observed_at_ts ASC, observation_id ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [ObservationRecord.from_dict(json.loads(r["observation_json"])) for r in rows]

    def list_alerts(
        self,
        incident_id: str | None = None,
        *,
        event_fingerprint: str | None = None,
    ) -> list[AlertRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if incident_id is not None:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if event_fingerprint is not None:
            clauses.append("event_fingerprint = ?")
            params.append(event_fingerprint)
        sql = "SELECT alert_json FROM alerts"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at_iso ASC, alert_id ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [AlertRecord.from_dict(json.loads(r["alert_json"])) for r in rows]

    def provenance_counts(self) -> dict[str, Any]:
        """Return strictly separated operational vs demonstration vs synthetic counts."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT provenance, COUNT(*) AS cnt FROM incidents GROUP BY provenance"
            ).fetchall()
            by_prov = {str(r["provenance"]): int(r["cnt"]) for r in rows}
            operational = sum(by_prov.get(p, 0) for p in OPERATIONAL_PROVENANCES)
            demonstration = sum(by_prov.get(p, 0) for p in DEMONSTRATION_PROVENANCES)
            synthetic = by_prov.get("synthetic_fixture", 0)
            return {
                "total_incidents": operational + demonstration,
                "operational_incidents": operational,
                "demonstration_incidents": demonstration,
                "synthetic_incidents": synthetic,
                "by_provenance": by_prov,
            }

    def save_graph_snapshot(self, snapshot_id: str, snapshot: GraphSnapshot) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO graph_snapshots (
                    snapshot_id, as_of_ts, snapshot_sha256, node_count, edge_count, snapshot_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    snapshot.as_of_ts,
                    snapshot.snapshot_sha256,
                    len(snapshot.nodes),
                    len(snapshot.edges),
                    canonical_json(snapshot.to_dict()).decode("utf-8"),
                ),
            )

    def get_graph_snapshot(self, snapshot_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT snapshot_json FROM graph_snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
            return json.loads(row["snapshot_json"]) if row is not None else None

    def build_graph(
        self,
        *,
        add_similarity_edges: bool = True,
        as_of_ts: int | None = None,
    ) -> TemporalKnowledgeGraph:
        """Build the live TemporalKnowledgeGraph across all stored incidents."""
        return build_corpus_graph(
            self.list_incidents(as_of_ts=as_of_ts),
            add_similarity_edges=add_similarity_edges,
            as_of_ts=as_of_ts,
        )

    # ------------------------------------------------------------------
    # Phase 1: Durable Evidence Envelopes, Checkpoints, Coverage & Runs
    # ------------------------------------------------------------------

    def save_evidence_envelope(self, envelope: EvidenceEnvelope) -> EvidenceEnvelope:
        """Persist an immutable canonical EvidenceEnvelope (rejects tampered envelopes)."""
        if not verify_envelope_integrity(envelope):
            raise ValueError(f"Refusing to persist envelope {envelope.evidence_id!r} with invalid integrity hash")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO evidence_envelopes (
                        evidence_id, source_type, source_reference, chain_id,
                        event_time, observation_time, publication_time, acquisition_time,
                        content_sha256, parent_revision, verification_status,
                        envelope_sha256, envelope_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        envelope.evidence_id,
                        envelope.source_type,
                        envelope.source_reference,
                        envelope.chain_id,
                        envelope.event_time,
                        envelope.observation_time,
                        envelope.publication_time,
                        envelope.acquisition_time,
                        envelope.content_sha256,
                        envelope.parent_revision,
                        envelope.verification_status,
                        envelope.envelope_sha256,
                        canonical_json(envelope.to_dict()).decode("utf-8"),
                    ),
                )
                self._conn.execute("COMMIT;")
                return envelope
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def get_evidence_envelope(self, evidence_id: str) -> EvidenceEnvelope | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT envelope_json FROM evidence_envelopes WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            return EvidenceEnvelope.from_dict(json.loads(row["envelope_json"])) if row is not None else None

    def list_evidence_envelopes(
        self,
        *,
        source_type: str | None = None,
        chain_id: int | None = None,
        verification_status: str | None = None,
        source_reference_prefix: str | None = None,
        parent_revision: str | None = None,
    ) -> list[EvidenceEnvelope]:
        clauses: list[str] = []
        params: list[Any] = []
        if source_type is not None:
            clauses.append("source_type = ?")
            params.append(source_type)
        if chain_id is not None:
            clauses.append("chain_id = ?")
            params.append(int(chain_id))
        if verification_status is not None:
            clauses.append("verification_status = ?")
            params.append(verification_status)
        if source_reference_prefix is not None:
            clauses.append("source_reference LIKE ?")
            params.append(f"{source_reference_prefix}%")
        if parent_revision is not None:
            clauses.append("parent_revision = ?")
            params.append(parent_revision)
        sql = "SELECT envelope_json FROM evidence_envelopes"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY observation_time ASC, evidence_id ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [EvidenceEnvelope.from_dict(json.loads(r["envelope_json"])) for r in rows]

    def save_observation_checkpoint(
        self,
        *,
        chain: str,
        chain_id: int,
        last_observed_block: int,
        last_block_hash: str | None,
        last_parent_hash: str | None,
        updated_at: int,
        provider_name: str,
        provider_url: str,
        status: str = "active",
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO observation_checkpoints (
                        chain, chain_id, last_observed_block, last_block_hash,
                        last_parent_hash, updated_at, provider_name, provider_url, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chain) DO UPDATE SET
                        chain_id = excluded.chain_id,
                        last_observed_block = excluded.last_observed_block,
                        last_block_hash = excluded.last_block_hash,
                        last_parent_hash = excluded.last_parent_hash,
                        updated_at = excluded.updated_at,
                        provider_name = excluded.provider_name,
                        provider_url = excluded.provider_url,
                        status = excluded.status
                    """,
                    (
                        chain.lower(),
                        int(chain_id),
                        int(last_observed_block),
                        last_block_hash,
                        last_parent_hash,
                        int(updated_at),
                        provider_name,
                        provider_url,
                        status,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def get_observation_checkpoint(self, chain: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM observation_checkpoints WHERE chain = ?",
                (chain.lower(),),
            ).fetchone()
            return dict(row) if row is not None else None

    def record_coverage_range(
        self,
        *,
        range_id: str,
        chain: str,
        chain_id: int,
        from_block: int,
        to_block: int,
        status: str,
        provider_name: str,
        provider_url: str,
        observed_at: int,
        error_detail: str | None = None,
        latency_ms: float | None = None,
    ) -> None:
        if status not in ("observed", "skipped", "unavailable", "reorg_reprocessed"):
            raise ValueError(f"Invalid observation coverage status: {status!r}")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO observation_coverage_ranges (
                        range_id, chain, chain_id, from_block, to_block, status,
                        provider_name, provider_url, error_detail, observed_at, latency_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        range_id,
                        chain.lower(),
                        int(chain_id),
                        int(from_block),
                        int(to_block),
                        status,
                        provider_name,
                        provider_url,
                        error_detail,
                        int(observed_at),
                        float(latency_ms) if latency_ms is not None else None,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def list_coverage_ranges(
        self,
        chain: str | None = None,
        *,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if chain is not None:
            clauses.append("chain = ?")
            params.append(chain.lower())
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        sql = "SELECT * FROM observation_coverage_ranges"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY from_block ASC, observed_at ASC, range_id ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def record_block_hash(
        self,
        chain: str,
        block_number: int,
        block_hash: str,
        parent_hash: str,
        *,
        observed_at: int,
        provider_url: str,
    ) -> tuple[int, bool]:
        """Record a block hash version; returns ``(version, is_reorg)``.

        If the same ``(chain, block_number, block_hash)`` already exists as the
        latest version, returns ``(existing_version, False)``.
        If a DIFFERENT ``block_hash`` is observed at ``block_number``, marks the
        previous version ``superseded_by_version = new_version`` and returns
        ``(new_version, True)``.
        """
        c = chain.lower()
        bh = block_hash.lower()
        ph = parent_hash.lower()
        bn = int(block_number)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                latest = self._conn.execute(
                    """
                    SELECT version, block_hash FROM observation_block_hashes
                    WHERE chain = ? AND block_number = ?
                    ORDER BY version DESC LIMIT 1
                    """,
                    (c, bn),
                ).fetchone()
                if latest is None:
                    self._conn.execute(
                        """
                        INSERT INTO observation_block_hashes (
                            chain, block_number, version, block_hash, parent_hash,
                            superseded_by_version, observed_at, provider_url
                        ) VALUES (?, ?, 1, ?, ?, NULL, ?, ?)
                        """,
                        (c, bn, bh, ph, int(observed_at), provider_url),
                    )
                    self._conn.execute("COMMIT;")
                    return 1, False

                latest_ver = int(latest["version"])
                latest_hash = str(latest["block_hash"]).lower()
                if latest_hash == bh:
                    self._conn.execute("COMMIT;")
                    return latest_ver, False

                new_ver = latest_ver + 1
                self._conn.execute(
                    """
                    UPDATE observation_block_hashes
                    SET superseded_by_version = ?
                    WHERE chain = ? AND block_number = ? AND version = ?
                    """,
                    (new_ver, c, bn, latest_ver),
                )
                self._conn.execute(
                    """
                    INSERT INTO observation_block_hashes (
                        chain, block_number, version, block_hash, parent_hash,
                        superseded_by_version, observed_at, provider_url
                    ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (c, bn, new_ver, bh, ph, int(observed_at), provider_url),
                )
                self._conn.execute("COMMIT;")
                return new_ver, True
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def get_latest_block_hash(self, chain: str, block_number: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM observation_block_hashes
                WHERE chain = ? AND block_number = ?
                ORDER BY version DESC LIMIT 1
                """,
                (chain.lower(), int(block_number)),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_block_hash_versions(self, chain: str, block_number: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM observation_block_hashes
                WHERE chain = ? AND block_number = ?
                ORDER BY version ASC
                """,
                (chain.lower(), int(block_number)),
            ).fetchall()
            return [dict(r) for r in rows]

    def save_observation_run(self, run: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO observation_runs (
                        run_id, chain, started_at, ended_at,
                        blocks_attempted, blocks_observed, blocks_unavailable, blocks_skipped,
                        deployments_observed, alerts_emitted, duplicates_skipped,
                        reorgs_detected, provider_errors, avg_latency_ms, p95_latency_ms,
                        status, metrics_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(run["run_id"]),
                        str(run["chain"]).lower(),
                        int(run["started_at"]),
                        int(run["ended_at"]),
                        int(run.get("blocks_attempted", 0)),
                        int(run.get("blocks_observed", 0)),
                        int(run.get("blocks_unavailable", 0)),
                        int(run.get("blocks_skipped", 0)),
                        int(run.get("deployments_observed", 0)),
                        int(run.get("alerts_emitted", 0)),
                        int(run.get("duplicates_skipped", 0)),
                        int(run.get("reorgs_detected", 0)),
                        int(run.get("provider_errors", 0)),
                        float(run.get("avg_latency_ms", 0.0)),
                        float(run.get("p95_latency_ms", 0.0)),
                        str(run.get("status", "ok")),
                        canonical_json(run).decode("utf-8"),
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def list_observation_runs(self, chain: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if chain is not None:
                rows = self._conn.execute(
                    "SELECT metrics_json FROM observation_runs WHERE chain = ? ORDER BY started_at ASC, run_id ASC",
                    (chain.lower(),),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT metrics_json FROM observation_runs ORDER BY started_at ASC, run_id ASC"
                ).fetchall()
            return [json.loads(r["metrics_json"]) for r in rows]

    def observation_storage_bytes(self) -> int:
        if self.db_path == ":memory:":
            with self._lock:
                pages = int(self._conn.execute("PRAGMA page_count;").fetchone()[0])
                size = int(self._conn.execute("PRAGMA page_size;").fetchone()[0])
                return pages * size
        total = 0
        p = Path(self.db_path)
        for candidate in (p, Path(f"{self.db_path}-wal"), Path(f"{self.db_path}-shm")):
            if candidate.exists():
                total += candidate.stat().st_size
        return total

    def observation_health_summary(self, chain: str | None = None) -> dict[str, Any]:
        """Return operational health metrics strictly separating observation vs incident coverage."""
        with self._lock:
            runs = self.list_observation_runs(chain)
            ranges = self.list_coverage_ranges(chain)
            cov_counts = {"observed": 0, "skipped": 0, "unavailable": 0, "reorg_reprocessed": 0}
            latencies: list[float] = []
            for r in ranges:
                st = str(r["status"])
                span = max(1, int(r["to_block"]) - int(r["from_block"]) + 1)
                if st in cov_counts:
                    cov_counts[st] += span
                if r["latency_ms"] is not None:
                    latencies.append(float(r["latency_ms"]))
            latencies.sort()

            def _pct(vals: list[float], p: float) -> float:
                if not vals:
                    return 0.0
                idx = min(len(vals) - 1, int(round((p / 100.0) * (len(vals) - 1))))
                return round(vals[idx], 2)

            total_attempted = sum(int(x.get("blocks_attempted", 0)) for x in runs)
            total_observed = sum(int(x.get("blocks_observed", 0)) for x in runs)
            total_unavail = sum(int(x.get("blocks_unavailable", 0)) for x in runs)
            total_skipped = sum(int(x.get("blocks_skipped", 0)) for x in runs)
            total_dups = sum(int(x.get("duplicates_skipped", 0)) for x in runs)
            total_reorgs = sum(int(x.get("reorgs_detected", 0)) for x in runs)
            total_errors = sum(int(x.get("provider_errors", 0)) for x in runs)
            total_deployments = sum(int(x.get("deployments_observed", 0)) for x in runs)
            total_alerts = sum(int(x.get("alerts_emitted", 0)) for x in runs)
            total_elapsed_s = sum(max(0.0, float(x.get("elapsed_s", max(0, int(x.get("ended_at", 0)) - int(x.get("started_at", 0)))))) for x in runs)

            # Separate incident coverage strictly from observation coverage
            inc_rows = self._conn.execute("SELECT record_json FROM incidents").fetchall()
            inc_cov = {"complete": 0, "partial": 0, "unavailable": 0}
            for row in inc_rows:
                rec = json.loads(row["record_json"])
                if chain is not None and str(rec.get("chain", "")).lower() != chain.lower():
                    continue
                st = str((rec.get("coverage") or {}).get("status", "complete"))
                if st in inc_cov:
                    inc_cov[st] += 1

            checkpoints = (
                [c for c in [self.get_observation_checkpoint(chain)] if c is not None]
                if chain is not None
                else [dict(r) for r in self._conn.execute("SELECT * FROM observation_checkpoints ORDER BY chain ASC").fetchall()]
            )
            env_count = int(self._conn.execute("SELECT COUNT(*) FROM evidence_envelopes").fetchone()[0])
            obs_count = int(self._conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0])
            alert_count = int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            reorg_superseded = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM evidence_envelopes WHERE verification_status = 'superseded_reorg'"
                ).fetchone()[0]
            )

            return {
                "schema_version": self.schema_version(),
                "chain_filter": chain.lower() if chain else None,
                "checkpoints": checkpoints,
                "run_count": len(runs),
                "recoveries": max(0, len(runs) - 1) if len(runs) > 1 else 0,
                "blocks_attempted": total_attempted,
                "blocks_observed": total_observed,
                "blocks_unavailable": total_unavail,
                "blocks_skipped": total_skipped,
                "deployments_observed": total_deployments,
                "alerts_emitted": total_alerts,
                "duplicates_skipped": total_dups,
                "reorgs_detected": total_reorgs,
                "reorg_superseded_envelopes": reorg_superseded,
                "provider_errors": total_errors,
                "availability": round((total_observed + total_dups) / total_attempted, 4) if total_attempted > 0 else None,
                "blocks_per_sec": round(total_observed / total_elapsed_s, 3) if total_elapsed_s > 0 else None,
                "p50_latency_ms": _pct(latencies, 50),
                "p95_latency_ms": _pct(latencies, 95),
                "storage_bytes": self.observation_storage_bytes(),
                "stored_observations": obs_count,
                "stored_alerts": alert_count,
                "stored_evidence_envelopes": env_count,
                "observation_coverage": {
                    "observed_blocks": cov_counts["observed"],
                    "skipped_blocks": cov_counts["skipped"],
                    "unavailable_blocks": cov_counts["unavailable"],
                    "reorg_reprocessed_blocks": cov_counts["reorg_reprocessed"],
                    "range_record_count": len(ranges),
                },
                "incident_coverage": {
                    "complete": inc_cov["complete"],
                    "partial": inc_cov["partial"],
                    "unavailable": inc_cov["unavailable"],
                },
                "provenance_counts": self.provenance_counts(),
            }

    # ------------------------------------------------------------------
    # Phase 6: Review Governance, Visibility Isolation & Evidence Bundles
    # ------------------------------------------------------------------

    def get_review_state(self, incident_id: str) -> dict[str, Any]:
        """Return review/visibility state for ``incident_id`` (404 if incident missing)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incident_review_state WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is not None:
                return dict(row)
            exists = self._conn.execute(
                "SELECT provenance FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if exists is None:
                raise IncidentNotFoundError(f"Incident not found: {incident_id}")
            prov = str(exists["provenance"])
            vis = "private_unreviewed" if prov == "user_submitted_unverified" else "public_reviewed"
            return {
                "incident_id": incident_id,
                "visibility": vis,
                "review_status": "unreviewed" if vis == "private_unreviewed" else "approved_public",
                "reviewed_by": None,
                "reviewed_at": None,
                "rationale": None,
                "updated_at": utc_now_iso(),
            }

    def set_review_decision(
        self,
        incident_id: str,
        *,
        decision: str,
        reviewer: str,
        rationale: str,
    ) -> dict[str, Any]:
        """Atomically apply an admin review decision and append an immutable audit log entry."""
        if decision not in _DECISION_MAP:
            raise ValueError(f"Invalid review decision {decision!r}; expected one of {REVIEW_DECISIONS}")
        clean_reviewer = str(reviewer or "").strip()
        clean_rationale = str(rationale or "").strip()
        if not clean_reviewer:
            raise ValueError("reviewer must be non-empty")
        if not clean_rationale:
            raise ValueError("rationale must be non-empty")

        new_vis, new_review_status = _DECISION_MAP[decision]
        now_iso = utc_now_iso()
        audit_id = f"rev-audit-{uuid.uuid4().hex[:12]}"

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                inc_row = self._conn.execute(
                    "SELECT provenance FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                if inc_row is None:
                    raise IncidentNotFoundError(f"Incident not found: {incident_id}")
                state_row = self._conn.execute(
                    "SELECT visibility FROM incident_review_state WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                prior_vis = (
                    str(state_row["visibility"])
                    if state_row is not None
                    else ("private_unreviewed" if str(inc_row["provenance"]) == "user_submitted_unverified" else "public_reviewed")
                )

                self._conn.execute(
                    """
                    INSERT INTO incident_review_state (
                        incident_id, visibility, review_status, reviewed_by,
                        reviewed_at, rationale, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        visibility = excluded.visibility,
                        review_status = excluded.review_status,
                        reviewed_by = excluded.reviewed_by,
                        reviewed_at = excluded.reviewed_at,
                        rationale = excluded.rationale,
                        updated_at = excluded.updated_at
                    """,
                    (
                        incident_id,
                        new_vis,
                        new_review_status,
                        clean_reviewer,
                        now_iso,
                        clean_rationale,
                        now_iso,
                    ),
                )

                audit_body = {
                    "audit_id": audit_id,
                    "incident_id": incident_id,
                    "decision": decision,
                    "prior_visibility": prior_vis,
                    "new_visibility": new_vis,
                    "reviewer": clean_reviewer,
                    "rationale": clean_rationale,
                    "created_at": now_iso,
                }
                audit_sha = sha256_hex(audit_body)
                self._conn.execute(
                    """
                    INSERT INTO review_audit_log (
                        audit_id, incident_id, decision, prior_visibility,
                        new_visibility, reviewer, rationale, created_at, audit_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        audit_id,
                        incident_id,
                        decision,
                        prior_vis,
                        new_vis,
                        clean_reviewer,
                        clean_rationale,
                        now_iso,
                        audit_sha,
                    ),
                )
                self._conn.execute("COMMIT;")
                return {
                    "review_state": {
                        "incident_id": incident_id,
                        "visibility": new_vis,
                        "review_status": new_review_status,
                        "reviewed_by": clean_reviewer,
                        "reviewed_at": now_iso,
                        "rationale": clean_rationale,
                        "updated_at": now_iso,
                    },
                    "audit_entry": {**audit_body, "audit_sha256": audit_sha},
                }
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def list_review_queue(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return incidents currently in ``private_unreviewed`` or ``private_restricted`` visibility."""
        lim = max(1, min(500, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT i.record_json, r.visibility, r.review_status,
                       r.reviewed_by, r.reviewed_at, r.rationale, r.updated_at
                FROM incidents i
                JOIN incident_review_state r ON r.incident_id = i.incident_id
                WHERE r.visibility IN ('private_unreviewed', 'private_restricted')
                ORDER BY i.first_observed_ts DESC, i.incident_id ASC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                rec = json.loads(row["record_json"])
                out.append(
                    {
                        "incident_id": rec["incident_id"],
                        "title": rec["title"],
                        "protocol": rec["protocol"],
                        "chain": rec["chain"],
                        "status": rec["status"],
                        "provenance": rec["provenance"],
                        "first_observed_at": rec["first_observed_at"],
                        "record_sha256": rec["record_sha256"],
                        "evidence_count": len(rec.get("evidence") or ()),
                        "review_state": {
                            "incident_id": rec["incident_id"],
                            "visibility": row["visibility"],
                            "review_status": row["review_status"],
                            "reviewed_by": row["reviewed_by"],
                            "reviewed_at": row["reviewed_at"],
                            "rationale": row["rationale"],
                            "updated_at": row["updated_at"],
                        },
                    }
                )
            return out

    def list_review_audit_log(
        self,
        incident_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Return immutable review governance audit log entries, newest first."""
        lim = max(1, min(1000, int(limit)))
        with self._lock:
            if incident_id is not None:
                rows = self._conn.execute(
                    """
                    SELECT * FROM review_audit_log
                    WHERE incident_id = ?
                    ORDER BY created_at DESC, audit_id DESC
                    LIMIT ?
                    """,
                    (incident_id, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM review_audit_log
                    ORDER BY created_at DESC, audit_id DESC
                    LIMIT ?
                    """,
                    (lim,),
                ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Schema v5: Continual Intelligence Persistence (stdlib, zero import
    # coupling to intelligence/ package)
    # ------------------------------------------------------------------

    @staticmethod
    def _as_dict(obj: Any) -> dict[str, Any]:
        if hasattr(obj, "to_dict") and callable(obj.to_dict):
            return dict(obj.to_dict())
        if isinstance(obj, dict):
            return dict(obj)
        raise TypeError(f"Expected dict or object with to_dict(), got {type(obj).__name__}")

    def save_intelligence_baseline(self, baseline: Any) -> dict[str, Any]:
        d = self._as_dict(baseline)
        baseline_id = str(d["baseline_id"]).strip()
        scope = str(d.get("scope", "global")).strip()
        model_version = str(d.get("model_version", "0.5.0"))
        feature_schema = str(d.get("feature_schema", "default"))
        stats_obj = d.get("stats") if "stats" in d else json.loads(d["stats_json"]) if "stats_json" in d else {}
        stats_json = canonical_json(stats_obj).decode("utf-8")
        sample_count = int(d.get("sample_count", 0))
        updated_at = int(d.get("updated_at", int(time.time())))
        content_sha256 = str(d.get("content_sha256") or sha256_hex({
            "baseline_id": baseline_id,
            "scope": scope,
            "model_version": model_version,
            "feature_schema": feature_schema,
            "stats": stats_obj,
            "sample_count": sample_count,
        }))
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO intelligence_baselines (
                        baseline_id, scope, model_version, feature_schema,
                        stats_json, sample_count, updated_at, content_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(baseline_id) DO UPDATE SET
                        scope = excluded.scope,
                        model_version = excluded.model_version,
                        feature_schema = excluded.feature_schema,
                        stats_json = excluded.stats_json,
                        sample_count = excluded.sample_count,
                        updated_at = excluded.updated_at,
                        content_sha256 = excluded.content_sha256
                    """,
                    (
                        baseline_id,
                        scope,
                        model_version,
                        feature_schema,
                        stats_json,
                        sample_count,
                        updated_at,
                        content_sha256,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise
        return {
            "baseline_id": baseline_id,
            "scope": scope,
            "model_version": model_version,
            "feature_schema": feature_schema,
            "stats": stats_obj,
            "sample_count": sample_count,
            "updated_at": updated_at,
            "content_sha256": content_sha256,
        }

    def get_intelligence_baseline(self, baseline_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM intelligence_baselines WHERE baseline_id = ?",
                (baseline_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "baseline_id": str(row["baseline_id"]),
                "scope": str(row["scope"]),
                "model_version": str(row["model_version"]),
                "feature_schema": str(row["feature_schema"]),
                "stats": json.loads(row["stats_json"]),
                "sample_count": int(row["sample_count"]),
                "updated_at": int(row["updated_at"]),
                "content_sha256": str(row["content_sha256"]),
            }

    def record_intelligence_verdict(self, verdict: Any) -> dict[str, Any]:
        d = self._as_dict(verdict)
        verdict_id = str(d["verdict_id"]).strip()
        subject_id = str(d["subject_id"]).strip()
        observation_id = str(d["observation_id"]).strip()
        as_of_ts = int(d["as_of_ts"])
        model_bundle_id = str(d["model_bundle_id"]).strip()
        subsystem_verdicts = d.get("subsystem_verdicts") or {}
        disagreement = d.get("disagreement") or {}
        disagreement_score = float(disagreement.get("conflict_score", d.get("disagreement_score", 0.0)))
        ver_obj = d.get("verification") or {}
        if "verification_status" in d:
            ver_status = str(d["verification_status"])
        else:
            ver_status = "passed" if bool(ver_obj.get("passed", False)) else "failed"
        overall_risk = float(d.get("overall_risk_score", 0.0))
        overall_label = str(d.get("overall_label", "abstain"))
        verdict_sha = str(d.get("verdict_sha256") or sha256_hex(d))
        created_at = int(d.get("created_at", as_of_ts))
        stored_json = canonical_json(d).decode("utf-8")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO intelligence_verdicts (
                        verdict_id, subject_id, observation_id, as_of_ts,
                        model_bundle_id, subsystem_verdicts_json, disagreement_score,
                        disagreement_json, verification_status, overall_risk_score,
                        overall_label, verdict_sha256, verdict_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        verdict_id,
                        subject_id,
                        observation_id,
                        as_of_ts,
                        model_bundle_id,
                        canonical_json(subsystem_verdicts).decode("utf-8"),
                        disagreement_score,
                        canonical_json(disagreement).decode("utf-8"),
                        ver_status,
                        overall_risk,
                        overall_label,
                        verdict_sha,
                        stored_json,
                        created_at,
                    ),
                )
                self._conn.execute("COMMIT;")
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise
        return dict(d)

    def list_intelligence_verdicts(
        self,
        *,
        subject_id: str | None = None,
        model_bundle_id: str | None = None,
        as_of_ts: int | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if subject_id is not None:
            clauses.append("subject_id = ?")
            params.append(subject_id)
        if model_bundle_id is not None:
            clauses.append("model_bundle_id = ?")
            params.append(model_bundle_id)
        if as_of_ts is not None:
            clauses.append("as_of_ts <= ?")
            params.append(int(as_of_ts))
        sql = "SELECT verdict_json FROM intelligence_verdicts"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY as_of_ts DESC, verdict_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [json.loads(r["verdict_json"]) for r in rows]

    def save_semantic_memory_entry(self, entry: Any) -> dict[str, Any]:
        d = self._as_dict(entry)
        memory_id = str(d["memory_id"]).strip()
        memory_kind = str(d["memory_kind"]).strip()
        env_ids = d.get("source_envelope_ids") or ()
        source_envelope_id = d.get("source_envelope_id")
        if source_envelope_id is None and env_ids:
            source_envelope_id = str(env_ids[0])
        pub_t = int(d["publication_time"]) if d.get("publication_time") is not None else None
        obs_t = int(d.get("observation_time", 0))
        adj_id_raw = d.get("adjudication_id")
        adj_id = str(adj_id_raw).strip() if adj_id_raw is not None and str(adj_id_raw).strip() else None
        provenance = str(d.get("provenance", "verified_observation")).strip()
        adj_status = str(d.get("adjudication_status") or (
            "validated" if (adj_id is not None or provenance in {"confirmed_incident", "published_research", "verified_observation"})
            else "quarantined"
        )).strip()
        if adj_status == "validated" and adj_id is None and (
            provenance == "ai_hypothesis"
            or (memory_kind == "conceptual" and provenance in {"ai_hypothesis", "adjudicated_hypothesis"})
        ):
            raise ValueError(
                "admission gate: AI hypothesis or AI-derived conceptual memory cannot be validated without adjudication_id"
            )
        text = str(d["text"])
        features = d.get("observable_features") or d.get("features") or {}
        content_sha = str(d.get("content_sha256") or sha256_hex({
            "memory_id": memory_id,
            "memory_kind": memory_kind,
            "text": text,
            "provenance": provenance,
            "observation_time": obs_t,
            "publication_time": pub_t,
        }))
        created_at = int(d.get("created_ts", d.get("created_at", obs_t)))
        superseded_by = str(d["superseded_by"]) if d.get("superseded_by") is not None else None
        stored = dict(d)
        stored["adjudication_status"] = adj_status
        stored["adjudication_id"] = adj_id
        stored["content_sha256"] = content_sha
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO semantic_memory_entries (
                        memory_id, memory_kind, source_envelope_id, publication_time,
                        observation_time, adjudication_id, adjudication_status, provenance,
                        text, features_json, content_sha256, created_at, superseded_by, entry_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(memory_id) DO UPDATE SET
                        adjudication_id = excluded.adjudication_id,
                        adjudication_status = excluded.adjudication_status,
                        provenance = excluded.provenance,
                        superseded_by = excluded.superseded_by,
                        entry_json = excluded.entry_json
                    """,
                    (
                        memory_id,
                        memory_kind,
                        source_envelope_id,
                        pub_t,
                        obs_t,
                        adj_id,
                        adj_status,
                        provenance,
                        text,
                        canonical_json(features).decode("utf-8"),
                        content_sha,
                        created_at,
                        superseded_by,
                        canonical_json(stored).decode("utf-8"),
                    ),
                )
                self._conn.execute("COMMIT;")
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise
        return stored

    def list_semantic_memory_entries(
        self,
        *,
        memory_kind: str | None = None,
        as_of_ts: int | None = None,
        include_unvalidated: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if memory_kind is not None:
            clauses.append("memory_kind = ?")
            params.append(memory_kind)
        if not include_unvalidated:
            clauses.append("adjudication_status = 'validated'")
        if as_of_ts is not None:
            cutoff = int(as_of_ts)
            clauses.append("observation_time <= ?")
            params.append(cutoff)
            clauses.append(
                "((memory_kind = 'research' AND publication_time IS NOT NULL AND publication_time <= ?) "
                "OR (memory_kind != 'research' AND (publication_time IS NULL OR publication_time <= ?)))"
            )
            params.extend([cutoff, cutoff])
        sql = "SELECT entry_json FROM semantic_memory_entries"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY observation_time DESC, memory_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [json.loads(r["entry_json"]) for r in rows]

    def record_adjudication(self, record: Any) -> dict[str, Any]:
        d = self._as_dict(record)
        adjudication_id = str(d["adjudication_id"]).strip()
        verdict_id = str(d["verdict_id"]).strip()
        incident_id = str(d["incident_id"]).strip() if d.get("incident_id") is not None else None
        observation_id = str(d["observation_id"]).strip()
        decision = str(d["decision"]).strip()
        reviewer = str(d.get("reviewer_id") or d.get("reviewer") or "").strip()
        rationale = str(d["rationale"]).strip()
        ev_refs = list(d.get("verified_evidence_refs") or d.get("evidence_refs") or ())
        created_at = int(d.get("created_ts", d.get("created_at", int(time.time()))))
        adj_sha = str(d.get("adjudication_sha256") or sha256_hex({
            "adjudication_id": adjudication_id,
            "verdict_id": verdict_id,
            "observation_id": observation_id,
            "decision": decision,
            "reviewer": reviewer,
            "rationale": rationale,
            "evidence_refs": ev_refs,
            "created_at": created_at,
        }))
        stored = dict(d)
        stored["adjudication_sha256"] = adj_sha
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO adjudication_records (
                        adjudication_id, verdict_id, incident_id, observation_id,
                        decision, reviewer, rationale, evidence_refs_json,
                        created_at, adjudication_sha256, record_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        adjudication_id,
                        verdict_id,
                        incident_id,
                        observation_id,
                        decision,
                        reviewer,
                        rationale,
                        canonical_json(ev_refs).decode("utf-8"),
                        created_at,
                        adj_sha,
                        canonical_json(stored).decode("utf-8"),
                    ),
                )
                self._conn.execute("COMMIT;")
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise
        return stored

    def list_adjudications(
        self,
        *,
        verdict_id: str | None = None,
        observation_id: str | None = None,
        decision: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if verdict_id is not None:
            clauses.append("verdict_id = ?")
            params.append(verdict_id)
        if observation_id is not None:
            clauses.append("observation_id = ?")
            params.append(observation_id)
        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision)
        sql = "SELECT record_json FROM adjudication_records"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, adjudication_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [json.loads(r["record_json"]) for r in rows]

    def save_model_bundle(self, bundle: Any, *, artifact: dict[str, Any] | None = None) -> dict[str, Any]:
        d = self._as_dict(bundle)
        bundle_id = str(d["bundle_id"]).strip()
        version = str(d["version"]).strip()
        parent_id = str(d["parent_bundle_id"]).strip() if d.get("parent_bundle_id") is not None else None
        status = str(d.get("status", "candidate")).strip()
        cutoff_ts = int(d.get("training_cutoff_ts", 0))
        metrics = d.get("offline_eval_metrics") or d.get("metrics") or {}
        art = artifact if artifact is not None else (d.get("artifact") or d)
        manifest_sha = str(d.get("bundle_sha256") or d.get("manifest_sha256") or sha256_hex({
            "bundle_id": bundle_id,
            "version": version,
            "parent_bundle_id": parent_id,
            "training_cutoff_ts": cutoff_ts,
            "metrics": metrics,
        }))
        created_at = int(d.get("created_ts", d.get("created_at", int(time.time()))))
        promoted_raw = d.get("promoted_ts", d.get("promoted_at"))
        promoted_at = int(promoted_raw) if promoted_raw is not None else None
        rb_raw = d.get("rolled_back_ts", d.get("rolled_back_at"))
        rolled_back_at = int(rb_raw) if rb_raw is not None else None
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO model_bundles (
                        bundle_id, version, parent_bundle_id, status, training_cutoff_ts,
                        manifest_sha256, metrics_json, artifact_json,
                        created_at, promoted_at, rolled_back_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(bundle_id) DO UPDATE SET
                        status = excluded.status,
                        metrics_json = excluded.metrics_json,
                        artifact_json = excluded.artifact_json,
                        promoted_at = excluded.promoted_at,
                        rolled_back_at = excluded.rolled_back_at
                    """,
                    (
                        bundle_id,
                        version,
                        parent_id,
                        status,
                        cutoff_ts,
                        manifest_sha,
                        canonical_json(metrics).decode("utf-8"),
                        canonical_json(art).decode("utf-8"),
                        created_at,
                        promoted_at,
                        rolled_back_at,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise
        return {
            "bundle_id": bundle_id,
            "version": version,
            "parent_bundle_id": parent_id,
            "status": status,
            "training_cutoff_ts": cutoff_ts,
            "manifest_sha256": manifest_sha,
            "metrics": metrics,
            "artifact": art,
            "created_at": created_at,
            "promoted_at": promoted_at,
            "rolled_back_at": rolled_back_at,
        }

    def _row_to_bundle_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "bundle_id": str(row["bundle_id"]),
            "version": str(row["version"]),
            "parent_bundle_id": str(row["parent_bundle_id"]) if row["parent_bundle_id"] is not None else None,
            "status": str(row["status"]),
            "training_cutoff_ts": int(row["training_cutoff_ts"]),
            "manifest_sha256": str(row["manifest_sha256"]),
            "metrics": json.loads(row["metrics_json"]),
            "artifact": json.loads(row["artifact_json"]),
            "created_at": int(row["created_at"]),
            "promoted_at": int(row["promoted_at"]) if row["promoted_at"] is not None else None,
            "rolled_back_at": int(row["rolled_back_at"]) if row["rolled_back_at"] is not None else None,
        }

    def get_model_bundle(self, bundle_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM model_bundles WHERE bundle_id = ?",
                (bundle_id,),
            ).fetchone()
            return self._row_to_bundle_dict(row) if row is not None else None

    def list_model_bundles(
        self,
        *,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        sql = "SELECT * FROM model_bundles"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, bundle_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._row_to_bundle_dict(r) for r in rows]

    def get_active_model_bundle(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM model_bundles
                WHERE status = 'active'
                ORDER BY COALESCE(promoted_at, created_at) DESC, bundle_id DESC
                LIMIT 1
                """
            ).fetchone()
            return self._row_to_bundle_dict(row) if row is not None else None

    def record_model_promotion_log(self, entry: Any) -> dict[str, Any]:
        d = self._as_dict(entry)
        log_id = str(d.get("log_id") or f"promo-{uuid.uuid4().hex[:12]}").strip()
        bundle_id = str(d["bundle_id"]).strip()
        action = str(d["action"]).strip()
        actor = str(d["actor"]).strip()
        reason = str(d["reason"]).strip()
        metrics_snap = d.get("metrics_snapshot") or d.get("metrics") or {}
        created_at = int(d.get("created_at", d.get("timestamp", int(time.time()))))
        log_sha = str(d.get("log_sha256") or sha256_hex({
            "log_id": log_id,
            "bundle_id": bundle_id,
            "action": action,
            "actor": actor,
            "reason": reason,
            "metrics_snapshot": metrics_snap,
            "created_at": created_at,
        }))
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO model_promotions_log (
                        log_id, bundle_id, action, actor, reason,
                        metrics_snapshot_json, created_at, log_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        log_id,
                        bundle_id,
                        action,
                        actor,
                        reason,
                        canonical_json(metrics_snap).decode("utf-8"),
                        created_at,
                        log_sha,
                    ),
                )
                self._conn.execute("COMMIT;")
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise _translate_sqlite_error(exc) from exc
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise
        return {
            "log_id": log_id,
            "bundle_id": bundle_id,
            "action": action,
            "actor": actor,
            "reason": reason,
            "metrics_snapshot": metrics_snap,
            "created_at": created_at,
            "log_sha256": log_sha,
        }

    def list_model_promotion_logs(
        self,
        *,
        bundle_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if bundle_id is not None:
            sql = """
                SELECT * FROM model_promotions_log
                WHERE bundle_id = ?
                ORDER BY created_at DESC, log_id ASC
                LIMIT ?
            """
            params: tuple[Any, ...] = (bundle_id, max(1, min(int(limit), 1000)))
        else:
            sql = """
                SELECT * FROM model_promotions_log
                ORDER BY created_at DESC, log_id ASC
                LIMIT ?
            """
            params = (max(1, min(int(limit), 1000)),)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [
                {
                    "log_id": str(r["log_id"]),
                    "bundle_id": str(r["bundle_id"]),
                    "action": str(r["action"]),
                    "actor": str(r["actor"]),
                    "reason": str(r["reason"]),
                    "metrics_snapshot": json.loads(r["metrics_snapshot_json"]),
                    "created_at": int(r["created_at"]),
                    "log_sha256": str(r["log_sha256"]),
                }
                for r in rows
            ]

    def export_evidence_bundle(self, incident_id: str) -> dict[str, Any]:
        """Export a canonical SHA-256 content-pinned downloadable verification bundle."""
        with self._lock:
            incident = self.get_incident(incident_id)
            revisions = [r.to_dict() for r in self.list_revisions(incident_id)]
            evidence = [e.to_dict() for e in self.list_evidence(incident_id)]
            observations = [o.to_dict() for o in self.list_observations(incident_id)]
            alerts = [a.to_dict() for a in self.list_alerts(incident_id)]
            review_state = self.get_review_state(incident_id)
            audit_log = self.list_review_audit_log(incident_id=incident_id, limit=500)

            # Collect linked envelopes (matching incident_id in payload, source_ref, or obs evidence ids)
            ev_ids = {e["evidence_id"] for e in evidence}
            obs_ids = {o["observation_id"] for o in observations}
            all_envs = self.list_evidence_envelopes()
            linked_envelopes = [
                env.to_dict()
                for env in all_envs
                if (
                    env.payload.get("incident_id") == incident_id
                    or env.evidence_id in ev_ids
                    or any(oid in env.evidence_id for oid in obs_ids)
                    or incident_id in env.source_reference
                )
            ]

            body = {
                "schema_version": EVIDENCE_BUNDLE_VERSION,
                "incident_id": incident_id,
                "incident": incident.to_dict(),
                "revisions": revisions,
                "evidence": evidence,
                "observations": observations,
                "alerts": alerts,
                "evidence_envelopes": linked_envelopes,
                "review_state": review_state,
                "review_audit_log": audit_log,
            }
            bundle_sha = sha256_hex(body)
            return {**body, "bundle_sha256": bundle_sha}


def verify_evidence_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Verify SHA-256 content pins across an exported ``evidence-bundle/1`` dict."""
    errors: list[str] = []
    checked = 0
    if not isinstance(bundle, dict):
        return {"valid": False, "kind": EVIDENCE_BUNDLE_VERSION, "checked_pins": 0, "errors": ["bundle must be a JSON object"]}
    if bundle.get("schema_version") != EVIDENCE_BUNDLE_VERSION:
        errors.append(f"unexpected schema_version: {bundle.get('schema_version')!r}")

    claimed_sha = bundle.get("bundle_sha256")
    body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    checked += 1
    if not isinstance(claimed_sha, str) or sha256_hex(body) != claimed_sha:
        errors.append("bundle_sha256 mismatch")

    inc = bundle.get("incident")
    if isinstance(inc, dict):
        checked += 1
        if not verify_record_pin(inc):
            errors.append("incident record_sha256 pin mismatch")
    else:
        errors.append("missing incident object")

    for idx, env in enumerate(bundle.get("evidence_envelopes") or ()):
        checked += 1
        if not isinstance(env, dict) or not verify_envelope_integrity(env):
            errors.append(f"evidence_envelopes[{idx}] integrity check failed")

    for idx, entry in enumerate(bundle.get("review_audit_log") or ()):
        if not isinstance(entry, dict):
            errors.append(f"review_audit_log[{idx}] must be an object")
            continue
        checked += 1
        entry_sha = entry.get("audit_sha256")
        entry_body = {k: v for k, v in entry.items() if k != "audit_sha256"}
        if not isinstance(entry_sha, str) or sha256_hex(entry_body) != entry_sha:
            errors.append(f"review_audit_log[{idx}] audit_sha256 mismatch")

    return {
        "valid": len(errors) == 0,
        "kind": EVIDENCE_BUNDLE_VERSION,
        "checked_pins": checked,
        "errors": errors,
    }


