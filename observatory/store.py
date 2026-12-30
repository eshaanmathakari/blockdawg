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
from typing import Any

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
    verify_record_pin,
)
from observatory.knowledge_graph import (
    GraphSnapshot,
    TemporalKnowledgeGraph,
    build_corpus_graph,
)

CURRENT_SCHEMA_VERSION = 2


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
            return self.schema_version()

    def rollback_to(self, target_version: int) -> int:
        """Roll back schema migrations down to ``target_version``."""
        target = int(target_version)
        if target < 0 or target > CURRENT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported rollback target {target}; expected 0..{CURRENT_SCHEMA_VERSION}")
        with self._lock:
            current = self.schema_version()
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

    def _save_incident_in_tx(
        self,
        record: IncidentRecord,
        *,
        expected_parent_revision_id: str | None = None,
        expected_record_sha256: str | None = None,
    ) -> IncidentRecord:
        """Internal transactional incident write (caller holds lock + BEGIN IMMEDIATE)."""
        if not verify_record_pin(record):
            raise ValueError(f"Refusing to persist incident {record.incident_id!r} with invalid record_sha256 pin")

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
    ) -> IncidentRecord:
        """Persist a new incident or atomically append a revision under OCC."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                result = self._save_incident_in_tx(
                    record,
                    expected_parent_revision_id=expected_parent_revision_id,
                    expected_record_sha256=expected_record_sha256,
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
                    saved = self._save_incident_in_tx(to_save)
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
    ) -> list[IncidentRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if chain:
            clauses.append("LOWER(chain) = LOWER(?)")
            params.append(chain)
        if status:
            clauses.append("LOWER(status) = LOWER(?)")
            params.append(status)
        if vector_id:
            clauses.append("primary_vector = ?")
            params.append(vector_id)
        if provenance:
            clauses.append("provenance = ?")
            params.append(provenance)
        if as_of_ts is not None:
            clauses.append("first_observed_ts <= ?")
            params.append(int(as_of_ts))
        if search:
            clauses.append("(LOWER(title) LIKE ? OR LOWER(protocol) LIKE ? OR LOWER(incident_id) LIKE ?)")
            pat = f"%{search.lower()}%"
            params.extend([pat, pat, pat])

        sql = "SELECT record_json FROM incidents"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY first_observed_ts DESC, incident_id ASC"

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
