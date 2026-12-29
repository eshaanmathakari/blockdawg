"""Thread-safe SQLite-backed persistence store for BlockDawg Observatory.

Pure Python 3.12 stdlib (``sqlite3``). Supports ``:memory:`` mode for tests and
file-backed paths for the server. Auto-seeds the curated corpus idempotently
when initialized empty (controllable via ``auto_seed=True``).
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    EvidenceItem,
    IncidentRecord,
    RevisionEntry,
    canonical_json,
    verify_record_pin,
)
from observatory.knowledge_graph import (
    GraphSnapshot,
    TemporalKnowledgeGraph,
    build_corpus_graph,
)


class IncidentNotFoundError(KeyError):
    """Raised when an incident_id does not exist in ObservatoryStore."""


class ObservatoryStore:
    """Thread-safe SQLite store for incidents, revisions, evidence, and graph snapshots."""

    def __init__(self, db_path: str | Path = ":memory:", *, auto_seed: bool = True) -> None:
        self._lock = threading.RLock()
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;") if self.db_path != ":memory:" else None
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()
        if auto_seed:
            self.seed_corpus_if_empty()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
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
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def seed_corpus_if_empty(self) -> int:
        """Idempotently load the curated seed corpus only if no incidents exist."""
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            if count > 0:
                return 0
            seeded = build_seed_corpus()
            for inc in seeded:
                self.save_incident(inc)
            # Persist a baseline full graph snapshot for fast initial reads
            if seeded:
                kg = build_corpus_graph(seeded)
                max_ts = max(
                    max(i.first_observed_ts, i.revisions[-1].timestamp_ts if i.revisions else i.first_observed_ts)
                    for i in seeded
                )
                self.save_graph_snapshot("corpus-baseline", kg.snapshot_as_of(max_ts))
            return len(seeded)

    def save_incident(self, record: IncidentRecord) -> IncidentRecord:
        """Upsert an IncidentRecord together with its revisions and evidence rows."""
        if not verify_record_pin(record):
            raise ValueError(f"Refusing to persist incident {record.incident_id!r} with invalid record_sha256 pin")

        primary_vec = next(
            (v.vector_id for v in record.attack_vectors if v.primary),
            record.attack_vectors[0].vector_id if record.attack_vectors else "unknown_anomalous_behavior",
        )
        record_json = canonical_json(record.to_dict()).decode("utf-8")

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, title, protocol, chain, status, provenance,
                    first_observed_ts, first_observed_at, primary_vector, record_sha256, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    title=excluded.title,
                    protocol=excluded.protocol,
                    chain=excluded.chain,
                    status=excluded.status,
                    provenance=excluded.provenance,
                    first_observed_ts=excluded.first_observed_ts,
                    first_observed_at=excluded.first_observed_at,
                    primary_vector=excluded.primary_vector,
                    record_sha256=excluded.record_sha256,
                    record_json=excluded.record_json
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
                ),
            )
            for rev in record.revisions:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO revisions (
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
                    INSERT OR REPLACE INTO evidence (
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
            self._conn.commit()
        return record

    def get_incident(self, incident_id: str) -> IncidentRecord:
        with self._lock:
            row = self._conn.execute(
                "SELECT record_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                raise IncidentNotFoundError(f"Incident not found: {incident_id}")
            return IncidentRecord.from_dict(json.loads(row["record_json"]))

    def delete_incident(self, incident_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM incidents WHERE incident_id = ?", (incident_id,))
            self._conn.commit()
            return cur.rowcount > 0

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
            return [IncidentRecord.from_dict(json.loads(r["record_json"])) for r in rows]

    def list_revisions(self, incident_id: str) -> list[RevisionEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT revision_json FROM revisions WHERE incident_id = ? ORDER BY timestamp_ts ASC, revision_id ASC",
                (incident_id,),
            ).fetchall()
            if not rows:
                # Verify incident exists so callers get clean 404 semantics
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
            self._conn.commit()

    def get_graph_snapshot(self, snapshot_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT snapshot_json FROM graph_snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
            return json.loads(row["snapshot_json"]) if row is not None else None

    def build_graph(self, *, add_similarity_edges: bool = True) -> TemporalKnowledgeGraph:
        """Build the live TemporalKnowledgeGraph across all stored incidents."""
        return build_corpus_graph(self.list_incidents(), add_similarity_edges=add_similarity_edges)
