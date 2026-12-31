"""Durable local job, snapshot, and annotation storage for trace investigations."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any


class TraceStore:
    VERSION = 6

    def __init__(self, path: str | Path | None = None) -> None:
        if path is None:
            import os

            path = os.getenv("BLOCKDAWG_OBSERVATORY_DB") or str(
                Path(__file__).resolve().parents[1] / "data" / "observatory.db"
            )
        self.path = str(path)
        from observatory.store import ObservatoryStore

        self._observatory = ObservatoryStore(self.path)
        self.lock = self._observatory._lock
        self.db = self._observatory._conn

    def migrate(self) -> None:
        self._observatory.migrate(self.VERSION)

    def recover_interrupted(self):
        """The local runner has one process. Retain interrupted jobs for expansion."""
        with self.lock:
            self.db.execute(
                "UPDATE trace_jobs SET status='cancelled',error='worker restarted',version=version+1 WHERE status IN ('running','queued')"
            )

    def create_job(self, request: dict[str, Any]) -> str:
        jid = str(uuid.uuid4())
        now = time.time()
        with self.lock:
            self.db.execute(
                "INSERT INTO trace_jobs VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    jid,
                    json.dumps(request, sort_keys=True),
                    "queued",
                    "{}",
                    None,
                    None,
                    0,
                    now,
                    now,
                ),
            )
        return jid

    def get(self, jid: str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute(
                "SELECT * FROM trace_jobs WHERE job_id=?", (jid,)
            ).fetchone()
            if not r:
                return None
            out = dict(r)
            out["request"] = json.loads(out.pop("request_json"))
            out["progress"] = json.loads(out.pop("progress_json"))
            out["dag"] = json.loads(out["dag_json"]) if out["dag_json"] else None
            out.pop("dag_json")
            return out

    def list(self) -> list[dict[str, Any]]:
        with self.lock:
            return [
                dict(
                    job_id=r[0],
                    request=json.loads(r[1]),
                    status=r[2],
                    created=r[3],
                    updated=r[4],
                    version=r[5],
                )
                for r in self.db.execute(
                    "SELECT job_id, request_json,status,created,updated,version FROM trace_jobs ORDER BY created DESC"
                )
            ]

    def update(
        self, jid, status, *, dag=None, error=None, progress=None, expected_version=None
    ):
        with self.lock:
            row = self.db.execute(
                "SELECT version FROM trace_jobs WHERE job_id=?", (jid,)
            ).fetchone()
            if not row:
                raise KeyError(jid)
            if expected_version is not None and row[0] != expected_version:
                raise ValueError("stale trace job version")
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    "UPDATE trace_jobs SET status=?,dag_json=COALESCE(?,dag_json),error=?,progress_json=COALESCE(?,progress_json),version=version+1,updated=? WHERE job_id=? AND version=?",
                    (
                        status,
                        json.dumps(dag, sort_keys=True) if dag is not None else None,
                        error,
                        json.dumps(progress, sort_keys=True)
                        if progress is not None
                        else None,
                        time.time(),
                        jid,
                        row[0],
                    ),
                )
                if cur.rowcount != 1:
                    raise ValueError("stale trace job version")
                if dag is not None:
                    sid = str(uuid.uuid4())
                    self.db.execute(
                        "INSERT INTO trace_snapshots VALUES(?,?,?,?,?)",
                        (
                            sid,
                            jid,
                            dag.get("content_sha256", ""),
                            json.dumps(dag, sort_keys=True),
                            time.time(),
                        ),
                    )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def annotate(self, jid, node, kind, value):
        aid = str(uuid.uuid4())
        with self.lock:
            self.db.execute(
                "INSERT INTO trace_annotations VALUES(?,?,?,?,?,?)",
                (aid, jid, node, kind, value, time.time()),
            )
        return {
            "annotation_id": aid,
            "job_id": jid,
            "node_id": node,
            "kind": kind,
            "value": value,
        }

    def annotations(self, jid):
        with self.lock:
            return [
                dict(r)
                for r in self.db.execute(
                    "SELECT * FROM trace_annotations WHERE job_id=? ORDER BY created",
                    (jid,),
                )
            ]

    def snapshot(self, jid, digest, packet):
        sid = str(uuid.uuid4())
        with self.lock:
            self.db.execute(
                "INSERT INTO freeze_packets VALUES(?,?,?,?,?)",
                (sid, jid, digest, json.dumps(packet, sort_keys=True), time.time()),
            )
        return sid

    def close(self):
        self._observatory.close()
