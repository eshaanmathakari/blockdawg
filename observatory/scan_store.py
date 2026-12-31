"""Local evidence history. Identical evidence reuses its immutable record."""

import json
import time
import uuid

from scanner.live_schema import verify
from tracer.dag_schema import canonical


class ScanStore:
    def __init__(self, path):
        from observatory.store import ObservatoryStore

        self.owner = ObservatoryStore(path)
        self.lock = self.owner._lock
        self.db = self.owner._conn

    def save(self, report):
        body = canonical(verify(report)).decode()
        sha = report["content_sha256"]
        jid = str(uuid.uuid4())
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                "INSERT OR IGNORE INTO scan_reports VALUES(?,?)", (sha, body)
            )
            self.db.execute(
                "INSERT INTO scan_jobs VALUES(?,?,?)", (jid, sha, time.time_ns())
            )
        return jid

    def recent(self):
        with self.lock:
            return [
                {"job_id": jid, "status": "completed", "content_sha256": sha}
                for jid, sha in self.db.execute(
                    "SELECT job_id,latest_report_sha256 FROM scan_jobs ORDER BY created_at DESC LIMIT 50"
                )
            ]

    def get(self, jid):
        with self.lock:
            row = self.db.execute(
                """SELECT content_sha256,report_json FROM scan_reports
                JOIN scan_jobs ON latest_report_sha256=content_sha256 WHERE job_id=?""",
                (jid,),
            ).fetchone()
        if not row:
            return None
        report = verify(json.loads(row[1]))
        if report["content_sha256"] != row[0]:
            raise ValueError("report index mismatch")
        return {"job_id": jid, "status": "completed", "report": report}
