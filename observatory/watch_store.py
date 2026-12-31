"""Durable, local read-only trace watches and append-only observation alerts."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time


class WatchStore:
    def __init__(self, trace_store):
        self.store = trace_store
        self._stop = threading.Event()
        self._worker = None

    def get(self, jid):
        with self.store.lock:
            r = self.store.db.execute(
                "SELECT node_ids_json,active FROM trace_watches WHERE job_id=?", (jid,)
            ).fetchone()
            return (
                {"active": bool(r[1]), "node_ids": json.loads(r[0])}
                if r
                else {"active": False, "node_ids": []}
            )

    def put(self, jid, node_ids):
        now = time.time()
        with self.store.lock:
            self.store.db.execute(
                "INSERT INTO trace_watches VALUES(?,?,1,?,?) ON CONFLICT(job_id) DO UPDATE SET node_ids_json=excluded.node_ids_json,active=1,updated=excluded.updated",
                (jid, json.dumps(node_ids), now, now),
            )

    def delete(self, jid):
        with self.store.lock:
            self.store.db.execute(
                "UPDATE trace_watches SET active=0,updated=? WHERE job_id=?",
                (time.time(), jid),
            )

    def baseline(self, jid, dag, node_ids):
        # Existing observations at subscription time are context, not new alerts.
        with self.store.lock:
            for e in (dag or {}).get("edges", []):
                if (
                    e.get("source_node_id") in node_ids
                    or e.get("target_node_id") in node_ids
                ):
                    self.store.db.execute(
                        "INSERT OR IGNORE INTO trace_watch_seen VALUES(?,?)",
                        (jid, "tx:" + str(e.get("tx_hash")).lower()),
                    )

    def observe(self, jid, dag):
        events = []
        with self.store.lock:
            w = self.store.db.execute(
                "SELECT node_ids_json,active FROM trace_watches WHERE job_id=?", (jid,)
            ).fetchone()
            if not w or not w[1]:
                return events
            nodes = set(json.loads(w[0]))
            # Only actual live job DAG edges. Synthetic fixtures and inferred/non-tx edges are ignored.
            job = self.store.db.execute(
                "SELECT request_json FROM trace_jobs WHERE job_id=?", (jid,)
            ).fetchone()
            req = json.loads(job[0]) if job else {}
            if (
                req.get("mode") != "live"
                or (dag or {}).get("provenance_class") == "synthetic_fixture"
            ):
                return events
            exchanges = {
                n["node_id"]
                for n in dag.get("nodes", [])
                if n.get("entity_class") in ("cex_deposit", "cex_hot_wallet")
            }
            mapping = {
                "dex_swap": "dex_swap_detected",
                "bridge_in": "bridge_exit_detected",
            }
            for e in (dag or {}).get("edges", []):
                if (
                    e.get("source_node_id") not in nodes
                    and e.get("target_node_id") not in nodes
                ):
                    continue
                tx = e.get("tx_hash")
                et = (
                    "cex_deposit_detected"
                    if e.get("target_node_id") in exchanges
                    else mapping.get(e.get("leg_type"))
                )
                if not tx or not et:
                    continue
                key = "tx:" + str(tx).lower()
                cur = self.store.db.execute(
                    "INSERT OR IGNORE INTO trace_watch_seen VALUES(?,?)", (jid, key)
                )
                if cur.rowcount:
                    node = (
                        e.get("target_node_id")
                        if e.get("target_node_id") in nodes
                        else e.get("source_node_id")
                    )
                    self.store.db.execute(
                        "INSERT INTO trace_watch_alerts(job_id,event_type,node_id,tx_hash,created) VALUES(?,?,?,?,?)",
                        (jid, et, node, tx, time.time()),
                    )
                    events.append({"event_type": et, "node_id": node, "tx_hash": tx})
        return events

    def alerts_after(self, jid, last_id=0):
        with self.store.lock:
            return [
                {"id": r[0], "event_type": r[1], "node_id": r[2], "tx_hash": r[3]}
                for r in self.store.db.execute(
                    "SELECT alert_id,event_type,node_id,tx_hash FROM trace_watch_alerts WHERE job_id=? AND alert_id>? ORDER BY alert_id",
                    (jid, last_id),
                )
            ]

    def latest_id(self, jid):
        with self.store.lock:
            r = self.store.db.execute(
                "SELECT COALESCE(MAX(alert_id),0) FROM trace_watch_alerts WHERE job_id=?",
                (jid,),
            ).fetchone()
            return r[0]

    def watched_nodes(self, jid, dag):
        w = self.get(jid)
        by_id = {n.get("node_id"): n for n in (dag or {}).get("nodes", [])}
        return [by_id[n] for n in w["node_ids"] if n in by_id] if w["active"] else []

    def cursor(self, jid, node_id, default):
        with self.store.lock:
            r = self.store.db.execute(
                "SELECT block_number FROM trace_watch_cursor WHERE job_id=? AND node_id=?",
                (jid, node_id),
            ).fetchone()
            return r[0] if r else default

    def set_cursor(self, jid, node_id, block):
        with self.store.lock:
            self.store.db.execute(
                "INSERT INTO trace_watch_cursor VALUES(?,?,?) ON CONFLICT(job_id,node_id) DO UPDATE SET block_number=MAX(block_number,excluded.block_number)",
                (jid, node_id, block),
            )

    def append_observation(
        self, jid, node_id, tx_hash, event_type="dormant_funds_moved"
    ):
        with self.store.lock:
            watch = self.store.db.execute(
                "SELECT active,node_ids_json FROM trace_watches WHERE job_id=?", (jid,)
            ).fetchone()
            if not watch or not watch[0] or node_id not in json.loads(watch[1]):
                return None
            tx_hash = str(tx_hash).lower()
            cur = self.store.db.execute(
                "INSERT OR IGNORE INTO trace_watch_seen VALUES(?,?)",
                (jid, "tx:" + tx_hash),
            )
            if not cur.rowcount:
                return None
            self.store.db.execute(
                "INSERT INTO trace_watch_alerts(job_id,event_type,node_id,tx_hash,created) VALUES(?,?,?,?,?)",
                (jid, event_type, node_id, tx_hash, time.time()),
            )
            r = self.store.db.execute("SELECT last_insert_rowid()").fetchone()
            return {
                "id": r[0],
                "event_type": event_type,
                "node_id": node_id,
                "tx_hash": tx_hash,
            }

    def record_rows(self, jid, node, rows):
        """One durable alert per transaction, preferring specific events."""
        ranked = {
            "cex_deposit_detected": 0,
            "bridge_exit_detected": 1,
            "dex_swap_detected": 2,
        }
        for row in sorted(rows, key=lambda r: ranked.get(r.get("event_type"), 3)):
            kind = row.get("event_type")
            if not kind and row["from_address"] == node["address"].lower():
                kind = "dormant_funds_moved"
            if kind and row.get("tx_hash"):
                self.append_observation(jid, node["node_id"], row["tx_hash"], kind)

    def _active(self):
        # Only the eight most recently subscribed live jobs are eligible.
        with self.store.lock:
            return [
                r[0]
                for r in self.store.db.execute("""
                SELECT w.job_id FROM trace_watches AS w JOIN trace_jobs AS j
                ON j.job_id=w.job_id WHERE w.active=1 AND j.dag_json IS NOT NULL
                AND json_extract(j.request_json,'$.mode')='live'
                ORDER BY w.updated DESC,w.job_id LIMIT 8
            """)
            ]

    def _poll_one(self, jid, index):
        from tracer.live_watch import poll_node

        job = self.store.get(jid)
        dag = (job or {}).get("dag")
        if not dag or dag.get("provenance_class") == "synthetic_fixture":
            return False
        nodes = self.watched_nodes(jid, dag)
        if not nodes:
            return False
        node = nodes[index % len(nodes)]
        nid = node["node_id"]
        default = max(
            (
                e["block_number"]
                for e in dag["edges"]
                if nid in (e.get("source_node_id"), e.get("target_node_id"))
            ),
            default=0,
        )
        after = self.cursor(jid, nid, default)
        rows, end, gap = poll_node(node, after, cancelled=self._stop.is_set)
        if self._stop.is_set():
            return False
        if gap:
            logging.getLogger(__name__).warning(
                "Background watch coverage gap: %s", gap
            )
        self.record_rows(jid, node, rows)
        if end > after:
            self.set_cursor(jid, nid, end)
        return True

    def _loop(self):
        turn = 0
        idle_since = time.monotonic()
        while not self._stop.is_set():
            try:
                active = self._active()
                if active and self._poll_one(
                    active[turn % len(active)], turn // len(active)
                ):
                    idle_since = time.monotonic()
                elif time.monotonic() - idle_since >= 120:
                    return
                turn += 1
            except sqlite3.ProgrammingError:
                # A closed local store ends the worker.
                return
            if self._stop.wait(30):
                return

    def start_background(self):
        """Explicit opt-in only. At most one poll per 30s per store."""
        with self.store.lock:
            if self._worker and self._worker.is_alive():
                return False
            self._stop.clear()
            self._worker = threading.Thread(
                target=self._loop, name="trace-watch", daemon=True
            )
            self._worker.start()
            return True

    def stop_background(self):
        self._stop.set()
        worker = self._worker
        if worker and worker is not threading.current_thread():
            worker.join(timeout=10)
