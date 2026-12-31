"""Exercise private API requests and restore a live Observatory WAL database."""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from backend.production import create_app
from backend.snapshots import probe, snapshot, verify
from observatory.store import ObservatoryStore


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "incident #1.db"

    def test_live_snapshot_and_restore(self):
        store = ObservatoryStore(self.db)
        self.addCleanup(store.close)
        store.seed_demo_corpus()
        self.assertTrue(probe(self.db))
        self.assertTrue(Path(str(self.db) + "-wal").exists())
        backup = self.root / "backup.db"
        counts = snapshot(self.db, backup)
        self.assertGreater(counts["incidents"], 0)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(verify(self.db), counts)
        with self.assertRaises(FileExistsError):
            snapshot(self.db, backup)
        restored = self.root / "restored.db"
        self.assertEqual(snapshot(backup, restored), counts)
        self.assertTrue(probe(restored))
        with closing(sqlite3.connect(restored)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.assertFalse(probe(restored))
            db.rollback()

    def test_missing_invalid_and_stale_sidecar(self):
        target = self.root / "target.db"
        self.assertFalse(probe(self.db))
        with self.assertRaises(sqlite3.Error):
            snapshot(self.db, target)
        self.assertFalse(self.db.exists())
        self.db.write_bytes(b"invalid database")
        self.assertFalse(probe(self.db))
        with self.assertRaises(sqlite3.Error):
            snapshot(self.db, target)
        self.assertFalse(target.exists())
        Path(str(target) + "-wal").touch()
        with self.assertRaises(FileExistsError):
            snapshot(self.db, target)

    def test_configuration_fails_closed(self):
        for token, admin, demo, path in [
            ("", "", "", self.db), ("x" * 32, "x" * 32, "", self.db),
            ("x" * 32, "", "yes", self.db), ("x" * 32, "", "", ":memory:"),
        ]:
            with patch.dict(os.environ, {
                "BLOCKDAWG_ACCESS_TOKEN": token, "BLOCKDAWG_ADMIN_TOKEN": admin,
                "BLOCKDAWG_SEED_DEMO": demo, "BLOCKDAWG_OBSERVATORY_DB": str(path),
            }), self.assertRaises(RuntimeError):
                create_app()
        self.assertFalse(self.db.exists())

    def test_real_app(self):
        # Isolate the application's process-wide default SQLite connection.
        subprocess.run([sys.executable, "-m", "backend.test_production", "--smoke"],
                       cwd=Path(__file__).resolve().parents[1], check=True, timeout=60,
                       env={**os.environ, "BLOCKDAWG_OBSERVATORY_DB": str(self.db),
                            "BLOCKDAWG_ACCESS_TOKEN": "x" * 32, "BLOCKDAWG_ADMIN_TOKEN": "",
                            "BLOCKDAWG_SEED_DEMO": "0"})


async def smoke():
    app = create_app()
    key = (b"x-blockdawg-access", b"x" * 32)

    async def request(path, expected, headers=(), method="GET"):
        messages = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            messages.append(message)

        await app({"type": "http", "method": method, "path": path, "query_string": b"",
                   "headers": list(headers), "scheme": "http", "http_version": "1.1",
                   "server": ("localhost", 8000), "client": ("127.0.0.1", 1234)},
                  receive, send)
        start = messages[0]
        assert start["status"] == expected, (path, start)
        assert dict(start["headers"])[b"x-request-id"]
        assert dict(start["headers"])[b"cache-control"] == b"no-store"
        return json.loads(b"".join(m["body"] for m in messages[1:]))

    await request("/health", 200)
    assert await request("/ready", 200) == {"ready": True}
    await request("/docs", 403)
    path = "/api/v2/observatory/incidents"
    await request(path, 403)
    await request(path, 403, [key, key])
    await request(path, 403, [(key[0], b"wrong")])
    await request(path, 200, [key])
    await request("/api/v2/observatory/demo/seed", 403, [key], "POST")
    with closing(sqlite3.connect(app.database)) as db:
        db.execute("BEGIN IMMEDIATE")
        assert await request("/ready", 503) == {"ready": False}
        await request("/health", 200)


if __name__ == "__main__":
    if "--smoke" in sys.argv:
        asyncio.run(smoke())
    else:
        unittest.main()
