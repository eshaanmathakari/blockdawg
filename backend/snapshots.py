"""SQLite online backup and offline restore drills for Observatory."""
from __future__ import annotations

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
import time

_TABLES = ("incidents", "revisions", "evidence", "observations", "alerts", "review_audit_log")


def _open(path: Path, mode: str):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=1)


def _schema(db):
    for name in _TABLES:
        db.execute(f"SELECT 1 FROM {name} LIMIT 0")


def probe(path: Path) -> bool:
    """Check schema and writer availability without creating a missing database."""
    try:
        with closing(_open(path, "rw")) as db:
            db.execute("BEGIN IMMEDIATE")
            _schema(db)
            db.rollback()
        return True
    except (sqlite3.Error, OSError):
        return False


def verify(path: Path) -> dict[str, int]:
    with closing(_open(path, "ro")) as db:
        db.execute("BEGIN")
        _schema(db)
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("SQLite foreign key check failed")
        return {name: db.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0] for name in _TABLES}


def snapshot(source: Path, destination: Path) -> dict[str, int]:
    """Publish a verified standalone file atomically, never replacing existing state."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        if os.path.lexists(str(destination) + suffix):
            raise FileExistsError("Choose a fresh destination without SQLite sidecars")
    deadline = time.monotonic() + 300

    def progress(status, remaining, total):
        if time.monotonic() > deadline:
            raise TimeoutError("SQLite snapshot exceeded five minutes")

    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        temp = Path(work) / "snapshot.db"
        temp.touch(mode=0o600)
        with closing(_open(source, "ro")) as src, closing(_open(temp, "rw")) as dst:
            _schema(src)
            src.backup(dst, pages=256, progress=progress)
            dst.execute("PRAGMA journal_mode=DELETE")
        counts = verify(temp)
        with temp.open("rb") as handle:
            os.fsync(handle.fileno())
        os.link(temp, destination)
        directory = os.open(destination.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?", help="omit to verify only")
    args = parser.parse_args()
    print(verify(args.source) if args.destination is None else snapshot(args.source, args.destination))


if __name__ == "__main__":
    main()
