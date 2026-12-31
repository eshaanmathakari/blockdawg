"""Ephemeral Uvicorn integration test for the local trace workspace."""

import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from fastapi import FastAPI
import uvicorn
from backend.trace_api import TraceAPI, create_trace_router
from observatory.trace_store import TraceStore


class TraceAPITests(unittest.TestCase):
    def test_uvicorn_trace_lifecycle(self):
        old_local = os.environ.get("BLOCKDAWG_LOCAL_TRACE")
        old_db = os.environ.get("BLOCKDAWG_OBSERVATORY_DB")
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["BLOCKDAWG_LOCAL_TRACE"] = "1"
            os.environ["BLOCKDAWG_OBSERVATORY_DB"] = str(Path(tmp) / "obs.sqlite")
            app = FastAPI()
            api = TraceAPI(TraceStore())
            app.include_router(create_trace_router(api))
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()
            server = uvicorn.Server(
                uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
            )
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            root = f"http://127.0.0.1:{port}/api/v2/observatory/trace"
            host = {"Host": f"127.0.0.1:{port}"}

            def send(path, method="GET", body=None, headers=None):
                h = {**host, **(headers or {})}
                data = json.dumps(body).encode() if body is not None else None
                if data is not None:
                    h["Content-Type"] = "application/json"
                with urlopen(
                    Request(root + path, data=data, method=method, headers=h), timeout=4
                ) as response:
                    return response.status, json.load(response) if response.headers.get(
                        "content-type", ""
                    ).startswith("application/json") else response.read().decode()

            try:
                for _ in range(100):
                    try:
                        send("/presets")
                        break
                    except Exception:
                        time.sleep(0.03)
                status, _ = send(
                    "/presets",
                    headers={"Host": "backend:8000", "Origin": "http://localhost:3000"},
                )
                self.assertEqual(status, 200)
                os.environ["BLOCKDAWG_LOCAL_TRACE"] = "0"
                os.environ.pop("BLOCKDAWG_ADMIN_TOKEN", None)
                with self.assertRaises(HTTPError) as err:
                    send("/jobs")
                self.assertEqual(err.exception.code, 503)
                os.environ["BLOCKDAWG_LOCAL_TRACE"] = "1"
                _, health = send("/providers/health")
                self.assertEqual(health["schema_version"], "provider-health/1")
                _, card = send("/field-scorecard")
                for name, cases in [
                    ("historical", card["historical_verified_tapes"]),
                    ("synthetic", card["synthetic_scenarios"]),
                ]:
                    self.assertTrue(cases)
                    with self.assertRaises(HTTPError) as err:
                        send(f"/{name}/missing", "POST")
                    self.assertEqual(err.exception.code, 404)
                    for case in cases:
                        status, result = send(f"/{name}/{case['id']}", "POST")
                        self.assertEqual(status, 201)
                        path = "/jobs/" + result["job_id"]
                        _, replay = send(path)
                        self.assertEqual(replay["request"]["mode"], name)
                        self.assertEqual(
                            replay["request"]["tape_sha256"], case["tape_sha256"]
                        )
                        self.assertEqual(
                            replay["dag"]["content_sha256"], case["dag_sha256"]
                        )
                        if name == "historical":
                            for action in ("watch", "expand"):
                                with self.assertRaises(HTTPError) as err:
                                    send(f"{path}/{action}", "POST", {})
                                self.assertEqual(err.exception.code, 409)
                        if case["id"] == "uniswap":
                            self.assertTrue(replay["dag"]["summary"]["conversions"])
                            for fmt in ("json", "csv", "md", "html"):
                                _, packet = send(
                                    f"{path}/freeze-packet?format={fmt}", "POST", {}
                                )
                                self.assertIn("uniswap_v3", str(packet))
                                if fmt == "json":
                                    self.assertEqual(
                                        packet["packet_sha256"], case["packet_sha256"]
                                    )
                bad = {
                    "mode": "live",
                    "chain_id": 1,
                    "max_hops": 12,
                    "max_budget": 12,
                    "tx_hash": "no",
                }
                with self.assertRaises(HTTPError) as err:
                    send("/jobs", "POST", bad)
                self.assertEqual(err.exception.code, 400)
                _, created = send(
                    "/jobs",
                    "POST",
                    {
                        "mode": "preset",
                        "preset_id": "bridge",
                        "chain_id": 1,
                        "max_hops": 3,
                        "max_budget": 20,
                    },
                )
                jid = created["job_id"]
                for _ in range(100):
                    _, job = send(f"/jobs/{jid}")
                    if job["status"] in {"completed", "failed"}:
                        break
                    time.sleep(0.03)
                self.assertEqual(job["status"], "completed")
                self.assertEqual(job["dag"]["provenance_class"], "synthetic_fixture")
                node = next(
                    n["node_id"] for n in job["dag"]["nodes"] if n["expandable"]
                )
                _, annotation = send(
                    f"/jobs/{jid}/annotate",
                    "POST",
                    {"node_id": node, "kind": "note", "value": "verified locally"},
                )
                self.assertEqual(annotation["value"], "verified locally")
                _, expanded = send(
                    f"/jobs/{jid}/expand",
                    "POST",
                    {
                        "node_id": node,
                        "additional_hops": 1,
                        "correlate_bridges": False,
                        "budget": 10,
                    },
                )
                self.assertEqual(expanded["dag_id"], job["dag"]["dag_id"])
                for _ in range(2):
                    with urlopen(
                        Request(root + f"/jobs/{jid}/events", headers=host), timeout=4
                    ) as response:
                        self.assertIn("no-transform", response.headers["Cache-Control"])
                        self.assertEqual(response.headers["X-Accel-Buffering"], "no")
                        events = response.read().decode()
                    self.assertIn("event: completed", events)
                _, promoted = send(f"/jobs/{jid}/promote", "POST", {})
                self.assertTrue(promoted["incident_id"].startswith("trace-"))
                _, repeated = send(f"/jobs/{jid}/promote", "POST", {})
                self.assertTrue(repeated["deduplicated"])
                _, packet = send(f"/jobs/{jid}/freeze-packet?format=json", "POST", {})
                self.assertIn("packet_sha256", packet)
            finally:
                server.should_exit = True
                thread.join(timeout=5)
                if old_local is None:
                    os.environ.pop("BLOCKDAWG_LOCAL_TRACE", None)
                else:
                    os.environ["BLOCKDAWG_LOCAL_TRACE"] = old_local
                if old_db is None:
                    os.environ.pop("BLOCKDAWG_OBSERVATORY_DB", None)
                else:
                    os.environ["BLOCKDAWG_OBSERVATORY_DB"] = old_db
