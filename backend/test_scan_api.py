"""Exercise mounted private report routes through ephemeral Uvicorn."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen


class EvidenceAPI(unittest.TestCase):
    def test_report_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()
            env = dict(
                os.environ,
                BLOCKDAWG_LOCAL_TRACE="1",
                BLOCKDAWG_OBSERVATORY_DB=folder + "/obs.db",
                BLOCKDAWG_TRACE_DB=folder + "/trace.db",
            )
            env.pop("BLOCKDAWG_ADMIN_TOKEN", None)
            server = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "backend.main:app",
                    "--port",
                    str(port),
                    "--log-level",
                    "error",
                ],
                env=env,
            )
            try:
                root = f"http://127.0.0.1:{port}/api/v2/observatory"

                def call(path, data=None, headers=None):
                    req = Request(
                        root + path,
                        data=json.dumps(data).encode() if data is not None else None,
                        headers={"Content-Type": "application/json", **(headers or {})},
                    )
                    with urlopen(req, timeout=5) as reply:
                        return reply.status, reply.read()

                for _ in range(120):
                    try:
                        _, body = call("/scan/presets")
                        break
                    except OSError:
                        if server.poll() is not None:
                            self.fail("server exited")
                        time.sleep(0.1)
                else:
                    self.fail("startup timeout")
                self.assertEqual(len(json.loads(body)["presets"]), 4)
                with self.assertRaises(HTTPError) as err:
                    call("/scan/jobs", headers={"Origin": "https://untrusted.invalid"})
                self.assertIn(err.exception.code, (401, 403, 503))
                with self.assertRaises(HTTPError) as err:
                    call(
                        "/scan/jobs",
                        {
                            "mode": "preset",
                            "preset_id": "bridge",
                            "url": "file:///invalid",
                        },
                    )
                self.assertEqual(err.exception.code, 400)
                code, body = call(
                    "/scan/jobs", {"mode": "preset", "preset_id": "bridge"}
                )
                self.assertEqual(code, 202)
                path = "/scan/jobs/" + json.loads(body)["job_id"]
                self.assertIn(b"event: completed", call(path + "/events")[1])
                self.assertEqual(
                    json.loads(call(path)[1])["report"],
                    json.loads(call(path + "/export")[1]),
                )
                record = json.loads(call(path + "/promote", {})[1])
                self.assertEqual(record["visibility"], "private_unreviewed")
                self.assertEqual(record, json.loads(call(path + "/promote", {})[1]))
                self.assertNotIn(record["incident_id"].encode(), call("/incidents")[1])
            finally:
                server.terminate()
                try:
                    server.wait(5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
