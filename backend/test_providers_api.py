"""Process-local provider state and private route authorization."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Request

from backend.trace_api import TraceAPI, create_trace_router
from observatory.trace_store import TraceStore
from tracer.dag_schema import CHAINS


class ProviderHealthTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        api = TraceAPI(TraceStore(Path(tmp.name) / "trace.sqlite"))
        self.addCleanup(api.store.db.close)
        router = create_trace_router(api)
        self.health = next(
            r.endpoint for r in router.routes if r.path.endswith("/providers/health")
        )
        self.request = Request(
            dict(
                type="http",
                client=("127.0.0.1", 8080),
                headers=[(b"host", b"localhost")],
            )
        )

    def test_health_obeys_trace_authorization(self):
        with patch.dict(
            os.environ,
            {"BLOCKDAWG_LOCAL_TRACE": "0", "BLOCKDAWG_ADMIN_TOKEN": "private-token"},
        ):
            with self.assertRaises(HTTPException):
                self.health(self.request, None, None)

    def test_keyless_and_keyed_modes_hide_configuration(self):
        for keyed in (False, True):
            environ = {"BLOCKDAWG_LOCAL_TRACE": "1"}
            if keyed:
                environ.update(
                    ALCHEMY_API_KEY="private-test-key",
                    ETHERSCAN_API_KEY="private-test-key",
                    BLOCKDAWG_RPC_ETH="https://private-test-host/rpc",
                )
            with patch.dict(os.environ, environ, clear=True):
                response = self.health(self.request, None, None)
            rows = response["providers"]
            self.assertNotIn("private-test", json.dumps(rows))
            self.assertEqual(
                {r["mode"] for r in rows},
                {"keyless", "keyed"} if keyed else {"keyless"},
            )
            self.assertEqual(
                {(r["chain_id"], r["kind"]) for r in rows},
                {(c, k) for c in CHAINS for k in ("rpc", "indexer")},
            )
            for row in rows:
                self.assertIn(row["state"], ("closed", "open", "half_open"))
                for field in ("backoff_ms", "requests", "errors"):
                    self.assertIs(type(row[field]), int)
                    self.assertGreaterEqual(row[field], 0)
