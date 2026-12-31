"""Private deployment entrypoint. Run uvicorn backend.production:create_app --factory."""
from __future__ import annotations

import hmac
import logging
import os
from pathlib import Path
import time
import uuid

from starlette.responses import JSONResponse

from backend.snapshots import probe

logger = logging.getLogger("uvicorn.error")


class PrivateAPI:
    """Gate requests before routing or consuming a body, including streaming routes."""

    def __init__(self, app, token: str, database: Path):
        self.app = app
        self.token = token.encode("ascii")
        self.database = database

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})

        started = time.monotonic()
        request_id = uuid.uuid4().hex
        status = 500

        async def respond(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.lower() not in (b"x-request-id", b"cache-control")]
                headers.extend([(b"x-request-id", request_id.encode()),
                                (b"cache-control", b"no-store")])
                message = dict(message, headers=headers)
            await send(message)

        try:
            path = scope["path"]
            if scope["method"] == "GET" and path == "/health":
                return await self.app(scope, receive, respond)
            if scope["method"] == "GET" and path == "/ready":
                from starlette.concurrency import run_in_threadpool
                ok = await run_in_threadpool(probe, self.database)
                response = JSONResponse({"ready": ok}, status_code=200 if ok else 503)
            else:
                keys = [v for k, v in scope["headers"] if k.lower() == b"x-blockdawg-access"]
                if len(keys) != 1 or not hmac.compare_digest(keys[0], self.token):
                    response = JSONResponse({"detail": "Access denied"}, status_code=403)
                elif path.rstrip("/") == "/api/v2/observatory/demo/seed":
                    response = JSONResponse({"detail": "Demo disabled"}, status_code=403)
                else:
                    # Never forward the gateway credential into application handlers.
                    clean = [(k, v) for k, v in scope["headers"] if k.lower() != b"x-blockdawg-access"]
                    return await self.app(dict(scope, headers=clean), receive, respond)
            await response(scope, receive, respond)
        finally:
            logger.info("request_id=%s status=%d elapsed_ms=%d", request_id, status,
                        (time.monotonic() - started) * 1000)


def create_app():
    token = os.getenv("BLOCKDAWG_ACCESS_TOKEN", "")
    admin = os.getenv("BLOCKDAWG_ADMIN_TOKEN", "").strip()
    if len(token) < 32 or not token.isascii() or not token.isprintable() or " " in token or token == admin:
        raise RuntimeError("Set a distinct BLOCKDAWG_ACCESS_TOKEN of 32+ visible ASCII characters")
    if os.getenv("BLOCKDAWG_SEED_DEMO", "").strip().lower() not in ("", "0", "false", "no"):
        raise RuntimeError("Disable demonstration seeding in production")
    database = Path(os.getenv("BLOCKDAWG_OBSERVATORY_DB", "").strip())
    if not database.is_absolute():
        raise RuntimeError("Set an absolute BLOCKDAWG_OBSERVATORY_DB path")

    from backend.main import app, _v2_router, _observatory_router
    if _v2_router is None or _observatory_router is None or not probe(database):
        raise RuntimeError("API routers or Observatory database unavailable")
    return PrivateAPI(app, token, database)
