"""Shared guard for private investigator workspace routes."""

import os
from urllib.parse import urlparse

from fastapi import HTTPException, Request


def local_guard(request: Request, authorization: str | None, x_admin_token: str | None):
    host = request.client.host if request.client else ""
    host_header = request.headers.get("host", "").split(":", 1)[0].strip("[]").lower()
    origin = request.headers.get("origin")
    peer_loop = host in {
        "127.0.0.1",
        "::1",
        "localhost",
        "testclient",
        "backend",
    }
    local_host = host_header in {"127.0.0.1", "::1", "localhost", "backend"}
    loop = local_host and peer_loop
    if origin:
        p = urlparse(origin)
        origin_local = p.hostname in {"127.0.0.1", "::1", "localhost"}
        loop = local_host and origin_local and peer_loop
    if os.getenv("BLOCKDAWG_LOCAL_TRACE") == "1" and loop:
        return
    try:
        from backend.auth import require_admin_auth

        require_admin_auth(
            authorization=authorization,
            x_admin_token=x_admin_token,
            configured_token=os.getenv("BLOCKDAWG_ADMIN_TOKEN"),
        )
    except Exception as e:
        raise HTTPException(
            getattr(e, "status_code", 401),
            getattr(e, "detail", "authentication required"),
        ) from e
