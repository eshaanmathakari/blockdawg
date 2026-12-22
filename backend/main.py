"""Minimal FastAPI entrypoint mounting BlockDawg's tracer-backed v2 API.

The legacy Neo4j/LLM/mock v1 stack has been archived on branch `archive/legacy-v1-stack`.
This entrypoint imports cleanly with zero Neo4j connection and zero LLM API keys.
"""

from __future__ import annotations

import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

try:
    from incident_api import create_fastapi_router as _create_v2_router
except ImportError:
    from backend.incident_api import create_fastapi_router as _create_v2_router

app = FastAPI(title="BlockDawg Forensics API", version="0.2.0")

frontend_url = os.getenv("FRONTEND_URL", "http://localhost:3000")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[frontend_url, "http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_v2_router = _create_v2_router()
if _v2_router is not None:
    app.include_router(_v2_router)


@app.get("/")
def read_root() -> dict[str, str]:
    return {
        "service": "BlockDawg Forensics API",
        "version": "0.2.0",
        "api": "/api/v2/incidents",
    }


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}
