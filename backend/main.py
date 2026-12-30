"""Minimal FastAPI entrypoint mounting BlockDawg's tracer-backed v2 and Observatory APIs.

The legacy Neo4j/LLM/mock v1 stack has been archived on branch `archive/legacy-v1-stack`.
This entrypoint imports cleanly with zero Neo4j connection and zero LLM API keys.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from incident_api import create_fastapi_router as _create_v2_router
except ImportError:
    from backend.incident_api import create_fastapi_router as _create_v2_router

try:
    from observatory_api import create_observatory_router as _create_observatory_router
except ImportError:
    from backend.observatory_api import create_observatory_router as _create_observatory_router

try:
    from intelligence_api import create_intelligence_router as _create_intelligence_router
except ImportError:
    from backend.intelligence_api import create_intelligence_router as _create_intelligence_router

API_VERSION = "0.3.0"

app = FastAPI(title="BlockDawg Forensics & Observatory API", version=API_VERSION)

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

_observatory_router = _create_observatory_router()
if _observatory_router is not None:
    app.include_router(_observatory_router)

_intelligence_router = _create_intelligence_router()
if _intelligence_router is not None:
    app.include_router(_intelligence_router)


@app.get("/")
def read_root() -> dict[str, object]:
    return {
        "service": "BlockDawg Forensics & Observatory API",
        "version": API_VERSION,
        "api": "/api/v2/incidents",
        "observatory": "/api/v2/observatory",
        "intelligence": "/api/v2/intelligence",
        "endpoints": {
            "incidents_v2": "/api/v2/incidents",
            "observatory": "/api/v2/observatory",
            "observatory_health": "/api/v2/observatory/health",
            "intelligence_status": "/api/v2/intelligence/status",
        },
    }


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "version": API_VERSION}
