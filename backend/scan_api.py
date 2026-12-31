"""Local evidence reports. No automatic contract assessment or public writes."""

import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse

from backend.workspace_auth import local_guard
from observatory.scan_store import ScanStore
from scanner.demo_scans import build_report, presets
from scanner.sarif_export import export_report
from tracer.dag_schema import canonical


def _authorize(request: Request):
    local_guard(
        request,
        request.headers.get("authorization"),
        request.headers.get("x-blockdawg-admin-token"),
    )


def create_scan_router(store=None):
    path = os.getenv("BLOCKDAWG_OBSERVATORY_DB") or str(
        Path(__file__).resolve().parents[1] / "data" / "observatory.db"
    )
    store = store or ScanStore(path)
    router = APIRouter(
        prefix="/api/v2/observatory/scan", dependencies=[Depends(_authorize)]
    )

    @router.get("/presets")
    def options():
        return {
            "presets": presets(),
            "capabilities": {"live": False, "source": False, "anvil": False},
        }

    @router.get("/jobs")
    def jobs():
        return {"jobs": store.recent()}

    @router.post("/jobs", status_code=202)
    def create(payload: dict):
        if (
            set(payload) != {"mode", "preset_id"}
            or payload["mode"] != "preset"
            or payload["preset_id"] not in [p["id"] for p in presets()]
        ):
            raise HTTPException(400, "Expected an offline evidence preset")
        return {"job_id": store.save(build_report(payload["preset_id"]))}

    @router.get("/jobs/{jid}")
    def detail(jid: str):
        item = store.get(jid)
        if not item:
            raise HTTPException(404, "Unknown report")
        return item

    @router.get("/jobs/{jid}/events")
    def events(jid: str):
        job = detail(jid)
        payload = canonical({"job_id": jid, "status": job["status"]})
        return StreamingResponse(
            iter([b"id: 1\nevent: completed\ndata: " + payload + b"\n\n"]),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @router.get("/jobs/{jid}/export")
    def export(jid: str, format: str = "json"):
        types = {
            "json": "application/json",
            "md": "text/markdown",
            "html": "text/html",
            "sarif": "application/sarif+json",
        }
        if format not in types:
            raise HTTPException(400, "Unknown format")
        report = detail(jid)["report"]
        return Response(
            export_report(report, format),
            media_type=types[format],
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                "Content-Disposition": f'attachment; filename="report-{jid}.{format}"',
            },
        )

    @router.post("/jobs/{jid}/promote")
    def promote(jid: str, payload: dict):
        from backend.observatory_api import get_default_observatory_service
        from observatory.store import IncidentNotFoundError
        from tracer.dag_schema import CHAINS

        if payload:
            raise HTTPException(400, "Promotion accepts no overrides")
        report = detail(jid)["report"]
        svc = get_default_observatory_service()
        incident = "report-" + report["content_sha256"][:24]
        with store.lock:
            try:
                existing = svc.store.get_incident(incident)
            except IncidentNotFoundError:
                svc.create_incident(
                    {
                        "incident_id": incident,
                        "title": "Synthetic evidence review " + report["report_id"],
                        "protocol": "Unattributed fixture",
                        "chain": CHAINS[report["target"]["chain_id"]],
                        "provenance": "synthetic_fixture",
                        "visibility": "private_unreviewed",
                        "coverage": {
                            "status": "partial",
                            "gaps": [{"reason": g} for g in report["coverage_gaps"]],
                        },
                        "metadata": {
                            "report_sha256": report["content_sha256"],
                            "scan_job_id": jid,
                            "is_synthetic": True,
                        },
                        "evidence": [
                            {
                                "kind": "report",
                                "fact_type": "static_observation",
                                "source": "local-report://" + report["content_sha256"],
                                "summary": "Synthetic trace references only",
                                "data": report["evidence"],
                            }
                        ],
                    }
                )
            else:
                if existing.metadata.get("report_sha256") != report["content_sha256"]:
                    raise HTTPException(409, "Incident identifier conflict")
            return {
                "incident_id": incident,
                "visibility": svc.store.get_review_state(incident)["visibility"],
            }

    return router
