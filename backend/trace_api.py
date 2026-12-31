"""Local trace investigation API (jobs, SSE, expansion, annotations, packets)."""

from __future__ import annotations
import asyncio, json, os, re, threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from observatory.trace_store import TraceStore
from tracer.dag_schema import CHAINS, digest

_HEX = re.compile(r"^0x[0-9a-fA-F]{64}$")
_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


class TraceAPI:
    def __init__(self, store=None, executor=None):
        self.store = store or TraceStore(os.getenv("BLOCKDAWG_TRACE_DB") or None)
        self.executor = executor or ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="trace"
        )
        self.events: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        self.cancelled: set[str] = set()
        self.slots = threading.BoundedSemaphore(16)
        self.store.recover_interrupted()
        self.lock = threading.RLock()

    def emit(self, jid, name, data, *, checkpoint=True):
        with self.lock:
            history = self.events.setdefault(jid, [])
            history.append((name, data))
            del history[:-500]
            if (
                checkpoint
                and name == "dag_updated"
                and isinstance(data.get("dag"), dict)
            ):
                self.store.update(jid, "running", dag=data["dag"])

    def cancel(self, jid):
        with self.lock:
            self.cancelled.add(jid)

    def _run(self, jid, req):
        try:
            self.store.update(jid, "running")

            def emit(name, data):
                self.emit(jid, name, data)

            def cancelled():
                return jid in self.cancelled

            if req["mode"] == "preset":
                from tracer.demo_dags import build_demo

                dag = build_demo(req["preset_id"], max_hops=req["max_hops"])
                for node in dag["nodes"]:
                    if cancelled():
                        break
                    emit(
                        "node_discovered",
                        {"node_id": node["node_id"], "hop": node["hop_min"]},
                    )
                for e in dag["edges"]:
                    if e.get("bridge_correlated") and e["leg_type"] == "bridge_in":
                        emit("bridge_correlated", {"edge_id": e["edge_id"]})
                for gap in dag["summary"]["coverage_gaps"]:
                    emit("gap_recorded", gap)
                emit("dag_updated", {"dag": dag})
            else:
                from tracer.live_orchestrator import run_live

                dag = run_live(req, emit, cancelled)
            state = "cancelled" if cancelled() else "completed"
            self.store.update(jid, state, dag=dag, progress={"phase": state})
            emit(state, {"job_id": jid, "dag": dag})
        except Exception as e:
            self.store.update(jid, "failed", error=str(e))
            self.emit(jid, "failed", {"job_id": jid, "error": str(e)})
        finally:
            self.slots.release()
            with self.lock:
                self.cancelled.discard(jid)
                while len(self.events) > 64:
                    completed = next(
                        (
                            k
                            for k, v in self.events.items()
                            if v and v[-1][0] in ("completed", "failed", "cancelled")
                        ),
                        None,
                    )
                    if not completed:
                        break
                    del self.events[completed]


def create_trace_router(api: TraceAPI | None = None):
    a = api or TraceAPI()
    r = APIRouter(prefix="/api/v2/observatory/trace", tags=["trace"])

    def local_guard(
        request: Request, authorization: str | None, x_admin_token: str | None
    ):
        host = request.client.host if request.client else ""
        host_header = (
            request.headers.get("host", "").split(":", 1)[0].strip("[]").lower()
        )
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

    def auth(request, authorization, x_admin_token):
        local_guard(request, authorization, x_admin_token)

    def only_keys(payload, allowed):
        if not isinstance(payload, dict) or set(payload) - set(allowed):
            raise HTTPException(400, "unknown or invalid request fields")

    @r.get("/presets")
    def presets(
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        try:
            from tracer.demo_dags import presets as get_presets

            return {
                "presets": get_presets(),
                "chains": CHAINS,
                "capabilities": {
                    c: {
                        "native": True,
                        "erc20": True,
                        "keyless": True,
                        "internal_traces": False,
                        "history": "indexer or bounded public RPC",
                    }
                    for c in CHAINS
                },
            }
        except ImportError:
            return {"presets": [], "chains": CHAINS}

    @r.post("/jobs", status_code=202)
    def create(
        payload: dict[str, Any],
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        only_keys(
            payload,
            {
                "mode",
                "preset_id",
                "tx_hash",
                "address",
                "chain_id",
                "asset",
                "max_hops",
                "max_budget",
                "through_block",
            },
        )
        mode = payload.get("mode")
        if mode not in ("preset", "live"):
            raise HTTPException(400, "mode must be preset or live")
        for k, lo, hi in (
            ("chain_id", min(CHAINS), max(CHAINS)),
            ("max_hops", 1, 12),
            ("max_budget", 1, 500),
        ):
            v = payload.get(k)
            if type(v) is not int or not lo <= v <= hi:
                raise HTTPException(400, f"invalid {k}")
        if payload["chain_id"] not in CHAINS:
            raise HTTPException(400, "unsupported chain_id")
        if "through_block" in payload and (
            type(payload["through_block"]) is not int or payload["through_block"] < 1
        ):
            raise HTTPException(400, "invalid through_block")
        if "asset" in payload and (
            not isinstance(payload["asset"], str)
            or (payload["asset"] != "native" and not _ADDR.fullmatch(payload["asset"]))
        ):
            raise HTTPException(400, "asset must be native or a token address")
        if mode == "live":
            tx, address = payload.get("tx_hash"), payload.get("address")
            if bool(tx) == bool(address):
                raise HTTPException(400, "provide exactly one of tx_hash or address")
            if tx is not None and (not isinstance(tx, str) or not _HEX.fullmatch(tx)):
                raise HTTPException(400, "invalid tx_hash")
            if address is not None and (
                not isinstance(address, str) or not _ADDR.fullmatch(address)
            ):
                raise HTTPException(400, "invalid address")
            if "preset_id" in payload:
                raise HTTPException(400, "preset_id is only valid for preset mode")
        else:
            if any(k in payload for k in ("tx_hash", "address", "through_block")):
                raise HTTPException(400, "live fields are invalid for preset mode")
            if not isinstance(payload.get("preset_id"), str):
                raise HTTPException(400, "preset_id required")
            try:
                from tracer.demo_dags import presets as get_presets

                if payload.get("preset_id") not in {
                    p["preset_id"] for p in get_presets()
                }:
                    raise ValueError()
            except (ImportError, ValueError):
                raise HTTPException(400, "unknown preset_id")
        if not a.slots.acquire(blocking=False):
            raise HTTPException(429, "trace job capacity reached")
        try:
            jid = a.store.create_job(payload)
            a.events[jid] = []
            a.executor.submit(a._run, jid, payload)
        except Exception:
            a.slots.release()
            raise
        return {"job_id": jid}

    @r.get("/jobs")
    def jobs(
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        return {"jobs": a.store.list()}

    @r.get("/jobs/{jid}")
    def get_job(
        jid: str,
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        x = a.store.get(jid)
        if not x:
            raise HTTPException(404, "job not found")
        x["annotations"] = a.store.annotations(jid)
        return x

    @r.get("/jobs/{jid}/events")
    async def sse(
        jid: str,
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        if not a.store.get(jid):
            raise HTTPException(404, "job not found")
        with a.lock:
            a.events.setdefault(jid, [])

        async def stream():
            cursor = 0
            while not await request.is_disconnected():
                with a.lock:
                    history = list(a.events.get(jid, []))
                if cursor < len(history):
                    name, data = history[cursor]
                    cursor += 1
                    yield f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
                    if name in {"completed", "failed", "cancelled"}:
                        break
                else:
                    current = a.store.get(jid)
                    if current["status"] in ("completed", "cancelled", "failed"):
                        yield f"event: {current['status']}\ndata: {json.dumps({'job_id': jid, 'dag': current['dag'], 'error': current['error']})}\n\n"
                        break
                    yield ": keepalive\n\n"
                    await asyncio.sleep(0.5)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache"},
        )

    @r.post("/jobs/{jid}/cancel")
    def cancel(
        jid: str,
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        if not a.store.get(jid):
            raise HTTPException(404, "job not found")
        if a.store.get(jid)["status"] not in ("queued", "running"):
            raise HTTPException(409, "job is not running")
        a.cancel(jid)
        return {"job_id": jid, "status": "cancelling"}

    @r.post("/jobs/{jid}/expand")
    def expand(
        jid: str,
        payload: dict[str, Any],
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        only_keys(
            payload, {"node_id", "additional_hops", "correlate_bridges", "budget"}
        )
        x = a.store.get(jid)
        if not x or not x["dag"]:
            raise HTTPException(404, "job not found")
        hops = payload.get("additional_hops")
        budget = payload.get("budget")
        if (
            type(hops) is not int
            or hops not in (1, 2)
            or type(budget) is not int
            or not 1 <= budget <= 500
        ):
            raise HTTPException(400, "invalid expansion bounds")
        from tracer.live_orchestrator import expand_node

        if (
            not isinstance(payload.get("node_id"), str)
            or type(payload.get("correlate_bridges")) is not bool
        ):
            raise HTTPException(400, "invalid expansion node or bridge flag")
        if x["status"] not in ("completed", "cancelled"):
            raise HTTPException(409, "job still running")
        if payload["node_id"] not in {n["node_id"] for n in x["dag"]["nodes"]}:
            raise HTTPException(400, "unknown node")
        if not a.slots.acquire(blocking=False):
            raise HTTPException(429, "trace job capacity reached")
        try:
            dag = expand_node(
                x["dag"],
                payload["node_id"],
                hops,
                payload["correlate_bridges"],
                budget,
                lambda name, data: a.emit(jid, name, data, checkpoint=False),
                lambda: False,
            )
            a.store.update(jid, "completed", dag=dag, expected_version=x["version"])
        except ValueError as e:
            raise HTTPException(409, "trace job changed or expansion invalid") from e
        finally:
            a.slots.release()
        return dag

    @r.post("/jobs/{jid}/annotate")
    def annotate(
        jid: str,
        payload: dict[str, Any],
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        only_keys(payload, {"node_id", "kind", "value"})
        x = a.store.get(jid)
        if not x:
            raise HTTPException(404, "job not found")
        if (
            payload.get("kind") not in ("tag", "label_override", "note")
            or not isinstance(payload.get("value"), str)
            or len(payload["value"]) > 2000
        ):
            raise HTTPException(400, "invalid annotation")
        node_id = payload.get("node_id")
        if not isinstance(node_id, str) or node_id not in {
            n.get("node_id") for n in (x["dag"] or {}).get("nodes", [])
        }:
            raise HTTPException(400, "unknown node")
        return a.store.annotate(
            jid, payload["node_id"], payload["kind"], payload["value"]
        )

    @r.post("/jobs/{jid}/freeze-packet")
    def freeze(
        jid: str,
        payload: dict[str, Any],
        request: Request,
        format: str = "json",
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        only_keys(payload, set())
        x = a.store.get(jid)
        if not x or not x["dag"]:
            raise HTTPException(404, "completed DAG not found")
        if format not in {"json", "md", "csv", "html"}:
            raise HTTPException(400, "unsupported format")
        from tracer.freeze_packet import build_packet, export_packet

        if not x["dag"]["seeds"] or x["status"] not in ("completed", "cancelled"):
            raise HTTPException(409, "no completed seed evidence")
        packet = build_packet(x["dag"])
        a.store.snapshot(jid, packet.get("packet_sha256") or digest(packet), packet)
        body = export_packet(packet, format)
        return Response(
            body,
            media_type={
                "json": "application/json",
                "md": "text/markdown",
                "csv": "text/csv",
                "html": "text/html",
            }[format],
        )

    @r.post("/jobs/{jid}/promote")
    def promote(
        jid: str,
        request: Request,
        authorization: str | None = Header(None),
        x_admin_token: str | None = Header(None, alias="X-BlockDawg-Admin-Token"),
    ):
        auth(request, authorization, x_admin_token)
        x = a.store.get(jid)
        if not x or not x["dag"]:
            raise HTTPException(404, "completed DAG not found")
        dag = x["dag"]
        if not dag["seeds"] or x["status"] != "completed":
            raise HTTPException(409, "no completed seed evidence")
        try:
            from backend.observatory_api import get_default_observatory_service

            svc = get_default_observatory_service()
            incident_id = "trace-" + digest(dag)[:24]
            try:
                existing = svc.store.get_incident(incident_id)
                return {"incident_id": existing.incident_id, "deduplicated": True}
            except Exception:
                pass
            seeds = dag.get("tape", {}).get("seeds", [])
            first = seeds[0] if seeds else {}
            provenance = (
                "synthetic_fixture"
                if dag.get("mode") == "demo_scenario"
                else "user_submitted_unverified"
            )
            evidence = []
            for i, seed in enumerate(seeds[:32]):
                evidence.append(
                    {
                        "kind": "trace_seed",
                        "fact_type": "static_observation"
                        if provenance == "synthetic_fixture"
                        else "external_claim",
                        "source": "local-trace://"
                        + str(seed.get("tx_hash", "unknown")),
                        "summary": "Trace seed recorded by local investigation; independently verify before operational use.",
                        "data": {
                            "chain_id": seed.get("chain_id"),
                            "tx_hash": seed.get("tx_hash"),
                            "block_number": seed.get("block_number"),
                            "observation_verified_by_runtime": False,
                        },
                    }
                )
            created = svc.create_incident(
                {
                    "incident_id": incident_id,
                    "title": "Local trace investigation " + jid[:8],
                    "protocol": "Unattributed trace",
                    "chain": str(CHAINS.get(first.get("chain_id"), "unknown")).lower(),
                    "provenance": provenance,
                    "evidence": evidence,
                    "coverage": {
                        "status": "partial"
                        if dag["summary"]["coverage_gaps"]
                        else "complete",
                        "gaps": dag["summary"]["coverage_gaps"],
                    },
                    "financial_impact": {
                        "accounting_conventions": {
                            "trace": dag["methodology_disclaimer"],
                            "totals": dag["summary"]["totals"],
                        }
                    },
                    "metadata": {
                        "trace_job_id": jid,
                        "trace_dag_sha256": dag.get("content_sha256"),
                        "promotion_source": "trace_workspace",
                    },
                }
            )
            return {
                "incident_id": created["incident"]["incident_id"],
                "deduplicated": False,
            }
        except Exception as e:
            raise HTTPException(400, "trace promotion failed validation") from e

    return r
