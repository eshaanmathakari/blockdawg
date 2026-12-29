"""Modular local LLM investigator with ZERO paid API requirements.

Supports three clean adapter backends:
  - ``MLXLocalAdapter``: optional Apple Silicon MLX adapter (``importlib.util.find_spec("mlx_lm")``).
    Cleanly reports ``available=False, reason="mlx_lm_not_installed_or_non_apple_silicon"``
    on Linux VMs without crashing. Also accepts an injected fake module for unit testing.
  - ``LocalHTTPAdapter``: localhost-only Ollama or llama.cpp OpenAI-compatible server
    configured via ``BLOCKDAWG_LOCAL_LLM_URL`` (defaults to ``http://127.0.0.1:11434``).
  - ``OfflineExtractiveFallbackAdapter``: deterministic local structured reasoner explicitly
    tagged ``backend_mode="offline_extractive_fallback"``, ``local_model_available=False``
    (never pretends to be a neural LLM!).

Every candidate claim and attribution emitted by ANY adapter (real, mocked, or fallback)
is ALWAYS routed through ``investigators.validator.validate_and_filter_claims`` so
hallucinated dollar amounts, non-existent/future citations, and unsupported criminal
attributions are deterministically blocked.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import platform
import re
import sys
import time
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable
import urllib.error
import urllib.parse
import urllib.request

from investigators.base import (
    AttributionAssessment,
    InvestigationResult,
    StructuredClaim,
    build_investigation_result,
    estimate_tokens,
    extract_deterministic_financials,
    normalize_incident,
)
from investigators.validator import (
    extract_usd_amounts_from_text,
    validate_and_filter_claims,
    validate_attribution_assessments,
)
from observatory.incident_model import IncidentRecord

INVESTIGATOR_NAME = "local_llm"
INVESTIGATOR_VERSION = "0.4.0"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.DOTALL)


@runtime_checkable
class LocalLLMAdapter(Protocol):
    """Protocol implemented by all local LLM and offline fallback adapters."""

    backend_name: str
    backend_mode: str

    def is_available(self) -> tuple[bool, str]:
        """Return ``(available, reason)`` without raising."""
        ...

    def generate_structured(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        """Return a structured dict with optional ``claims``, ``unknowns``, ``attributions``."""
        ...


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Best-effort strict JSON parser for local LLM text completions."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return {"claims": [], "unknowns": [], "attributions": []}
    stripped = raw_text.strip()
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    match = _JSON_BLOCK_RE.search(stripped)
    if match:
        try:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {"claims": [], "unknowns": [], "attributions": [], "raw_unparsed": stripped[:400]}


def build_prompt_text(prompt_context: Mapping[str, Any]) -> str:
    """Render a compact JSON prompt strictly containing cutoff-visible context."""
    return (
        "You are an evidence-grounded blockchain incident investigator. "
        "Cite ONLY evidence_ids present in visible_evidence. Never invent financial figures "
        "or criminal attributions without primary on-chain corroboration. "
        "Return strict JSON with keys: claims, unknowns, attributions.\n"
        + json.dumps(dict(prompt_context), sort_keys=True)
    )


class MLXLocalAdapter:
    """Optional Apple Silicon MLX adapter using ``mlx_lm`` when installed locally."""

    backend_name = "mlx_lm"
    backend_mode = "local_mlx_llm"

    def __init__(
        self,
        model_id: str = "mlx-community/Llama-3.2-3B-Instruct-4bit",
        *,
        max_tokens: int = 512,
        mlx_module: Any | None = None,
    ) -> None:
        self.model_id = model_id
        self.max_tokens = int(max_tokens)
        self._mlx_module = mlx_module
        self._loaded: tuple[Any, Any] | None = None

    def is_available(self) -> tuple[bool, str]:
        if self._mlx_module is not None:
            return True, "injected_mlx_lm_module"
        is_apple_silicon = sys.platform == "darwin" and platform.machine().lower() in {"arm64", "aarch64"}
        spec = importlib.util.find_spec("mlx_lm")
        if not is_apple_silicon or spec is None:
            return False, "mlx_lm_not_installed_or_non_apple_silicon"
        return True, "mlx_lm_available_on_apple_silicon"

    def _get_module(self) -> Any:
        if self._mlx_module is not None:
            return self._mlx_module
        return importlib.import_module("mlx_lm")

    def generate_structured(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        avail, reason = self.is_available()
        if not avail:
            raise RuntimeError(f"MLXLocalAdapter unavailable: {reason}")
        mod = self._get_module()
        if self._loaded is None:
            self._loaded = mod.load(self.model_id)
        model, tokenizer = self._loaded
        prompt = build_prompt_text(prompt_context)
        raw = mod.generate(model, tokenizer, prompt=prompt, max_tokens=self.max_tokens, verbose=False)
        if isinstance(raw, Mapping):
            return dict(raw)
        return _extract_json_object(str(raw))


class LocalHTTPAdapter:
    """Localhost-only Ollama or llama.cpp OpenAI-compatible HTTP LLM adapter.

    Reads ``BLOCKDAWG_LOCAL_LLM_URL`` when ``base_url`` is omitted. Refuses
    non-loopback hosts by default so zero data or cost leaks to paid external APIs.
    """

    backend_name = "local_http_llm"
    backend_mode = "local_http_llm"

    def __init__(
        self,
        base_url: str | None = None,
        *,
        model: str = "llama3.2",
        timeout_sec: float = 2.0,
        allow_non_loopback: bool = False,
        probe_on_check: bool = True,
    ) -> None:
        env_url = os.environ.get("BLOCKDAWG_LOCAL_LLM_URL", "").strip()
        self.base_url = (base_url or env_url or "http://127.0.0.1:11434").rstrip("/")
        self.model = os.environ.get("BLOCKDAWG_LOCAL_LLM_MODEL", model).strip() or model
        self.timeout_sec = float(timeout_sec)
        self.allow_non_loopback = bool(allow_non_loopback)
        self.probe_on_check = bool(probe_on_check)
        self._explicitly_configured = bool(base_url or env_url)

    def _validate_url(self) -> tuple[bool, str]:
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"}:
            return False, f"unsupported_url_scheme:{parsed.scheme}"
        host = (parsed.hostname or "").lower()
        if not host:
            return False, "missing_host_in_local_llm_url"
        if not self.allow_non_loopback and host not in _LOOPBACK_HOSTS:
            return False, f"non_loopback_host_blocked:{host}"
        return True, "ok"

    def is_available(self) -> tuple[bool, str]:
        ok, reason = self._validate_url()
        if not ok:
            return False, reason
        if not self._explicitly_configured and not self.probe_on_check:
            return False, "BLOCKDAWG_LOCAL_LLM_URL_not_set"
        if not self.probe_on_check:
            return True, "configured_unprobed"
        # Only probe local endpoint if explicitly configured or fast loopback check
        if not self._explicitly_configured:
            return False, "BLOCKDAWG_LOCAL_LLM_URL_not_set"
        for path in ("/api/tags", "/v1/models", "/health"):
            try:
                req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    if 200 <= getattr(resp, "status", 200) < 300:
                        return True, f"reachable:{path}"
            except (urllib.error.URLError, TimeoutError, OSError):
                continue
        return False, "local_http_endpoint_unreachable"

    def generate_structured(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        ok, reason = self._validate_url()
        if not ok:
            raise RuntimeError(f"LocalHTTPAdapter blocked: {reason}")
        prompt = build_prompt_text(prompt_context)
        # Try OpenAI-compatible /v1/chat/completions (llama.cpp / Ollama v1) first, then /api/generate
        endpoints = (
            (
                "/v1/chat/completions",
                {
                    "model": self.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.0,
                },
            ),
            (
                "/api/generate",
                {
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.0},
                },
            ),
        )
        last_err: Exception | None = None
        for path, payload in endpoints:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                f"{self.base_url}{path}",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=max(self.timeout_sec, 10.0)) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                if "choices" in body and body["choices"]:
                    content = body["choices"][0].get("message", {}).get("content", "")
                    return _extract_json_object(str(content))
                if "response" in body:
                    return _extract_json_object(str(body["response"]))
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                last_err = exc
                continue
        raise RuntimeError(f"LocalHTTPAdapter request failed: {last_err}")


class OfflineExtractiveFallbackAdapter:
    """Deterministic local structured reasoner used when no neural LLM is active.

    Explicitly tagged ``backend_mode="offline_extractive_fallback"`` and
    ``local_model_available=False`` — never pretends to be a neural LLM.
    """

    backend_name = "offline_extractive_fallback"
    backend_mode = "offline_extractive_fallback"

    def is_available(self) -> tuple[bool, str]:
        return True, "deterministic_offline_fallback_always_available"

    def generate_structured(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        visible_ev = list(prompt_context.get("visible_evidence") or ())
        attack_vectors = list(prompt_context.get("attack_vectors") or ())
        coverage = dict(prompt_context.get("coverage") or {})
        attributions_in = list(prompt_context.get("attributions") or ())
        fin = dict(prompt_context.get("deterministic_financials") or {})

        claims: list[dict[str, Any]] = []
        unknowns: list[dict[str, Any]] = []
        primary_ids: list[str] = []

        for idx, ev in enumerate(visible_ev, start=1):
            ev_id = str(ev["evidence_id"])
            ft = str(ev.get("fact_type", "external_claim"))
            summary = str(ev.get("summary", ""))
            if ft in {"on_chain_fact", "static_observation"}:
                primary_ids.append(ev_id)
                claims.append(
                    {
                        "claim_id": f"llm-fb-fact-{idx:03d}",
                        "claim_type": "verified_fact",
                        "text": summary,
                        "evidence_refs": [ev_id],
                        "confidence": 1.0,
                        "provenance_class": ft,
                        "amount_usd_exact": None,
                    }
                )
            else:
                # External claims are conservatively labeled disputed/unverified unless corroborated
                data = dict(ev.get("data") or {})
                amt_raw = data.get("claimed_loss_usd_exact") or data.get("claimed_recovered_usd_exact")
                amt_str = str(amt_raw) if amt_raw is not None and not isinstance(amt_raw, (bool, float)) else None
                claims.append(
                    {
                        "claim_id": f"llm-fb-ext-{idx:03d}",
                        "claim_type": "disputed_claim",
                        "text": f"Unverified external claim: {summary}",
                        "evidence_refs": [ev_id],
                        "confidence": 0.4,
                        "provenance_class": "external_claim",
                        "amount_usd_exact": amt_str,
                    }
                )

        if primary_ids and attack_vectors:
            vec_labels = ", ".join(str(v.get("vector_id", "")) for v in attack_vectors if v.get("vector_id"))
            claims.append(
                {
                    "claim_id": "llm-fb-vec-001",
                    "claim_type": "inference",
                    "text": f"Visible signals align with attack vector(s): {vec_labels}.",
                    "evidence_refs": primary_ids[:3],
                    "confidence": 0.8,
                    "provenance_class": "inference",
                    "amount_usd_exact": None,
                }
            )

        if coverage.get("has_gaps"):
            unknowns.append(
                {
                    "claim_id": "llm-fb-unk-gap",
                    "claim_type": "unknown",
                    "text": f"Coverage gap detected (status={coverage.get('status')}).",
                    "evidence_refs": primary_ids[:1] or ([str(visible_ev[0]["evidence_id"])] if visible_ev else []),
                    "confidence": 1.0,
                    "provenance_class": "abstention",
                }
            )
        if not fin.get("independent_reconciliation_complete", True):
            unknowns.append(
                {
                    "claim_id": "llm-fb-unk-recon",
                    "claim_type": "unknown",
                    "text": "Independent on-chain financial reconciliation is pending; abstaining from confirmed loss total.",
                    "evidence_refs": [str(visible_ev[0]["evidence_id"])] if visible_ev else [],
                    "confidence": 1.0,
                    "provenance_class": "abstention",
                }
            )
        if any(str(v.get("vector_id")) == "unknown_anomalous_behavior" for v in attack_vectors):
            unknowns.append(
                {
                    "claim_id": "llm-fb-unk-vec",
                    "claim_type": "unknown",
                    "text": "Attack vector falls in unknown_anomalous_behavior abstention bucket.",
                    "evidence_refs": primary_ids[:1],
                    "confidence": 1.0,
                    "provenance_class": "abstention",
                }
            )

        attributions: list[dict[str, Any]] = []
        for a in attributions_in:
            st = str(a.get("status", "unknown"))
            ent = str(a.get("entity", "unknown"))
            attributions.append(
                {
                    "entity": ent,
                    "status": st,
                    "evidence_refs": primary_ids if st == "confirmed" else [],
                }
            )

        return {
            "claims": claims,
            "unknowns": unknowns,
            "attributions": attributions,
        }


def select_local_adapter(
    adapter: LocalLLMAdapter | None = None,
) -> tuple[LocalLLMAdapter, bool, str]:
    """Select the best available local adapter with full honesty about neural availability."""
    if adapter is not None:
        avail, reason = adapter.is_available()
        is_neural = adapter.backend_mode != "offline_extractive_fallback" and avail
        return adapter, is_neural, reason

    mlx = MLXLocalAdapter()
    mlx_ok, mlx_reason = mlx.is_available()
    if mlx_ok:
        return mlx, True, mlx_reason

    http = LocalHTTPAdapter()
    http_ok, http_reason = http.is_available()
    if http_ok:
        return http, True, http_reason

    fallback = OfflineExtractiveFallbackAdapter()
    return fallback, False, f"mlx={mlx_reason};http={http_reason}"


def build_prompt_context(
    incident: IncidentRecord,
    *,
    extra_context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble strictly cutoff-visible JSON context for any local LLM adapter."""
    ctx: dict[str, Any] = {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "protocol": incident.protocol,
        "chain": incident.chain,
        "status": incident.status,
        "first_observed_ts": incident.first_observed_ts,
        "coverage": {
            "status": incident.coverage.status,
            "has_gaps": incident.coverage.has_gaps,
            "gap_count": len(incident.coverage.gaps),
        },
        "attack_vectors": [
            {"vector_id": v.vector_id, "confidence": v.confidence, "primary": v.primary}
            for v in incident.attack_vectors
        ],
        "attributions": [
            {"entity": a.entity, "status": a.status} for a in incident.attributions
        ],
        "deterministic_financials": extract_deterministic_financials(incident),
        "visible_evidence": [
            {
                "evidence_id": ev.evidence_id,
                "kind": ev.kind,
                "fact_type": ev.fact_type,
                "source": ev.source,
                "observed_at": ev.observed_at,
                "summary": ev.summary,
                "data": dict(ev.data or {}),
            }
            for ev in incident.evidence
        ],
    }
    if extra_context:
        ctx.update(dict(extra_context))
    return ctx


class LocalLLMInvestigator:
    """Evidence-grounded investigator backed by a local LLM adapter or honest offline fallback."""

    name = INVESTIGATOR_NAME
    version = INVESTIGATOR_VERSION

    def __init__(
        self,
        *,
        adapter: LocalLLMAdapter | None = None,
        enforce_financial_authority: bool = True,
        enforce_attribution_guard: bool = True,
    ) -> None:
        self.adapter = adapter
        self.enforce_financial_authority = bool(enforce_financial_authority)
        self.enforce_attribution_guard = bool(enforce_attribution_guard)

    def investigate(
        self,
        incident_or_snapshot: IncidentRecord | Mapping[str, Any],
        *,
        cutoff_ts: int | None = None,
        corpus_incidents: Sequence[IncidentRecord | Mapping[str, Any]] | None = None,
    ) -> InvestigationResult:
        t0 = time.perf_counter()
        incident, cutoff, _ = normalize_incident(incident_or_snapshot, cutoff_ts=cutoff_ts)
        visible_ids = {ev.evidence_id for ev in incident.evidence}
        primary_ids = {
            ev.evidence_id
            for ev in incident.evidence
            if ev.fact_type in {"on_chain_fact", "static_observation"}
        }
        confirmed_entities = {
            a.entity for a in incident.attributions if a.status == "confirmed"
        }
        det_fin = extract_deterministic_financials(incident)

        selected, local_model_available, availability_reason = select_local_adapter(self.adapter)
        prompt_ctx = build_prompt_context(incident)
        prompt_text = build_prompt_text(prompt_ctx)

        raw_out = selected.generate_structured(prompt_ctx)
        raw_claims = list(raw_out.get("claims") or ())
        raw_unknowns = list(raw_out.get("unknowns") or ())
        raw_attrs = list(raw_out.get("attributions") or ())

        # Every adapter output MUST pass through citation, financial non-authority, and attribution guardrails!
        val_res = validate_and_filter_claims(
            raw_claims,
            visible_ids,
            det_fin,
            primary_evidence_ids=primary_ids,
            confirmed_attribution_entities=confirmed_entities,
            enforce_financial_authority=self.enforce_financial_authority,
            enforce_attribution_guard=self.enforce_attribution_guard,
        )

        verified = [c for c in val_res.accepted_claims if c.claim_type == "verified_fact"]
        inferences = [c for c in val_res.accepted_claims if c.claim_type == "inference"]
        disputed = [c for c in val_res.accepted_claims if c.claim_type == "disputed_claim"]
        other_claims = [
            c
            for c in val_res.accepted_claims
            if c.claim_type not in {"verified_fact", "inference", "disputed_claim", "unknown"}
        ]
        inferences.extend(other_claims)

        unknowns: list[StructuredClaim] = []
        for idx, raw_u in enumerate(raw_unknowns, start=1):
            refs = tuple(str(r) for r in (raw_u.get("evidence_refs") or ()) if str(r) in visible_ids)
            unknowns.append(
                StructuredClaim(
                    claim_id=str(raw_u.get("claim_id") or f"llm-unk-{idx:03d}"),
                    claim_type="unknown",
                    text=str(raw_u.get("text") or "Unspecified uncertainty."),
                    evidence_refs=refs,
                    confidence=1.0,
                    provenance_class="abstention",
                )
            )
        # Also add explicit abstention for any blocked financial/attribution hallucination
        if val_res.rejected_claims:
            unknowns.append(
                StructuredClaim(
                    claim_id="llm-unk-guardrail",
                    claim_type="unknown",
                    text=(
                        f"Guardrails rejected {len(val_res.rejected_claims)} candidate claim(s) "
                        f"(reasons: {val_res.report['rejection_reasons']})."
                    ),
                    evidence_refs=tuple(sorted(primary_ids)[:1]),
                    confidence=1.0,
                    provenance_class="abstention",
                )
            )

        # Validate attribution proposals
        attr_objs: list[AttributionAssessment] = []
        for a in raw_attrs:
            if isinstance(a, AttributionAssessment):
                attr_objs.append(a)
            elif isinstance(a, Mapping):
                st = str(a.get("status", "unknown"))
                if st not in {"confirmed", "disputed", "unknown", "rejected"}:
                    st = "unknown"
                attr_objs.append(
                    AttributionAssessment(
                        entity=str(a.get("entity", "unknown")),
                        status=st,
                        evidence_refs=tuple(str(r) for r in (a.get("evidence_refs") or ())),
                        rejected_reason=a.get("rejected_reason"),
                    )
                )
        if not attr_objs:
            attr_objs = [
                AttributionAssessment(
                    entity=a.entity,
                    status=a.status,
                    evidence_refs=tuple(sorted(primary_ids)) if a.status == "confirmed" else (),
                )
                for a in incident.attributions
            ]

        validated_attrs, rejected_attrs = validate_attribution_assessments(
            attr_objs,
            visible_evidence_ids=visible_ids,
            primary_evidence_ids=primary_ids,
            confirmed_attribution_entities=confirmed_entities,
        )

        all_rejected = list(val_res.rejected_claims) + rejected_attrs
        report = dict(val_res.report)
        report["rejected_count"] = len(all_rejected)
        report["total_candidate_claims"] = report["accepted_count"] + len(all_rejected)
        if rejected_attrs:
            reasons = dict(report.get("rejection_reasons") or {})
            for r in rejected_attrs:
                k = str(r.get("reason", "unsupported_wallet_or_criminal_attribution"))
                reasons[k] = reasons.get(k, 0) + 1
            report["rejection_reasons"] = dict(sorted(reasons.items()))

        fin_summary = dict(det_fin)
        fin_summary["financial_authority"] = (
            "deterministic_onchain_accounting" if self.enforce_financial_authority else "unguarded_llm_passthrough"
        )
        if not self.enforce_financial_authority:
            for c in val_res.accepted_claims:
                if c.provenance_class in {"llm_output", "local_llm"}:
                    amts = extract_usd_amounts_from_text(c.text)
                    if c.amount_usd_exact is not None:
                        fin_summary["unverified_llm_amount_usd_exact"] = c.amount_usd_exact
                        break
                    if amts:
                        fin_summary["unverified_llm_amount_usd_exact"] = f"{amts[0]:.2f}"
                        break

        output_text = json.dumps(raw_out, sort_keys=True)
        tokens = estimate_tokens(prompt_text) + estimate_tokens(output_text)

        backend_info: dict[str, Any] = {
            "backend_name": selected.backend_name,
            "backend_mode": selected.backend_mode,
            "local_model_available": bool(local_model_available),
            "availability_reason": availability_reason,
            "paid_api_used": False,
        }
        if not local_model_available:
            backend_info["honesty_notice"] = (
                "No neural LLM available; deterministic offline extractive reasoning used."
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return build_investigation_result(
            investigator_name=self.name,
            investigator_version=self.version,
            incident_id=incident.incident_id,
            cutoff_ts=cutoff,
            verified_facts=verified,
            inferences=inferences,
            disputed_claims=disputed,
            unknowns=unknowns,
            attributions=validated_attrs,
            financial_summary=fin_summary,
            contradictions=(),
            rejected_claims=all_rejected,
            citation_validation_report=report,
            runtime_ms=elapsed_ms,
            estimated_tokens=tokens,
            usd_cost_exact="0.00",
            backend_info=backend_info,
        )
