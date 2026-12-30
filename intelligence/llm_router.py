"""3-tier LLM router, trainable pure-Python small model, and honest offline reasoner.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Architecture:
  - Tier 1 (``FrontierHTTPAdapter``): opt-in OpenAI-compatible, Anthropic, or
    Gemini JSON HTTP adapter over ``urllib.request``. Disabled by default
    (zero outbound paid API calls unless explicitly enabled with an API key).
    Tracks exact-``Decimal`` USD cost estimates.
  - Tier 2 (``LocalOpenWeightAdapter``): wraps ``investigators.local_llm.MLXLocalAdapter``
    (Apple Silicon ``mlx_lm``, lazy ``find_spec``) and loopback-only
    ``LocalHTTPAdapter`` (Ollama / llama.cpp / vLLM). Enforces strict
    SSRF/loopback validation.
  - Tier 3 (``SpecializedSmallModel`` + optional ``SmallLLMHTTPAdapter``):
    a real trainable pure-Python hashed word+char n-gram + numeric-bucket
    regularized logistic regression classifier and observable extractor trained
    via deterministic L2 + diagonal-Fisher EWC-anchored SGD with replay support.
    Zero hardcoded attack signatures.
  - Honest Offline Fallback (``HonestOfflineReasoner``): deterministic,
    evidence-grounded hypothesis synthesis & assumption-challenging when no
    frontier or local neural LLM is live. Always stamps
    ``is_neural_llm=False``, ``local_model_available=False``,
    ``paid_api_used=False``, ``backend_mode="offline_structured_reasoner"``,
    and an explicit ``honesty_notice``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import hashlib
import ipaddress
import json
import math
import os
import re
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable
import urllib.error
import urllib.parse
import urllib.request

from intelligence.contracts import (
    ClaimRecord,
    ResearchDocument,
    SignalObservation,
    SubsystemVerdict,
    sha256_canonical,
    validate_unit_float,
)
from investigators.local_llm import (
    LocalHTTPAdapter,
    MLXLocalAdapter,
    _LOOPBACK_HOSTS,
    _extract_json_object,
)

LLM_ROUTER_VERSION = "0.5.0"

_FRONTIER_PROVIDERS: frozenset[str] = frozenset({"openai", "anthropic", "gemini"})
_DEFAULT_FRONTIER_URLS: dict[str, str] = {
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com",
}
_DEFAULT_FRONTIER_MODELS: dict[str, str] = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-sonnet-20241022",
    "gemini": "gemini-2.0-flash",
}
# Conservative default rates (USD per 1M tokens) used ONLY when caller omits rates.
_DEFAULT_RATES_PER_M: dict[str, tuple[str, str]] = {
    "openai": ("0.15", "0.60"),
    "anthropic": ("3.00", "15.00"),
    "gemini": ("0.10", "0.40"),
}

_WORD_RE = re.compile(r"[a-zA-Z0-9_]+")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]{4,64}")
_NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "are",
        "was",
        "were",
        "has",
        "have",
        "had",
        "not",
        "but",
        "can",
        "may",
        "will",
        "into",
        "over",
        "under",
        "when",
        "where",
        "which",
        "while",
        "than",
        "then",
        "such",
        "also",
        "only",
        "been",
        "its",
    }
)


# ---------------------------------------------------------------------------
# Shared utilities & strict URL / SSRF guards
# ---------------------------------------------------------------------------

def _is_loopback_host(host: str) -> bool:
    cleaned = (host or "").strip().lower().strip("[]")
    if not cleaned:
        return False
    if cleaned in _LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
        return ip.is_loopback
    except ValueError:
        return False


def validate_http_url(
    url: str,
    *,
    require_loopback: bool = False,
    require_https: bool = False,
) -> tuple[bool, str]:
    """Validate URL scheme, host presence, optional strict loopback guard, and optional HTTPS guard."""
    if not isinstance(url, str) or not url.strip():
        return False, "empty_url"
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        return False, f"unsupported_url_scheme:{parsed.scheme}"
    if require_https and parsed.scheme != "https":
        return False, f"insecure_http_blocked:{parsed.scheme}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing_url_host"
    if require_loopback and not _is_loopback_host(host):
        return False, f"non_loopback_host_blocked:{host}"
    return True, "ok"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing SSRF via HTTP 3xx on loopback adapters."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("http_redirect_blocked_on_loopback_adapter")

    def http_error_301(self, req, fp, code, msg, headers):
        raise ValueError("http_redirect_blocked_on_loopback_adapter")

    def http_error_302(self, req, fp, code, msg, headers):
        raise ValueError("http_redirect_blocked_on_loopback_adapter")

    def http_error_303(self, req, fp, code, msg, headers):
        raise ValueError("http_redirect_blocked_on_loopback_adapter")

    def http_error_307(self, req, fp, code, msg, headers):
        raise ValueError("http_redirect_blocked_on_loopback_adapter")

    def http_error_308(self, req, fp, code, msg, headers):
        raise ValueError("http_redirect_blocked_on_loopback_adapter")


def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


def _loopback_http_probe(
    base_url: str,
    *,
    timeout_sec: float,
    allow_non_loopback: bool = False,
) -> tuple[bool, str]:
    """Probe loopback LLM endpoint with HTTP redirects strictly disabled."""
    ok, reason = validate_http_url(base_url, require_loopback=not allow_non_loopback)
    if not ok:
        return False, reason
    opener = _build_no_redirect_opener()
    base = base_url.rstrip("/")
    for path in ("/api/tags", "/v1/models", "/health"):
        try:
            req = urllib.request.Request(f"{base}{path}", method="GET")
            with opener.open(req, timeout=timeout_sec) as resp:
                if 200 <= getattr(resp, "status", 200) < 300:
                    return True, f"reachable:{path}"
        except ValueError as exc:
            if "http_redirect_blocked_on_loopback_adapter" in str(exc):
                return False, "http_redirect_blocked_on_loopback_adapter"
            return False, str(exc)
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return False, "local_http_endpoint_unreachable"


def _loopback_http_generate(
    base_url: str,
    *,
    model: str,
    prompt_context: Mapping[str, Any],
    timeout_sec: float,
    allow_non_loopback: bool = False,
) -> dict[str, Any]:
    """POST to loopback OpenAI-compatible or Ollama endpoint with HTTP redirects strictly disabled."""
    ok, reason = validate_http_url(base_url, require_loopback=not allow_non_loopback)
    if not ok:
        raise RuntimeError(f"Loopback HTTP adapter blocked: {reason}")
    opener = _build_no_redirect_opener()
    base = base_url.rstrip("/")
    task = str(prompt_context.get("task", "investigate"))
    prompt = _build_task_prompt(task, prompt_context)
    endpoints = (
        (
            "/v1/chat/completions",
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.0,
            },
        ),
        (
            "/api/generate",
            {
                "model": model,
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
            f"{base}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(req, timeout=max(timeout_sec, 10.0)) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            if isinstance(body, Mapping):
                if "choices" in body and body["choices"]:
                    content = body["choices"][0].get("message", {}).get("content", "")
                    return _extract_json_object(str(content))
                if "response" in body:
                    return _extract_json_object(str(body["response"]))
        except ValueError as exc:
            if "http_redirect_blocked_on_loopback_adapter" in str(exc):
                raise RuntimeError("http_redirect_blocked_on_loopback_adapter") from exc
            last_err = exc
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_err = exc
            continue
    raise RuntimeError(f"Loopback HTTP adapter request failed: {last_err}")


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _dec(value: str | int | Decimal, name: str = "value") -> Decimal:
    if isinstance(value, (bool, float)):
        raise ValueError(f"{name} must be exact Decimal/int/str (not {type(value).__name__})")
    try:
        d = Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"Invalid Decimal for {name}: {value!r}") from exc
    if not d.is_finite():
        raise ValueError(f"Non-finite Decimal for {name}: {value!r}")
    return d


def _fmt_usd_cost(value: Decimal) -> str:
    return format(value.quantize(Decimal("0.000001")), "f")


def _sigmoid(x: float) -> float:
    if x >= 35.0:
        return 1.0 - 1e-15
    if x <= -35.0:
        return 1e-15
    if x >= 0.0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _stable_hash_bucket(key: str, dim: int) -> tuple[int, float]:
    """Deterministic feature hashing via BLAKE2b (immune to PYTHONHASHSEED)."""
    digest = hashlib.blake2b(key.encode("utf-8"), digest_size=8).digest()
    val = int.from_bytes(digest, "big")
    idx = val % dim
    sign = 1.0 if ((val >> 63) & 1) == 0 else -1.0
    return idx, sign


def _coerce_observation(obs: SignalObservation | Mapping[str, Any]) -> SignalObservation:
    if isinstance(obs, SignalObservation):
        return obs
    return SignalObservation.from_dict(obs)


def _build_task_prompt(task: str, prompt_context: Mapping[str, Any]) -> str:
    instructions = {
        "hypothesis_generation": (
            "Generate at least 2 competing causal hypotheses (including at least 1 benign alternative) "
            "grounded strictly in visible_evidence_ids. Never emit financial totals or actor attributions. "
            "Return strict JSON: {hypotheses: [{hypothesis_id, kind, statement, evidence_refs, confidence}], "
            "risk_score, epistemic_uncertainty}."
        ),
        "research_interpretation": (
            "Extract testable behavioral mechanics and observable indicators strictly from the provided "
            "research document. Preserve publication_time; never invent incident IDs or dates. "
            "Return strict JSON: {mechanics: [...], testable_observables: [...], summary}."
        ),
        "challenge_assumptions": (
            "Steelman the strongest dissenting interpretation against the leading verdict and propose "
            "concrete next_best_evidence items that would falsify the leading hypothesis. "
            "Return strict JSON: {leading_hypothesis, steelmanned_dissent, alternative_assumptions: [...], "
            "next_best_evidence: [...]}."
        ),
        "classify": (
            "Classify the blind behavioral observation and list key observable spans without inventing "
            "monetary values or actor attributions. "
            "Return strict JSON: {label, risk_score, confidence, observable_spans: [...]}."
        ),
        "investigate": (
            "Investigate the observation using ONLY visible_evidence_ids. Never invent dollar amounts "
            "or unsupported actor attributions. "
            "Return strict JSON: {hypotheses: [...], unknowns: [...], risk_score, confidence}."
        ),
    }
    directive = instructions.get(task, instructions["investigate"])
    return (
        f"You are BlockDawg's evidence-grounded security reasoning engine (task={task}). "
        f"{directive}\n"
        + json.dumps(dict(prompt_context), sort_keys=True)
    )


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Common Adapter Protocol
# ---------------------------------------------------------------------------

@runtime_checkable
class LLMBackendAdapter(Protocol):
    """Common protocol for Tier 1, Tier 2, Tier 3, and honest offline backends."""

    tier: str
    backend_name: str
    backend_mode: str
    model_id: str
    is_neural_llm: bool
    paid_api: bool

    def is_available(self) -> tuple[bool, str]:
        """Return ``(available, reason)`` without raising."""
        ...

    def complete_json(self, task: str, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        """Execute *task* on *prompt_context* and return a structured JSON dict."""
        ...

    def build_provenance(
        self,
        *,
        available: bool,
        reason: str,
        usd_cost_exact: str = "0.000000",
    ) -> dict[str, Any]:
        """Return honest provenance metadata for this backend."""
        ...


# ---------------------------------------------------------------------------
# Tier 1: Frontier HTTP Adapter (opt-in ONLY, disabled by default)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FrontierConfig:
    """Explicit opt-in configuration for Tier 1 frontier LLM HTTP providers."""

    provider: str = "openai"
    api_key: str = ""
    model: str = ""
    base_url: str = ""
    enabled: bool = False
    timeout_sec: float = 15.0
    max_tokens: int = 1024
    input_cost_per_million_usd: str = ""
    output_cost_per_million_usd: str = ""
    allow_insecure_http: bool = False

    def __post_init__(self) -> None:
        prov = (self.provider or "openai").strip().lower()
        if prov not in _FRONTIER_PROVIDERS:
            raise ValueError(
                f"Unsupported frontier provider {prov!r}; expected one of {sorted(_FRONTIER_PROVIDERS)}"
            )
        object.__setattr__(self, "provider", prov)
        object.__setattr__(self, "api_key", (self.api_key or "").strip())
        model = (self.model or "").strip() or _DEFAULT_FRONTIER_MODELS[prov]
        object.__setattr__(self, "model", model)
        url = (self.base_url or "").strip().rstrip("/") or _DEFAULT_FRONTIER_URLS[prov]
        object.__setattr__(self, "base_url", url)
        object.__setattr__(self, "enabled", bool(self.enabled))
        object.__setattr__(self, "timeout_sec", max(0.5, float(self.timeout_sec)))
        object.__setattr__(self, "max_tokens", max(64, int(self.max_tokens)))
        object.__setattr__(self, "allow_insecure_http", bool(self.allow_insecure_http))
        default_in, default_out = _DEFAULT_RATES_PER_M[prov]
        in_rate = _dec(self.input_cost_per_million_usd or default_in, "input_cost_per_million_usd")
        out_rate = _dec(self.output_cost_per_million_usd or default_out, "output_cost_per_million_usd")
        if in_rate < 0 or out_rate < 0:
            raise ValueError("Token cost rates must be >= 0")
        object.__setattr__(self, "input_cost_per_million_usd", format(in_rate, "f"))
        object.__setattr__(self, "output_cost_per_million_usd", format(out_rate, "f"))

    @classmethod
    def from_env(cls) -> "FrontierConfig":
        """Load configuration from env vars; remains disabled unless explicitly opted in."""
        provider = os.environ.get("BLOCKDAWG_FRONTIER_PROVIDER", "openai").strip().lower() or "openai"
        if provider not in _FRONTIER_PROVIDERS:
            provider = "openai"
        api_key = os.environ.get("BLOCKDAWG_FRONTIER_API_KEY", "").strip()
        model = os.environ.get("BLOCKDAWG_FRONTIER_MODEL", "").strip()
        base_url = os.environ.get("BLOCKDAWG_FRONTIER_URL", "").strip()
        enabled = _env_truthy("BLOCKDAWG_FRONTIER_ENABLED") and bool(api_key)
        allow_insecure_http = _env_truthy("BLOCKDAWG_FRONTIER_ALLOW_INSECURE_HTTP")
        in_rate = os.environ.get("BLOCKDAWG_FRONTIER_INPUT_RATE_PER_M", "").strip()
        out_rate = os.environ.get("BLOCKDAWG_FRONTIER_OUTPUT_RATE_PER_M", "").strip()
        return cls(
            provider=provider,
            api_key=api_key,
            model=model,
            base_url=base_url,
            enabled=enabled,
            input_cost_per_million_usd=in_rate,
            output_cost_per_million_usd=out_rate,
            allow_insecure_http=allow_insecure_http,
        )


class FrontierHTTPAdapter:
    """Tier 1 frontier LLM adapter (OpenAI, Anthropic, Gemini) over ``urllib.request``.

    Disabled by default: zero outbound requests or costs unless ``enabled=True``
    AND a non-empty API key is explicitly provided.
    """

    tier = "tier1_frontier"
    is_neural_llm = True
    paid_api = True

    def __init__(self, config: FrontierConfig | None = None) -> None:
        self.config = config if config is not None else FrontierConfig.from_env()
        self.backend_name = f"frontier_{self.config.provider}"
        self.backend_mode = f"frontier_http_{self.config.provider}"
        self.model_id = self.config.model
        self.total_cost_usd_exact: Decimal = Decimal("0")
        self.total_input_tokens: int = 0
        self.total_output_tokens: int = 0
        self.call_count: int = 0

    def is_available(self) -> tuple[bool, str]:
        if not self.config.enabled:
            return False, "frontier_disabled_by_default"
        if not self.config.api_key:
            return False, "frontier_api_key_missing"
        ok, reason = validate_http_url(
            self.config.base_url,
            require_loopback=False,
            require_https=not self.config.allow_insecure_http,
        )
        if not ok:
            return False, reason
        return True, f"frontier_enabled:{self.config.provider}:{self.config.model}"

    def _compute_cost(self, input_tokens: int, output_tokens: int) -> Decimal:
        in_rate = _dec(self.config.input_cost_per_million_usd, "input_cost_per_million_usd")
        out_rate = _dec(self.config.output_cost_per_million_usd, "output_cost_per_million_usd")
        million = Decimal("1000000")
        return (Decimal(max(0, input_tokens)) * in_rate + Decimal(max(0, output_tokens)) * out_rate) / million

    def _build_request(self, prompt: str) -> tuple[str, dict[str, Any], dict[str, str]]:
        prov = self.config.provider
        base = self.config.base_url.rstrip("/")
        if prov == "openai":
            url = base if base.endswith("/v1/chat/completions") else f"{base}/v1/chat/completions"
            payload: dict[str, Any] = {
                "model": self.config.model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.0,
                "max_tokens": self.config.max_tokens,
            }
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.config.api_key}",
            }
            return url, payload, headers
        if prov == "anthropic":
            url = base if base.endswith("/v1/messages") else f"{base}/v1/messages"
            payload = {
                "model": self.config.model,
                "max_tokens": self.config.max_tokens,
                "temperature": 0.0,
                "messages": [{"role": "user", "content": prompt}],
            }
            headers = {
                "Content-Type": "application/json",
                "x-api-key": self.config.api_key,
                "anthropic-version": "2023-06-01",
            }
            return url, payload, headers
        # gemini
        if base.endswith(":generateContent"):
            url = f"{base}?key={urllib.parse.quote(self.config.api_key, safe='')}"
        else:
            model_path = urllib.parse.quote(self.config.model, safe="-_.")
            url = (
                f"{base}/v1beta/models/{model_path}:generateContent"
                f"?key={urllib.parse.quote(self.config.api_key, safe='')}"
            )
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0.0,
                "maxOutputTokens": self.config.max_tokens,
            },
        }
        headers = {"Content-Type": "application/json"}
        return url, payload, headers

    def _parse_response(
        self,
        body: Mapping[str, Any],
        prompt: str,
    ) -> tuple[dict[str, Any], int, int]:
        prov = self.config.provider
        raw_text = ""
        in_tok = _estimate_tokens(prompt)
        out_tok = 0
        if prov == "openai":
            choices = body.get("choices") or []
            if choices and isinstance(choices[0], Mapping):
                msg = choices[0].get("message") or {}
                raw_text = str(msg.get("content") or "")
            usage = body.get("usage") or {}
            if isinstance(usage, Mapping):
                in_tok = int(usage.get("prompt_tokens", in_tok) or in_tok)
                out_tok = int(usage.get("completion_tokens", _estimate_tokens(raw_text)) or 0)
        elif prov == "anthropic":
            content = body.get("content") or []
            if content and isinstance(content[0], Mapping):
                raw_text = str(content[0].get("text") or "")
            usage = body.get("usage") or {}
            if isinstance(usage, Mapping):
                in_tok = int(usage.get("input_tokens", in_tok) or in_tok)
                out_tok = int(usage.get("output_tokens", _estimate_tokens(raw_text)) or 0)
        else:
            cands = body.get("candidates") or []
            if cands and isinstance(cands[0], Mapping):
                parts = (cands[0].get("content") or {}).get("parts") or []
                if parts and isinstance(parts[0], Mapping):
                    raw_text = str(parts[0].get("text") or "")
            usage = body.get("usageMetadata") or {}
            if isinstance(usage, Mapping):
                in_tok = int(usage.get("promptTokenCount", in_tok) or in_tok)
                out_tok = int(usage.get("candidatesTokenCount", _estimate_tokens(raw_text)) or 0)
        if out_tok == 0 and raw_text:
            out_tok = _estimate_tokens(raw_text)
        return _extract_json_object(raw_text), max(0, in_tok), max(0, out_tok)

    def complete_json(self, task: str, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        avail, reason = self.is_available()
        if not avail:
            raise RuntimeError(f"FrontierHTTPAdapter unavailable: {reason}")
        prompt = _build_task_prompt(task, prompt_context)
        url, payload, headers = self._build_request(prompt)
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_sec) as resp:
                raw_bytes = resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"FrontierHTTPAdapter request failed: {exc}") from exc
        try:
            body = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"FrontierHTTPAdapter invalid JSON response: {exc}") from exc
        if not isinstance(body, Mapping):
            raise RuntimeError("FrontierHTTPAdapter expected JSON object response")
        parsed, in_tok, out_tok = self._parse_response(body, prompt)
        cost = self._compute_cost(in_tok, out_tok)
        self.total_cost_usd_exact += cost
        self.total_input_tokens += in_tok
        self.total_output_tokens += out_tok
        self.call_count += 1
        parsed["_call_meta"] = {
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "usd_cost_exact": _fmt_usd_cost(cost),
        }
        return parsed

    def build_provenance(
        self,
        *,
        available: bool,
        reason: str,
        usd_cost_exact: str = "0.000000",
    ) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "backend_name": self.backend_name,
            "backend_mode": self.backend_mode,
            "model_id": self.model_id,
            "is_neural_llm": bool(available),
            "local_model_available": False,
            "paid_api_used": bool(available),
            "availability_reason": reason,
            "usd_cost_exact": usd_cost_exact,
            "cumulative_usd_cost_exact": _fmt_usd_cost(self.total_cost_usd_exact),
        }


# ---------------------------------------------------------------------------
# Tier 2: Local Open-Weight Adapter (MLX + Loopback HTTP with SSRF guard)
# ---------------------------------------------------------------------------

class LocalOpenWeightAdapter:
    """Tier 2 local open-weight LLM adapter (Apple Silicon MLX or loopback HTTP).

    Strictly blocks non-loopback hosts by default so zero private investigation
    data or paid API spend leaves the machine.
    """

    tier = "tier2_local_open_weight"
    backend_name = "local_open_weight"
    backend_mode = "local_open_weight_llm"
    is_neural_llm = True
    paid_api = False

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str = "llama3.2",
        mlx_model_id: str = "mlx-community/Llama-3.2-3B-Instruct-4bit",
        mlx_module: Any | None = None,
        mlx_adapter: MLXLocalAdapter | None = None,
        http_adapter: LocalHTTPAdapter | None = None,
        allow_non_loopback: bool = False,
        timeout_sec: float = 2.0,
        probe_on_check: bool = True,
    ) -> None:
        self.allow_non_loopback = bool(allow_non_loopback)
        self.timeout_sec = float(timeout_sec)
        self.probe_on_check = bool(probe_on_check)
        self._custom_http_adapter = http_adapter is not None
        self.mlx_adapter = mlx_adapter or MLXLocalAdapter(
            model_id=mlx_model_id,
            mlx_module=mlx_module,
        )
        self.http_adapter = http_adapter or LocalHTTPAdapter(
            base_url=base_url,
            model=model,
            timeout_sec=timeout_sec,
            allow_non_loopback=allow_non_loopback,
            probe_on_check=probe_on_check,
        )
        self.model_id = self.http_adapter.model
        self._active_sub: MLXLocalAdapter | LocalHTTPAdapter | None = None

    def _http_is_available(self) -> tuple[bool, str]:
        if self._custom_http_adapter:
            return self.http_adapter.is_available()
        if not getattr(self.http_adapter, "_explicitly_configured", False):
            return False, "BLOCKDAWG_LOCAL_LLM_URL_not_set"
        if not self.probe_on_check:
            return validate_http_url(
                self.http_adapter.base_url,
                require_loopback=not self.allow_non_loopback,
            )
        return _loopback_http_probe(
            self.http_adapter.base_url,
            timeout_sec=self.timeout_sec,
            allow_non_loopback=self.allow_non_loopback,
        )

    def _select_backend(self) -> tuple[MLXLocalAdapter | LocalHTTPAdapter | None, str]:
        # Strictly verify SSRF/loopback guard on HTTP adapter before anything else
        http_url_ok, http_url_reason = validate_http_url(
            self.http_adapter.base_url,
            require_loopback=not self.allow_non_loopback,
        )
        mlx_ok, mlx_reason = self.mlx_adapter.is_available()
        if mlx_ok:
            self.model_id = self.mlx_adapter.model_id
            self.backend_mode = self.mlx_adapter.backend_mode
            self.backend_name = self.mlx_adapter.backend_name
            return self.mlx_adapter, mlx_reason
        if not http_url_ok:
            return None, f"mlx={mlx_reason};http={http_url_reason}"
        http_ok, http_reason = self._http_is_available()
        if http_ok:
            self.model_id = self.http_adapter.model
            self.backend_mode = self.http_adapter.backend_mode
            self.backend_name = self.http_adapter.backend_name
            return self.http_adapter, http_reason
        return None, f"mlx={mlx_reason};http={http_reason}"

    def is_available(self) -> tuple[bool, str]:
        selected, reason = self._select_backend()
        self._active_sub = selected
        return selected is not None, reason

    def complete_json(self, task: str, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        selected, reason = self._select_backend()
        if selected is None:
            raise RuntimeError(f"LocalOpenWeightAdapter unavailable: {reason}")
        self._active_sub = selected
        enriched = dict(prompt_context)
        enriched["task"] = task
        if selected is self.http_adapter and not self._custom_http_adapter:
            return _loopback_http_generate(
                self.http_adapter.base_url,
                model=self.http_adapter.model,
                prompt_context=enriched,
                timeout_sec=self.timeout_sec,
                allow_non_loopback=self.allow_non_loopback,
            )
        return selected.generate_structured(enriched)

    def build_provenance(
        self,
        *,
        available: bool,
        reason: str,
        usd_cost_exact: str = "0.000000",
    ) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "backend_name": self.backend_name,
            "backend_mode": self.backend_mode,
            "model_id": self.model_id,
            "is_neural_llm": bool(available),
            "local_model_available": bool(available),
            "paid_api_used": False,
            "availability_reason": reason,
            "usd_cost_exact": "0.000000",
        }


# ---------------------------------------------------------------------------
# Tier 3: Optional Small Local HTTP LLM + Trainable Pure-Python Small Model
# ---------------------------------------------------------------------------

class SmallLLMHTTPAdapter:
    """Optional loopback-only HTTP endpoint for a small (0.5B-3B) local model."""

    tier = "tier3_specialized_small"
    backend_name = "small_local_http_llm"
    backend_mode = "small_local_http_llm"
    is_neural_llm = True
    paid_api = False

    def __init__(
        self,
        base_url: str,
        *,
        model: str = "qwen2.5:1.5b",
        timeout_sec: float = 2.0,
        allow_non_loopback: bool = False,
        probe_on_check: bool = True,
    ) -> None:
        self.base_url = (base_url or "").strip().rstrip("/")
        self.model_id = (model or "qwen2.5:1.5b").strip()
        self.timeout_sec = float(timeout_sec)
        self.allow_non_loopback = bool(allow_non_loopback)
        self.probe_on_check = bool(probe_on_check)
        self._inner = LocalHTTPAdapter(
            base_url=self.base_url,
            model=self.model_id,
            timeout_sec=timeout_sec,
            allow_non_loopback=allow_non_loopback,
            probe_on_check=probe_on_check,
        )

    def is_available(self) -> tuple[bool, str]:
        ok, reason = validate_http_url(
            self.base_url,
            require_loopback=not self.allow_non_loopback,
        )
        if not ok:
            return False, reason
        if not self.probe_on_check:
            return True, "configured_unprobed"
        return _loopback_http_probe(
            self.base_url,
            timeout_sec=self.timeout_sec,
            allow_non_loopback=self.allow_non_loopback,
        )

    def complete_json(self, task: str, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        ok, reason = validate_http_url(
            self.base_url,
            require_loopback=not self.allow_non_loopback,
        )
        if not ok:
            raise RuntimeError(f"SmallLLMHTTPAdapter blocked: {reason}")
        enriched = dict(prompt_context)
        enriched["task"] = task
        return _loopback_http_generate(
            self.base_url,
            model=self.model_id,
            prompt_context=enriched,
            timeout_sec=self.timeout_sec,
            allow_non_loopback=self.allow_non_loopback,
        )

    def build_provenance(
        self,
        *,
        available: bool,
        reason: str,
        usd_cost_exact: str = "0.000000",
    ) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "backend_name": self.backend_name,
            "backend_mode": self.backend_mode,
            "model_id": self.model_id,
            "is_neural_llm": bool(available),
            "local_model_available": bool(available),
            "paid_api_used": False,
            "availability_reason": reason,
            "usd_cost_exact": "0.000000",
        }


class SpecializedSmallModel:
    """Trainable pure-Python hashed n-gram + numeric-bucket logistic classifier & extractor.

    Zero hardcoded attack signatures: learns decision boundaries strictly from
    validated labeled observations/research via deterministic L2-regularized SGD
    with optional diagonal-Fisher EWC anchoring and replay-sample protection.
    """

    tier = "tier3_specialized_small"
    backend_name = "specialized_small_model"
    backend_mode = "statistical_linear_classifier"
    is_neural_llm = False
    paid_api = False

    def __init__(
        self,
        *,
        dim: int = 2048,
        model_id: str = "blockdawg-small-logreg/1",
        l2_lambda: float = 1e-4,
        default_lr: float = 0.25,
    ) -> None:
        if dim < 32:
            raise ValueError(f"dim must be >= 32, got {dim}")
        self.dim = int(dim)
        self.model_id = str(model_id)
        self.l2_lambda = max(0.0, float(l2_lambda))
        self.default_lr = max(1e-5, float(default_lr))
        self.weights: dict[int, float] = {}
        self.bias: float = 0.0
        self.fisher_diag: dict[int, float] = {}
        self.anchor_weights: dict[int, float] = {}
        self.anchor_bias: float = 0.0
        self.fisher_bias: float = 0.0
        self.trained_samples: int = 0
        self.feature_seen_counts: dict[int, int] = {}
        self.update_steps: int = 0

    def is_available(self) -> tuple[bool, str]:
        return True, f"pure_python_classifier_ready:trained_samples={self.trained_samples}"

    @staticmethod
    def _numeric_bucket(value: float) -> str:
        if value == 0.0:
            return "zero"
        sign = "pos" if value > 0 else "neg"
        mag = math.log1p(abs(value))
        bucket = int(min(12, max(0, round(mag * 1.5))))
        return f"{sign}_b{bucket}"

    def _featurize(
        self,
        observation: SignalObservation | Mapping[str, Any],
    ) -> tuple[dict[int, float], dict[int, str]]:
        """Extract sparse L2-normalized hashed word/char n-gram + numeric-bucket features."""
        obs = _coerce_observation(observation)
        raw_feats: dict[str, float] = {}

        def _add_feat(key: str, weight: float = 1.0) -> None:
            raw_feats[key] = raw_feats.get(key, 0.0) + weight

        # 1. Numeric features: signed-log1p scaled value + coarse magnitude bucket
        for k, v in sorted(obs.numeric_features.items()):
            scaled = math.copysign(math.log1p(abs(float(v))), float(v))
            clamped = max(-8.0, min(8.0, scaled)) / 4.0
            _add_feat(f"num:{k}:scaled", clamped)
            _add_feat(f"num:{k}:bin:{self._numeric_bucket(float(v))}", 1.0)

        # 2. Categorical features
        for k, v in sorted(obs.categorical_features.items()):
            _add_feat(f"cat:{k}={v.strip().lower()}", 1.0)

        # 3. Sequence tokens + token bigrams
        seq = [tok.strip().lower() for tok in obs.sequence_tokens if tok and tok.strip()]
        _add_feat(f"seq:len:{self._numeric_bucket(float(len(seq)))}", 0.8)
        for tok in seq:
            _add_feat(f"tok:{tok}", 1.0)
            for n in (3, 4):
                if len(tok) >= n:
                    for i in range(len(tok) - n + 1):
                        _add_feat(f"tchar{n}:{tok[i:i+n]}", 0.35)
        for i in range(len(seq) - 1):
            _add_feat(f"tbi:{seq[i]}->{seq[i+1]}", 1.0)

        # 4. Generic graph topology counts (no hardcoded attack rules)
        edges = obs.graph_edges
        _add_feat(f"graph:ecount:{self._numeric_bucket(float(len(edges)))}", 0.8)
        nodes: set[str] = set()
        for e in edges:
            src = str(e.get("source") or "").strip().lower()
            dst = str(e.get("target") or "").strip().lower()
            et = str(e.get("edge_type") or "edge").strip().lower()
            if src:
                nodes.add(src)
            if dst:
                nodes.add(dst)
            _add_feat(f"edge_type:{et}", 0.9)
            if "verified_onchain" in e:
                _add_feat(f"edge_verified:{bool(e['verified_onchain'])}", 0.5)
        if nodes:
            density = len(edges) / max(1.0, float(len(nodes)))
            _add_feat(f"graph:edge_node_ratio:{self._numeric_bucket(density)}", 0.7)

        # 5. Raw evidence text word unigrams/bigrams + char 3..5-grams
        for text in obs.raw_evidence_texts:
            low = text.lower()
            words = [w for w in _WORD_RE.findall(low) if len(w) >= 2 and w not in _STOPWORDS]
            for w in words[:128]:
                _add_feat(f"w:{w}", 1.0)
            for i in range(min(len(words) - 1, 127)):
                _add_feat(f"wbi:{words[i]}_{words[i+1]}", 0.8)
            compact = re.sub(r"\s+", " ", low).strip()[:200]
            for n in (3, 4, 5):
                if len(compact) >= n:
                    for i in range(len(compact) - n + 1):
                        _add_feat(f"c{n}:{compact[i:i+n]}", 0.25)

        # 6. Exact amount presence keys (NEVER parse into floats for accounting!)
        for k in sorted(obs.exact_amounts.keys()):
            _add_feat(f"amt_present:{k}", 0.6)

        # Hash into fixed-dimension sparse vector + remember readable representative key
        vec: dict[int, float] = {}
        labels: dict[int, str] = {}
        label_mag: dict[int, float] = {}
        for key, val in sorted(raw_feats.items()):
            if val == 0.0:
                continue
            idx, sign = _stable_hash_bucket(key, self.dim)
            vec[idx] = vec.get(idx, 0.0) + sign * val
            mag = abs(val)
            if idx not in label_mag or mag > label_mag[idx]:
                labels[idx] = key
                label_mag[idx] = mag

        # L2 normalize for stable SGD & bounded logits
        norm_sq = sum(v * v for v in vec.values())
        if norm_sq > 0.0:
            inv_norm = 1.0 / math.sqrt(norm_sq)
            vec = {i: v * inv_norm for i, v in vec.items() if abs(v) > 1e-12}
        return vec, labels

    def _dot(self, vec: Mapping[int, float]) -> float:
        total = self.bias
        w = self.weights
        for i, v in vec.items():
            wi = w.get(i)
            if wi is not None:
                total += wi * v
        return total

    def _parse_sample(
        self,
        sample: tuple[Any, Any] | Mapping[str, Any],
    ) -> tuple[SignalObservation, float]:
        if isinstance(sample, Mapping):
            obs = _coerce_observation(sample["observation"])
            y_raw = sample["label"]
        else:
            obs_raw, y_raw = sample
            obs = _coerce_observation(obs_raw)
        if isinstance(y_raw, bool):
            y = 1.0 if y_raw else 0.0
        elif isinstance(y_raw, (int, float)) and float(y_raw) in {0.0, 1.0}:
            y = float(y_raw)
        else:
            raise ValueError(f"Sample label must be binary 0/1 (or bool), got {y_raw!r}")
        return obs, y

    def compute_fisher_diagonal(
        self,
        samples: Sequence[tuple[Any, Any] | Mapping[str, Any]],
    ) -> dict[int, float]:
        """Compute empirical diagonal Fisher information E[(dL/dw_j)^2] on *samples*."""
        if not samples:
            return {}
        fisher: dict[int, float] = {}
        f_bias = 0.0
        n = float(len(samples))
        for sample in samples:
            obs, y = self._parse_sample(sample)
            vec, _ = self._featurize(obs)
            p = _sigmoid(self._dot(vec))
            err = p - y
            err_sq = err * err
            f_bias += err_sq
            for i, x in vec.items():
                fisher[i] = fisher.get(i, 0.0) + err_sq * (x * x)
        self.fisher_diag = {i: v / n for i, v in fisher.items() if v > 1e-12}
        self.fisher_bias = f_bias / n
        self.anchor_weights = dict(self.weights)
        self.anchor_bias = self.bias
        return dict(self.fisher_diag)

    def get_ewc_anchor(self) -> dict[str, Any]:
        """Export current parameters + diagonal Fisher info for continual-learning anchoring."""
        return {
            "weights": {str(k): v for k, v in sorted(self.anchor_weights.items())},
            "bias": self.anchor_bias,
            "fisher_diag": {str(k): v for k, v in sorted(self.fisher_diag.items())},
            "fisher_bias": self.fisher_bias,
        }

    def train_step(
        self,
        samples: Sequence[tuple[Any, Any] | Mapping[str, Any]],
        *,
        epochs: int = 1,
        learning_rate: float | None = None,
        l2_lambda: float | None = None,
        fisher_anchor: Mapping[Any, Any] | None = None,
        anchor_weights: Mapping[Any, float] | None = None,
        ewc_lambda: float = 0.0,
        replay_samples: Sequence[tuple[Any, Any] | Mapping[str, Any]] | None = None,
        max_grad_norm: float = 5.0,
    ) -> dict[str, Any]:
        """Run deterministic L2 + optional diagonal-Fisher EWC-anchored SGD."""
        combined = list(samples)
        if replay_samples:
            combined.extend(replay_samples)
        if not combined:
            return {
                "samples_seen": 0,
                "mean_loss": 0.0,
                "accuracy": 0.0,
                "weight_norm": round(math.sqrt(sum(v * v for v in self.weights.values())), 6),
                "ewc_penalty": 0.0,
            }

        lr = float(self.default_lr if learning_rate is None else learning_rate)
        l2 = float(self.l2_lambda if l2_lambda is None else l2_lambda)
        ewc_l = max(0.0, float(ewc_lambda))

        # Parse EWC anchor seamlessly whether caller passes full get_ewc_anchor() dict or raw fisher dict
        f_diag: dict[int, float] = {}
        a_weights: dict[int, float] = {}
        f_bias = 0.0
        a_bias = self.bias
        if fisher_anchor is not None:
            if "fisher_diag" in fisher_anchor or "weights" in fisher_anchor:
                f_raw = fisher_anchor.get("fisher_diag") or {}
                w_raw = fisher_anchor.get("weights") or {}
                f_diag = {int(k): float(v) for k, v in f_raw.items()}
                a_weights = {int(k): float(v) for k, v in w_raw.items()}
                f_bias = float(fisher_anchor.get("fisher_bias", 0.0))
                a_bias = float(fisher_anchor.get("bias", self.bias))
            else:
                f_diag = {int(k): float(v) for k, v in fisher_anchor.items()}
                a_weights = (
                    {int(k): float(v) for k, v in anchor_weights.items()}
                    if anchor_weights is not None
                    else dict(self.anchor_weights or self.weights)
                )
                f_bias = self.fisher_bias
                a_bias = self.anchor_bias
        elif anchor_weights is not None:
            a_weights = {int(k): float(v) for k, v in anchor_weights.items()}
            f_diag = dict(self.fisher_diag)
            f_bias = self.fisher_bias
            a_bias = self.anchor_bias

        featurized: list[tuple[dict[int, float], float]] = []
        for s in combined:
            obs, y = self._parse_sample(s)
            vec, _ = self._featurize(obs)
            featurized.append((vec, y))

        n = len(featurized)
        total_loss = 0.0
        correct = 0

        for ep in range(max(1, int(epochs))):
            # Deterministic order (even/odd interleave for replay mixing without RNG drift)
            ep_loss = 0.0
            ep_correct = 0
            for vec, y in featurized:
                logit = self._dot(vec)
                p = _sigmoid(logit)
                eps = 1e-12
                ce = -(y * math.log(max(eps, p)) + (1.0 - y) * math.log(max(eps, 1.0 - p)))
                ep_loss += ce
                if (p >= 0.5 and y == 1.0) or (p < 0.5 and y == 0.0):
                    ep_correct += 1

                err = p - y
                # Compute sparse gradient with L2 + EWC anchor penalty
                active_keys = set(vec.keys())
                if ewc_l > 0.0 and f_diag:
                    active_keys.update(f_diag.keys())
                grads: dict[int, float] = {}
                for i in active_keys:
                    x = vec.get(i, 0.0)
                    wi = self.weights.get(i, 0.0)
                    g = err * x + l2 * wi
                    if ewc_l > 0.0:
                        fi = f_diag.get(i, 0.0)
                        if fi > 0.0:
                            g += ewc_l * fi * (wi - a_weights.get(i, 0.0))
                    grads[i] = g
                gb = err
                if ewc_l > 0.0 and f_bias > 0.0:
                    gb += ewc_l * f_bias * (self.bias - a_bias)

                # Gradient clipping for numerical stability
                gnorm = math.sqrt(gb * gb + sum(g * g for g in grads.values()))
                scale = (max_grad_norm / gnorm) if gnorm > max_grad_norm and gnorm > 0.0 else 1.0

                for i, g in grads.items():
                    new_w = self.weights.get(i, 0.0) - lr * g * scale
                    if abs(new_w) < 1e-10:
                        self.weights.pop(i, None)
                    else:
                        self.weights[i] = new_w
                self.bias -= lr * gb * scale

                if ep == 0:
                    for i in vec:
                        self.feature_seen_counts[i] = self.feature_seen_counts.get(i, 0) + 1
            total_loss = ep_loss / n
            correct = ep_correct

        self.trained_samples += len(samples)
        self.update_steps += max(1, int(epochs))

        ewc_penalty = 0.0
        if ewc_l > 0.0 and f_diag:
            for i, fi in f_diag.items():
                diff = self.weights.get(i, 0.0) - a_weights.get(i, 0.0)
                ewc_penalty += fi * diff * diff
            diff_b = self.bias - a_bias
            ewc_penalty += f_bias * diff_b * diff_b
            ewc_penalty *= 0.5 * ewc_l

        w_norm = math.sqrt(sum(v * v for v in self.weights.values()))
        return {
            "samples_seen": n,
            "mean_loss": round(total_loss, 6),
            "accuracy": round(correct / n, 6),
            "weight_norm": round(w_norm, 6),
            "ewc_penalty": round(ewc_penalty, 6),
            "trained_samples_total": self.trained_samples,
        }

    def extract_observable_spans(
        self,
        observation: SignalObservation | Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        """Extract structured factual observable spans directly from *observation*."""
        obs = _coerce_observation(observation)
        spans: list[dict[str, Any]] = []
        for k, v in sorted(obs.numeric_features.items()):
            spans.append({"kind": "numeric_feature", "key": k, "value": v})
        for k, v in sorted(obs.categorical_features.items()):
            spans.append({"kind": "categorical_feature", "key": k, "value": v})
        for idx, tok in enumerate(obs.sequence_tokens[:12]):
            ts = obs.sequence_timestamps[idx] if idx < len(obs.sequence_timestamps) else None
            spans.append({"kind": "sequence_token", "index": idx, "value": tok, "timestamp": ts})
        edge_counts = Counter(str(e.get("edge_type") or "edge") for e in obs.graph_edges)
        for et, cnt in sorted(edge_counts.items()):
            spans.append({"kind": "graph_edge_type", "key": et, "count": cnt})
        for t_idx, text in enumerate(obs.raw_evidence_texts[:6]):
            for m in _HEX_RE.finditer(text):
                spans.append(
                    {
                        "kind": "hex_identifier",
                        "text_index": t_idx,
                        "start": m.start(),
                        "end": m.end(),
                        "value": m.group(0),
                    }
                )
            for m in _NUMBER_RE.finditer(text):
                spans.append(
                    {
                        "kind": "numeric_token",
                        "text_index": t_idx,
                        "start": m.start(),
                        "end": m.end(),
                        "value": m.group(0),
                    }
                )
        return spans[:40]

    def predict_proba(
        self,
        observation: SignalObservation | Mapping[str, Any],
        *,
        top_k: int = 8,
    ) -> dict[str, Any]:
        """Return calibrated anomaly probability, uncertainty split, attributions, and spans."""
        vec, labels = self._featurize(observation)
        logit = self._dot(vec)
        prob = _sigmoid(logit)

        # Normalized Bernoulli variance in [0, 1]
        aleatoric = max(0.0, min(1.0, 4.0 * prob * (1.0 - prob)))

        # Epistemic uncertainty reflects training volume + unseen feature novelty
        sample_unc = 1.0 / (1.0 + self.trained_samples / 12.0)
        if vec:
            unseen = sum(1 for i in vec if self.feature_seen_counts.get(i, 0) == 0)
            novelty = unseen / float(len(vec))
        else:
            novelty = 1.0
        epistemic = max(0.0, min(1.0, 0.65 * sample_unc + 0.35 * novelty))

        contribs: list[tuple[float, dict[str, Any]]] = []
        for i, x in vec.items():
            wi = self.weights.get(i, 0.0)
            if wi == 0.0:
                continue
            c = wi * x
            contribs.append(
                (
                    abs(c),
                    {
                        "feature_idx": i,
                        "feature": labels.get(i, f"hash:{i}"),
                        "contribution": round(c, 6),
                        "weight": round(wi, 6),
                        "value": round(x, 6),
                    },
                )
            )
        contribs.sort(key=lambda pair: (-pair[0], pair[1]["feature_idx"]))
        top_attrs = [item for _, item in contribs[: max(1, int(top_k))]]

        return {
            "probability": round(prob, 6),
            "logit": round(logit, 6),
            "epistemic_uncertainty": round(epistemic, 6),
            "aleatoric_uncertainty": round(aleatoric, 6),
            "top_attributions": top_attrs,
            "observable_spans": self.extract_observable_spans(observation),
            "trained_samples": self.trained_samples,
            "model_mode": self.backend_mode,
            "is_neural_llm": False,
        }

    def complete_json(self, task: str, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        obs_dict = prompt_context.get("observation")
        if isinstance(obs_dict, Mapping):
            pred = self.predict_proba(obs_dict)
        else:
            # Build minimal observation from raw context
            obs = SignalObservation(
                observation_id=str(prompt_context.get("observation_id", "ctx-obs")),
                subject_id=str(prompt_context.get("subject_id", "ctx-subj")),
                chain_id=int(prompt_context.get("chain_id", 1)),
                event_time=None,
                observation_time=int(prompt_context.get("as_of_ts", 0)),
                raw_evidence_texts=(json.dumps(dict(prompt_context), sort_keys=True)[:600],),
            )
            pred = self.predict_proba(obs)
        p = float(pred["probability"])
        label = "anomalous" if p >= 0.7 else ("watch" if p >= 0.45 else "normal")
        if self.trained_samples == 0:
            label = "abstain"
        return {
            "task": task,
            "label": label,
            "risk_score": p,
            "confidence": round(1.0 - float(pred["epistemic_uncertainty"]), 6),
            "epistemic_uncertainty": pred["epistemic_uncertainty"],
            "aleatoric_uncertainty": pred["aleatoric_uncertainty"],
            "top_attributions": pred["top_attributions"],
            "observable_spans": pred["observable_spans"],
        }

    def build_provenance(
        self,
        *,
        available: bool,
        reason: str,
        usd_cost_exact: str = "0.000000",
    ) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "backend_name": self.backend_name,
            "backend_mode": self.backend_mode,
            "model_id": self.model_id,
            "is_neural_llm": False,
            "local_model_available": False,
            "paid_api_used": False,
            "availability_reason": reason,
            "trained_samples": self.trained_samples,
            "usd_cost_exact": "0.000000",
            "honesty_notice": (
                "Tier 3 pure-Python statistical linear classifier (not a neural LLM)."
            ),
        }

    def to_state_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model_id": self.model_id,
            "dim": self.dim,
            "l2_lambda": self.l2_lambda,
            "default_lr": self.default_lr,
            "bias": round(self.bias, 12),
            "weights": {str(k): round(v, 12) for k, v in sorted(self.weights.items())},
            "fisher_bias": round(self.fisher_bias, 12),
            "fisher_diag": {str(k): round(v, 12) for k, v in sorted(self.fisher_diag.items())},
            "anchor_bias": round(self.anchor_bias, 12),
            "anchor_weights": {str(k): round(v, 12) for k, v in sorted(self.anchor_weights.items())},
            "feature_seen_counts": {str(k): int(v) for k, v in sorted(self.feature_seen_counts.items())},
            "trained_samples": self.trained_samples,
            "update_steps": self.update_steps,
        }
        body["state_sha256"] = sha256_canonical(body)
        return body

    @classmethod
    def from_state_dict(cls, data: Mapping[str, Any]) -> "SpecializedSmallModel":
        provided_hash = data.get("state_sha256")
        if not isinstance(provided_hash, str) or not provided_hash.strip() or len(provided_hash.strip()) != 64:
            raise ValueError("SpecializedSmallModel state_sha256 is required (missing or malformed hash)")
        check_body = {k: v for k, v in data.items() if k != "state_sha256"}
        expected = sha256_canonical(check_body)
        if provided_hash.strip().lower() != expected:
            raise ValueError("SpecializedSmallModel state_sha256 mismatch (corrupted or tampered state)")
        model = cls(
            dim=int(data["dim"]),
            model_id=str(data.get("model_id", "blockdawg-small-logreg/1")),
            l2_lambda=float(data.get("l2_lambda", 1e-4)),
            default_lr=float(data.get("default_lr", 0.25)),
        )
        model.bias = float(data.get("bias", 0.0))
        model.weights = {int(k): float(v) for k, v in (data.get("weights") or {}).items()}
        model.fisher_bias = float(data.get("fisher_bias", 0.0))
        model.fisher_diag = {int(k): float(v) for k, v in (data.get("fisher_diag") or {}).items()}
        model.anchor_bias = float(data.get("anchor_bias", 0.0))
        model.anchor_weights = {int(k): float(v) for k, v in (data.get("anchor_weights") or {}).items()}
        model.feature_seen_counts = {int(k): int(v) for k, v in (data.get("feature_seen_counts") or {}).items()}
        model.trained_samples = int(data.get("trained_samples", 0))
        model.update_steps = int(data.get("update_steps", 0))
        return model


# ---------------------------------------------------------------------------
# Honest Offline Structured Reasoner (never pretends to be a neural LLM)
# ---------------------------------------------------------------------------

class HonestOfflineReasoner:
    """Deterministic evidence-grounded structured reasoner when no neural LLM is live."""

    tier = "offline_fallback"
    backend_name = "honest_offline_reasoner"
    backend_mode = "offline_structured_reasoner"
    model_id = "offline-structured-reasoner/1"
    is_neural_llm = False
    paid_api = False

    HONESTY_NOTICE = (
        "No frontier or local neural LLM is available; structured evidence-grounded "
        "reasoning and SpecializedSmallModel inference were used instead."
    )

    def __init__(self, small_model: SpecializedSmallModel | None = None) -> None:
        self.small_model = small_model if small_model is not None else SpecializedSmallModel()

    def is_available(self) -> tuple[bool, str]:
        return True, "offline_structured_reasoner_always_available"

    def build_provenance(
        self,
        *,
        available: bool = True,
        reason: str = "no_neural_llm_live",
        usd_cost_exact: str = "0.000000",
    ) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "backend_name": self.backend_name,
            "backend_mode": self.backend_mode,
            "model_id": self.model_id,
            "is_neural_llm": False,
            "local_model_available": False,
            "paid_api_used": False,
            "availability_reason": reason,
            "usd_cost_exact": "0.000000",
            "honesty_notice": self.HONESTY_NOTICE,
        }

    def _synthesize_hypotheses(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        obs_dict = prompt_context.get("observation")
        visible_ids = [str(r) for r in (prompt_context.get("visible_evidence_ids") or ()) if str(r).strip()]
        memory_ctx = list(prompt_context.get("memory_context") or ())
        if isinstance(obs_dict, Mapping):
            obs = _coerce_observation(obs_dict)
            pred = self.small_model.predict_proba(obs)
        else:
            obs = None
            pred = {
                "probability": 0.5,
                "epistemic_uncertainty": 0.85,
                "aleatoric_uncertainty": 0.5,
                "top_attributions": [],
                "observable_spans": [],
                "trained_samples": self.small_model.trained_samples,
            }

        prob = float(pred["probability"])
        ep = float(pred["epistemic_uncertainty"])
        top_feats = [str(a["feature"]) for a in (pred.get("top_attributions") or ())[:3]]
        feat_summary = ", ".join(top_feats) if top_feats else "available numeric/structural signals"
        mem_note = ""
        if memory_ctx:
            first_mem = memory_ctx[0]
            mem_text = (
                str(first_mem.get("text", "")) if isinstance(first_mem, Mapping) else str(getattr(first_mem, "text", first_mem))
            )
            if mem_text:
                mem_note = f" Related validated memory context: {mem_text[:140]}."

        ev_refs = list(visible_ids[:4])
        if obs is not None:
            seq_len = len(obs.sequence_tokens)
            edge_cnt = len(obs.graph_edges)
            obs_summary = f"sequence_len={seq_len}, graph_edges={edge_cnt}, features={len(obs.numeric_features)}"
        else:
            obs_summary = "limited observation metadata"

        hypotheses = [
            {
                "hypothesis_id": f"hyp-anom-{sha256_canonical({'id': obs.observation_id if obs else 'ctx', 'k': 'a'})[:8]}",
                "kind": "anomalous_mechanism",
                "statement": (
                    f"Observed behavioral shift ({obs_summary}; top learned indicators: {feat_summary}) "
                    f"may reflect a genuine anomalous mechanism requiring deterministic verification.{mem_note}"
                ),
                "evidence_refs": ev_refs,
                "confidence": round(max(0.1, min(0.95, prob)), 4),
            },
            {
                "hypothesis_id": f"hyp-benign-{sha256_canonical({'id': obs.observation_id if obs else 'ctx', 'k': 'b'})[:8]}",
                "kind": "benign_alternative",
                "statement": (
                    f"Benign alternative: observed signals ({obs_summary}) may reflect normal protocol activity, "
                    "batch migration, arbitrage rebalancing, or cohort-wide market regime shift."
                ),
                "evidence_refs": ev_refs,
                "confidence": round(max(0.05, min(0.95, 1.0 - prob)), 4),
            },
        ]
        if not ev_refs:
            hypotheses.append(
                {
                    "hypothesis_id": f"hyp-abstain-{sha256_canonical({'id': obs.observation_id if obs else 'ctx', 'k': 'u'})[:8]}",
                    "kind": "insufficient_evidence",
                    "statement": (
                        "Insufficient primary evidence envelopes linked to observation; "
                        "abstain from definitive classification until primary on-chain artifacts arrive."
                    ),
                    "evidence_refs": [],
                    "confidence": round(max(0.5, ep), 4),
                }
            )
        return {
            "hypotheses": hypotheses,
            "risk_score": round(prob, 6),
            "epistemic_uncertainty": round(ep, 6),
            "aleatoric_uncertainty": round(float(pred["aleatoric_uncertainty"]), 6),
            "top_attributions": pred.get("top_attributions", []),
            "observable_spans": pred.get("observable_spans", []),
        }

    def _interpret_research(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        text = str(prompt_context.get("content_text") or "")
        pub_ts = prompt_context.get("publication_time")
        doc_id = str(prompt_context.get("doc_id") or "")
        pre_mech = list(prompt_context.get("extracted_mechanics") or ())
        pre_obs = list(prompt_context.get("testable_observables") or ())

        sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text) if len(s.strip()) >= 20]
        mechanics = list(dict.fromkeys(pre_mech + [s[:220] for s in sentences[:4]]))

        words = [w.lower() for w in _WORD_RE.findall(text) if len(w) >= 4 and w.lower() not in _STOPWORDS]
        counts = Counter(words)
        top_terms = [f"term:{w}" for w, _ in counts.most_common(8)]
        hex_refs = [f"hex:{h}" for h in dict.fromkeys(_HEX_RE.findall(text))][:6]
        observables = list(dict.fromkeys(pre_obs + hex_refs + top_terms))[:16]

        return {
            "doc_id": doc_id,
            "publication_time": pub_ts,
            "mechanics": mechanics,
            "testable_observables": observables,
            "summary": (
                f"Structured extraction from {doc_id} (publication_time={pub_ts}): "
                f"{len(mechanics)} mechanic statement(s), {len(observables)} testable observable(s)."
            ),
        }

    def _challenge_assumptions(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        prior = list(prompt_context.get("prior_verdicts") or ())
        visible_ids = [str(r) for r in (prompt_context.get("visible_evidence_ids") or ()) if str(r).strip()]
        if prior:
            ordered = sorted(prior, key=lambda v: float(v.get("risk_score", 0.0)), reverse=True)
            lead = ordered[0]
            low = ordered[-1]
            lead_desc = f"{lead.get('modality', 'unknown')}={lead.get('label', 'abstain')} (risk={lead.get('risk_score', 0.0)})"
            dissent_desc = f"{low.get('modality', 'unknown')}={low.get('label', 'abstain')} (risk={low.get('risk_score', 0.0)})"
        else:
            lead_desc = "unformed_leading_hypothesis"
            dissent_desc = "benign_null_hypothesis"

        next_evidence: list[str] = [
            "Verify exact atomic balance conservation across all involved pool/vault contracts using exact-Decimal accounting.",
            "Compare actor funding graph and motif frequency against cohort-wide established baseline at <= as_of_ts.",
            "Inspect transaction call-trace ordering and state mutations before/after the disputed event timestamp.",
        ]
        if not visible_ids:
            next_evidence.insert(
                0,
                "Acquire content-pinned primary EvidenceEnvelopes (rpc_receipt_trace / rpc_deployment_observation) visible at <= as_of_ts.",
            )

        return {
            "leading_hypothesis": lead_desc,
            "steelmanned_dissent": (
                f"Even if {lead_desc} indicates elevated risk, the dissenting posture ({dissent_desc}) "
                "could hold if the observed pattern is a legitimate batch operation, benign regime shift, "
                "or incomplete telemetry snapshot lacking full state context."
            ),
            "alternative_assumptions": [
                "Baseline cohort shift may explain outlier numeric metrics without malicious intent.",
                "Missing intermediate trace steps may create apparent anomalies that vanish under full execution replay.",
            ],
            "next_best_evidence": next_evidence,
            "evidence_refs": visible_ids[:4],
        }

    def complete_json(self, task: str, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        if task == "research_interpretation":
            return self._interpret_research(prompt_context)
        if task == "challenge_assumptions":
            return self._challenge_assumptions(prompt_context)
        return self._synthesize_hypotheses(prompt_context)


# ---------------------------------------------------------------------------
# 3-Tier LLM Intelligence Orchestrator (conforms to IntelligenceSubsystem)
# ---------------------------------------------------------------------------

class ThreeTierLLMIntelligence:
    """3-tier LLM intelligence subsystem (``modality="llm"``) with honest provenance.

    Routing policy:
      - Repetitive classification & observable extraction -> Tier 3
        (``SmallLLMHTTPAdapter`` if configured & live, else ``SpecializedSmallModel``).
      - Continuous private investigation & hypothesis synthesis -> Tier 2
        (``LocalOpenWeightAdapter`` if live, else ``HonestOfflineReasoner``).
      - Complex high-disagreement / novel-research interpretation & adversarial
        assumption-challenging -> Tier 1 (``FrontierHTTPAdapter`` if explicitly
        enabled & reachable, else Tier 2, else ``HonestOfflineReasoner``).
    """

    modality = "llm"

    def __init__(
        self,
        *,
        frontier: FrontierHTTPAdapter | None = None,
        local: LocalOpenWeightAdapter | None = None,
        small_model: SpecializedSmallModel | None = None,
        small_http: SmallLLMHTTPAdapter | None = None,
        offline_reasoner: HonestOfflineReasoner | None = None,
        disagreement_threshold: float = 0.40,
        complexity_threshold: float = 0.70,
        version: str = LLM_ROUTER_VERSION,
    ) -> None:
        self.frontier = frontier if frontier is not None else FrontierHTTPAdapter()
        self.local = local if local is not None else LocalOpenWeightAdapter(probe_on_check=False)
        self.small_model = small_model if small_model is not None else SpecializedSmallModel()
        self.small_http = small_http
        self.offline_reasoner = (
            offline_reasoner if offline_reasoner is not None else HonestOfflineReasoner(self.small_model)
        )
        self.disagreement_threshold = float(disagreement_threshold)
        self.complexity_threshold = float(complexity_threshold)
        self.version = str(version)

    def route_task(
        self,
        task_kind: str,
        *,
        complexity_score: float = 0.0,
        disagreement_score: float = 0.0,
        novel_research: bool = False,
    ) -> tuple[LLMBackendAdapter, str]:
        """Select the appropriate adapter tier according to task, novelty, and disagreement."""
        task = (task_kind or "investigate").strip().lower()
        needs_frontier = (
            task in {"challenge_assumptions", "research_interpretation"}
            or bool(novel_research)
            or float(disagreement_score) >= self.disagreement_threshold
            or float(complexity_score) >= self.complexity_threshold
        )

        # Tier 3: repetitive classification & extraction
        if task in {"classify", "extract"} and not needs_frontier:
            if self.small_http is not None:
                ok, reason = self.small_http.is_available()
                if ok:
                    return self.small_http, f"tier3_small_http:{reason}"
            _, reason = self.small_model.is_available()
            return self.small_model, f"tier3_small_model:{reason}"

        # Tier 1: high-disagreement, novel research, or adversarial assumption challenging
        if needs_frontier:
            f_ok, f_reason = self.frontier.is_available()
            if f_ok:
                return self.frontier, f"tier1_frontier:{f_reason}"
            l_ok, l_reason = self.local.is_available()
            if l_ok:
                return self.local, f"tier2_fallback_from_tier1:{f_reason};{l_reason}"
            return self.offline_reasoner, f"offline_fallback_from_tier1:{f_reason};{l_reason}"

        # Tier 2: continuous private investigation
        l_ok, l_reason = self.local.is_available()
        if l_ok:
            return self.local, f"tier2_local:{l_reason}"
        return self.offline_reasoner, f"offline_fallback_from_tier2:{l_reason}"

    @staticmethod
    def _format_memory_context(memory_context: Sequence[Any] | None) -> list[dict[str, Any]]:
        if not memory_context:
            return []
        formatted: list[dict[str, Any]] = []
        for item in memory_context:
            if isinstance(item, Mapping):
                formatted.append(
                    {
                        "memory_id": str(item.get("memory_id", "")),
                        "text": str(item.get("text", "")),
                        "provenance": str(item.get("provenance", "")),
                        "publication_time": item.get("publication_time"),
                    }
                )
            elif hasattr(item, "to_dict"):
                d = item.to_dict()
                formatted.append(
                    {
                        "memory_id": str(d.get("memory_id", "")),
                        "text": str(d.get("text", "")),
                        "provenance": str(d.get("provenance", "")),
                        "publication_time": d.get("publication_time"),
                    }
                )
            else:
                formatted.append({"text": str(item)})
        return formatted

    @staticmethod
    def _compute_peer_disagreement(peer_verdicts: Sequence[SubsystemVerdict] | None) -> float:
        if not peer_verdicts or len(peer_verdicts) < 2:
            return 0.0
        scores = [float(v.risk_score) for v in peer_verdicts]
        return max(scores) - min(scores)

    def _safe_complete(
        self,
        adapter: LLMBackendAdapter,
        task: str,
        prompt_context: Mapping[str, Any],
        route_reason: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Invoke *adapter* and honestly fall back to ``HonestOfflineReasoner`` on runtime failure."""
        try:
            out = adapter.complete_json(task, prompt_context)
            call_meta = out.pop("_call_meta", None) if isinstance(out, dict) else None
            cost_str = str(call_meta.get("usd_cost_exact", "0.000000")) if isinstance(call_meta, Mapping) else "0.000000"
            prov = adapter.build_provenance(available=True, reason=route_reason, usd_cost_exact=cost_str)
            if isinstance(call_meta, Mapping):
                prov["call_usage"] = dict(call_meta)
            return dict(out), prov
        except Exception as exc:
            out = self.offline_reasoner.complete_json(task, prompt_context)
            prov = self.offline_reasoner.build_provenance(
                available=True,
                reason=f"fallback_after_adapter_error:{adapter.backend_name}:{exc.__class__.__name__}",
            )
            return dict(out), prov

    def _normalize_hypotheses_and_claims(
        self,
        raw_out: Mapping[str, Any],
        observation: SignalObservation,
        visible_ids: tuple[str, ...],
        as_of_ts: int,
    ) -> tuple[list[dict[str, Any]], tuple[ClaimRecord, ...]]:
        visible_set = set(visible_ids)
        raw_hyps = list(raw_out.get("hypotheses") or ())
        hyps: list[dict[str, Any]] = []
        claims: list[ClaimRecord] = []

        for idx, h in enumerate(raw_hyps, start=1):
            if not isinstance(h, Mapping):
                continue
            stmt = str(h.get("statement") or h.get("text") or "").strip()
            if not stmt:
                continue
            raw_refs = [str(r) for r in (h.get("evidence_refs") or ()) if str(r).strip()]
            # Keep only visible IDs (or retain unknown refs if empty? Never hallucinate IDs!)
            refs = tuple(r for r in raw_refs if r in visible_set)
            if not refs and visible_ids and not raw_refs:
                refs = visible_ids[:2]
            hid = str(h.get("hypothesis_id") or f"llm-hyp-{observation.observation_id}-{idx:02d}")
            kind = str(h.get("kind") or "alternative")
            conf = max(0.0, min(1.0, float(h.get("confidence", 0.5))))
            hyp_entry = {
                "hypothesis_id": hid,
                "kind": kind,
                "statement": stmt,
                "evidence_refs": list(refs),
                "confidence": round(conf, 4),
            }
            hyps.append(hyp_entry)
            claims.append(
                ClaimRecord(
                    claim_id=hid,
                    statement=stmt,
                    source_modality=self.modality,
                    evidence_refs=refs,
                    claimed_timestamp=min(observation.observation_time, int(as_of_ts)),
                    financial_fields={},
                    attributes_actor=False,
                )
            )

        # Guarantee >= 2 competing hypotheses including a benign alternative
        has_benign = any("benign" in str(h.get("kind", "")).lower() or "benign" in h["statement"].lower() for h in hyps)
        if len(hyps) < 2 or not has_benign:
            fallback_refs = visible_ids[:2]
            if not hyps:
                hid_a = f"llm-hyp-{observation.observation_id}-anom"
                stmt_a = (
                    f"Observation {observation.observation_id} shows structural/feature signals "
                    "warranting further deterministic verification."
                )
                hyps.append(
                    {
                        "hypothesis_id": hid_a,
                        "kind": "anomalous_mechanism",
                        "statement": stmt_a,
                        "evidence_refs": list(fallback_refs),
                        "confidence": 0.5,
                    }
                )
                claims.append(
                    ClaimRecord(
                        claim_id=hid_a,
                        statement=stmt_a,
                        source_modality=self.modality,
                        evidence_refs=fallback_refs,
                        claimed_timestamp=min(observation.observation_time, int(as_of_ts)),
                        financial_fields={},
                        attributes_actor=False,
                    )
                )
            if not has_benign or len(hyps) < 2:
                hid_b = f"llm-hyp-{observation.observation_id}-benign"
                stmt_b = (
                    f"Benign alternative: observation {observation.observation_id} may reflect "
                    "normal protocol activity, legitimate migration, or a benign regime shift."
                )
                hyps.append(
                    {
                        "hypothesis_id": hid_b,
                        "kind": "benign_alternative",
                        "statement": stmt_b,
                        "evidence_refs": list(fallback_refs),
                        "confidence": 0.5,
                    }
                )
                claims.append(
                    ClaimRecord(
                        claim_id=hid_b,
                        statement=stmt_b,
                        source_modality=self.modality,
                        evidence_refs=fallback_refs,
                        claimed_timestamp=min(observation.observation_time, int(as_of_ts)),
                        financial_fields={},
                        attributes_actor=False,
                    )
                )

        return hyps, tuple(claims)

    def generate_competing_hypotheses(
        self,
        observation: SignalObservation,
        *,
        memory_context: Sequence[Any] | None = None,
        as_of_ts: int,
        disagreement_score: float = 0.0,
        complexity_score: float = 0.0,
    ) -> tuple[list[dict[str, Any]], tuple[ClaimRecord, ...], dict[str, Any]]:
        """Generate >=2 competing hypotheses (including benign alternative) with cited evidence."""
        cutoff = int(as_of_ts)
        visible_ids = tuple(observation.envelope_ids) if observation.is_visible_at(cutoff) else ()
        adapter, route_reason = self.route_task(
            "hypothesis_generation",
            complexity_score=complexity_score,
            disagreement_score=disagreement_score,
        )
        prompt_ctx = {
            "observation_id": observation.observation_id,
            "subject_id": observation.subject_id,
            "as_of_ts": cutoff,
            "visible_evidence_ids": list(visible_ids),
            "observation": observation.to_dict(),
            "memory_context": self._format_memory_context(memory_context),
        }
        raw_out, provenance = self._safe_complete(adapter, "hypothesis_generation", prompt_ctx, route_reason)
        hypotheses, claims = self._normalize_hypotheses_and_claims(raw_out, observation, visible_ids, cutoff)
        return hypotheses, claims, provenance

    def interpret_research(
        self,
        research_doc: ResearchDocument,
        *,
        as_of_ts: int,
    ) -> dict[str, Any]:
        """Extract testable behavioral mechanics/observables strictly gated by ``publication_time``."""
        cutoff = int(as_of_ts)
        if not research_doc.is_visible_at(cutoff):
            return {
                "doc_id": research_doc.doc_id,
                "publication_time": research_doc.publication_time,
                "content_sha256": research_doc.content_sha256,
                "temporal_gate_blocked": True,
                "mechanics": [],
                "testable_observables": [],
                "summary": (
                    f"Research document {research_doc.doc_id} withheld by temporal gate "
                    f"(publication_time={research_doc.publication_time}, as_of_ts={cutoff})."
                ),
                "backend_provenance": self.offline_reasoner.build_provenance(
                    available=True,
                    reason="temporal_gate_blocked",
                ),
            }

        adapter, route_reason = self.route_task("research_interpretation", novel_research=True)
        prompt_ctx = {
            "doc_id": research_doc.doc_id,
            "title": research_doc.title,
            "source_type": research_doc.source_type,
            "publication_time": research_doc.publication_time,
            "content_text": research_doc.content_text,
            "extracted_mechanics": list(research_doc.extracted_mechanics),
            "testable_observables": list(research_doc.testable_observables),
            "as_of_ts": cutoff,
        }
        raw_out, provenance = self._safe_complete(adapter, "research_interpretation", prompt_ctx, route_reason)
        return {
            "doc_id": research_doc.doc_id,
            "publication_time": research_doc.publication_time,
            "content_sha256": research_doc.content_sha256,
            "temporal_gate_blocked": False,
            "mechanics": [str(m) for m in (raw_out.get("mechanics") or ())],
            "testable_observables": [str(o) for o in (raw_out.get("testable_observables") or ())],
            "summary": str(raw_out.get("summary") or ""),
            "backend_provenance": provenance,
        }

    def challenge_assumptions(
        self,
        observation: SignalObservation,
        prior_verdicts: Sequence[SubsystemVerdict] | Mapping[str, SubsystemVerdict],
        *,
        as_of_ts: int,
    ) -> dict[str, Any]:
        """Steelman the dissenting interpretation & propose falsifying ``next_best_evidence``."""
        cutoff = int(as_of_ts)
        verdict_list = (
            list(prior_verdicts.values()) if isinstance(prior_verdicts, Mapping) else list(prior_verdicts)
        )
        disagreement = self._compute_peer_disagreement(verdict_list)
        adapter, route_reason = self.route_task(
            "challenge_assumptions",
            disagreement_score=disagreement,
        )
        visible_ids = tuple(observation.envelope_ids) if observation.is_visible_at(cutoff) else ()
        prompt_ctx = {
            "observation_id": observation.observation_id,
            "subject_id": observation.subject_id,
            "as_of_ts": cutoff,
            "visible_evidence_ids": list(visible_ids),
            "prior_verdicts": [
                {
                    "modality": v.modality,
                    "label": v.label,
                    "risk_score": v.risk_score,
                    "confidence": v.confidence,
                    "epistemic_uncertainty": v.epistemic_uncertainty,
                    "reasons": list(v.reasons[:3]),
                }
                for v in verdict_list
            ],
            "disagreement_score": round(disagreement, 6),
        }
        raw_out, provenance = self._safe_complete(adapter, "challenge_assumptions", prompt_ctx, route_reason)
        next_best = [str(x) for x in (raw_out.get("next_best_evidence") or ()) if str(x).strip()]
        if not next_best:
            next_best = [
                "Verify exact conservation equations and primary on-chain receipt traces at <= as_of_ts."
            ]
        return {
            "leading_hypothesis": str(raw_out.get("leading_hypothesis") or "unknown"),
            "steelmanned_dissent": str(raw_out.get("steelmanned_dissent") or ""),
            "alternative_assumptions": [str(a) for a in (raw_out.get("alternative_assumptions") or ())],
            "next_best_evidence": next_best,
            "disagreement_score": round(disagreement, 6),
            "evidence_refs": list(visible_ids[:4]),
            "backend_provenance": provenance,
        }

    def assess_with_claims(
        self,
        observation: SignalObservation,
        *,
        as_of_ts: int,
        memory_context: Sequence[Any] | None = None,
        peer_verdicts: Sequence[SubsystemVerdict] | Mapping[str, SubsystemVerdict] | None = None,
    ) -> tuple[SubsystemVerdict, tuple[ClaimRecord, ...]]:
        """Evaluate *observation* and emit both ``SubsystemVerdict`` and ``ClaimRecord``s."""
        cutoff = int(as_of_ts)
        if not observation.is_visible_at(cutoff):
            prov = self.offline_reasoner.build_provenance(
                available=True,
                reason="observation_not_visible_at_as_of_ts",
            )
            return (
                SubsystemVerdict(
                    modality=self.modality,
                    risk_score=0.0,
                    confidence=0.0,
                    epistemic_uncertainty=1.0,
                    aleatoric_uncertainty=0.0,
                    label="abstain",
                    hypothesis_tags=("temporal_gate_withheld",),
                    evidence_refs=(),
                    reasons=("observation_not_visible_at_as_of_ts",),
                    metrics={"trained_samples": self.small_model.trained_samples},
                    backend_provenance=prov,
                    version=self.version,
                ),
                (),
            )

        # Tier 3 small model fast probabilistic signal
        small_pred = self.small_model.predict_proba(observation)
        peer_list = (
            list(peer_verdicts.values())
            if isinstance(peer_verdicts, Mapping)
            else list(peer_verdicts or ())
        )
        disagreement = self._compute_peer_disagreement(peer_list)
        complexity = 0.5 if len(observation.graph_edges) >= 5 or len(observation.sequence_tokens) >= 6 else 0.25

        hypotheses, claims, provenance = self.generate_competing_hypotheses(
            observation,
            memory_context=memory_context,
            as_of_ts=cutoff,
            disagreement_score=disagreement,
            complexity_score=complexity,
        )

        challenge: dict[str, Any] | None = None
        if peer_list and (disagreement >= self.disagreement_threshold or float(small_pred["probability"]) >= 0.55):
            challenge = self.challenge_assumptions(observation, peer_list, as_of_ts=cutoff)

        risk_score = validate_unit_float(float(small_pred["probability"]), "risk_score")
        epistemic = validate_unit_float(float(small_pred["epistemic_uncertainty"]), "epistemic_uncertainty")
        aleatoric = validate_unit_float(float(small_pred["aleatoric_uncertainty"]), "aleatoric_uncertainty")
        confidence = validate_unit_float(max(0.0, min(1.0, 1.0 - epistemic)), "confidence")

        if self.small_model.trained_samples == 0 and not provenance.get("is_neural_llm"):
            label = "abstain"
            reasons = ["no_neural_llm_and_untrained_small_model"]
        elif not observation.envelope_ids and epistemic >= 0.6:
            label = "abstain"
            reasons = ["missing_primary_envelope_refs"]
        elif risk_score >= 0.85:
            label = "critical"
            reasons = ["elevated_learned_risk_signal"]
        elif risk_score >= 0.65:
            label = "anomalous"
            reasons = ["elevated_learned_risk_signal"]
        elif risk_score >= 0.45:
            label = "watch"
            reasons = ["borderline_learned_risk_signal"]
        else:
            label = "normal"
            reasons = ["low_learned_risk_signal"]

        if not provenance.get("is_neural_llm"):
            reasons.append("offline_structured_reasoner_active")

        metrics: dict[str, Any] = {
            "small_model_probability": small_pred["probability"],
            "small_model_trained_samples": small_pred["trained_samples"],
            "top_attributions": small_pred["top_attributions"],
            "observable_spans_count": len(small_pred["observable_spans"]),
            "competing_hypotheses": hypotheses,
            "hypothesis_count": len(hypotheses),
            "disagreement_input": round(disagreement, 6),
        }
        if challenge is not None:
            metrics["assumption_challenge"] = challenge

        tags = tuple(dict.fromkeys(str(h.get("kind", "hypothesis")) for h in hypotheses))
        verdict = SubsystemVerdict(
            modality=self.modality,
            risk_score=risk_score,
            confidence=confidence,
            epistemic_uncertainty=epistemic,
            aleatoric_uncertainty=aleatoric,
            label=label,
            hypothesis_tags=tags,
            evidence_refs=tuple(observation.envelope_ids),
            reasons=tuple(reasons),
            metrics=metrics,
            backend_provenance=provenance,
            version=self.version,
        )
        return verdict, claims

    def assess(
        self,
        observation: SignalObservation,
        *,
        as_of_ts: int,
        memory_context: Sequence[Any] | None = None,
        peer_verdicts: Sequence[SubsystemVerdict] | Mapping[str, SubsystemVerdict] | None = None,
    ) -> SubsystemVerdict:
        """``IntelligenceSubsystem`` protocol entry point."""
        verdict, _ = self.assess_with_claims(
            observation,
            as_of_ts=as_of_ts,
            memory_context=memory_context,
            peer_verdicts=peer_verdicts,
        )
        return verdict
