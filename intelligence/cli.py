"""Pure-stdlib command-line interface for BlockDawg v0.5 Continual Intelligence.

Usage:
    python3 -B -S -m intelligence.cli assess --input obs.json --as-of 1700000000
    python3 -B -S -m intelligence.cli ingest-research --title "..." --source-type public_disclosure --content-file doc.txt
    python3 -B -S -m intelligence.cli verify-bundle --bundle-dir ./bundles --bundle-id bundle-v1
    python3 -B -S -m intelligence.cli llm-status
    python3 -B -S -m intelligence.cli mac-studio-guide
    python3 -B -S -m intelligence.cli evaluate --output scorecard.json --markdown scorecard.md --fast
"""

from __future__ import annotations

import argparse
import math
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Mapping, Sequence

from intelligence.contracts import SignalObservation, canonical_json
from intelligence.llm_router import (
    FrontierConfig,
    FrontierHTTPAdapter,
    HonestOfflineReasoner,
    LocalHTTPAdapter,
    MLXLocalAdapter,
    SmallLLMHTTPAdapter,
    SpecializedSmallModel,
)
from intelligence.model_registry import BundleIntegrityError, BundleNotFoundError, ModelRegistry
from intelligence.pipeline import IntelligencePipeline
from intelligence.research import ResearchIngestor


MAC_STUDIO_GUIDE = """# BlockDawg v0.5 — Apple Silicon Mac Studio Local Intelligence Guide

BlockDawg v0.5's core (`intelligence/`) runs strictly on Python 3.12 stdlib
(`python3 -B -S` compatible) with ZERO paid API calls by default.

## 1. Local Open-Weight LLM via MLX (Apple Silicon Native)
- Install optional MLX runtime in a dedicated venv (do NOT add to core CI):
    python3 -m venv .venv-mlx && source .venv-mlx/bin/activate
    pip install mlx-lm
- Pre-pull a quantized open-weight model (e.g., 4-bit Llama 3.2 3B/8B or Qwen 2.5):
    python -c "from mlx_lm import load; load('mlx-community/Llama-3.2-3B-Instruct-4bit')"
- Check backend detection (zero outbound calls):
    python3 -B -S -m intelligence.cli llm-status

## 2. Local Open-Weight LLM via Ollama / llama.cpp (Loopback Only)
- Start local inference bound to loopback:
    ollama serve
    ollama pull llama3.2
- Configure BlockDawg (loopback hosts only; HTTP 302 redirects are blocked):
    export BLOCKDAWG_LOCAL_LLM_URL="http://127.0.0.1:11434"
    export BLOCKDAWG_LOCAL_LLM_MODEL="llama3.2"
- Optional dedicated small classifier/extractor endpoint (Tier 3 HTTP):
    export BLOCKDAWG_SMALL_LLM_URL="http://127.0.0.1:11435"
    export BLOCKDAWG_SMALL_LLM_MODEL="qwen2.5:1.5b"
- Probe loopback availability explicitly:
    python3 -B -S -m intelligence.cli llm-status --probe-local

## 3. Tier 3 Specialized Small Classifier Training Workflow
- `SpecializedSmallModel` (pure-stdlib regularized linear/n-gram classifier) runs
  offline without GPU or neural weights and honestly reports `is_neural_llm=false`.
- Train and update incrementally using `ContinuousLearningLoop.run_update_cycle`
  with `StratifiedReplayBuffer` + EWC-anchored regularization so prior waves are
  retained without catastrophic forgetting.
- Always run offline evaluation before promotion:
    python3 -B -S -m intelligence.cli evaluate --fast --output scorecard.json --markdown scorecard.md

## 4. Human Adjudication & Anti-Self-Reinforcing Loop
- Every verdict passes through `IndependentReasoningVerifier`:
  - Failed verification -> `quarantined` (never enters training/memory).
  - Passed verification -> prioritized `adjudication_queue` ranked by
    `disagreement.conflict_score + overall_epistemic_uncertainty` (+ hard-veto bonus).
- Review contested cases first:
  - Approved true positives enter `approved_for_learning` with a SHA-256 pinned
    `AdjudicationRecord`.
  - Rejected false positives are converted into validated negative controls
    (`is_negative_control=True`) so BlockDawg learns from mistakes.
- Promote via API (`POST /api/v2/intelligence/*`, admin auth required via
  `BLOCKDAWG_ADMIN_TOKEN`) or `ContinuousLearningLoop.run_update_cycle`.

## 5. Safety Guardrails & Bundle Verification
- Frontier Tier 1 LLM APIs are strictly DISABLED unless BOTH
  `BLOCKDAWG_FRONTIER_ENABLED=1` AND `BLOCKDAWG_FRONTIER_API_KEY` are set.
- Verify immutable SHA-256 model bundles and hash-chained audit logs before use:
    python3 -B -S -m intelligence.cli verify-bundle --bundle-dir ./bundles --bundle-id <id>
- Streaming `DegradationDetector` (rolling Page-Hinkley / CUSUM) automatically
  rolls back active pointers to the verified parent bundle on critical drift or
  invariant violations. Never rollback to a `quarantined` bundle.
"""


def _emit_json(data: Any, *, stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    target.write(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n")


def _load_json_file(path: str | Path) -> Any:
    p = Path(path)
    return json.loads(p.read_text(encoding="utf-8"))


def _load_observations_list(path: str | Path) -> list[SignalObservation]:
    raw = _load_json_file(path)
    if isinstance(raw, Mapping) and isinstance(raw.get("observations"), list):
        items = raw["observations"]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError("Baseline JSON must be a list of SignalObservation dicts or {'observations': [...]}")
    return [SignalObservation.from_dict(item) for item in items]


def _cmd_assess(args: argparse.Namespace) -> int:
    raw_obs = _load_json_file(args.input)
    if not isinstance(raw_obs, Mapping):
        raise ValueError("Input observation JSON must be an object")
    observation = SignalObservation.from_dict(raw_obs)

    registry: ModelRegistry | None = None
    if args.bundle_dir:
        registry = ModelRegistry(storage_dir=args.bundle_dir)
        target_id = args.bundle_id or registry.active_bundle_id
        if target_id is not None:
            integrity = registry.verify_bundle_integrity(target_id)
            if not integrity.valid:
                raise BundleIntegrityError(
                    f"Refusing to load tampered bundle {target_id!r}: {'; '.join(integrity.errors)}"
                )

    pipeline = IntelligencePipeline(registry=registry)
    if registry is not None:
        if args.bundle_id:
            pipeline.load_component_states(registry.get_component_states(args.bundle_id))
            pipeline.default_model_bundle_id = args.bundle_id
        else:
            pipeline.restore_active_bundle()

    if args.baseline:
        baseline_obs = _load_observations_list(args.baseline)
        pipeline.fit_initial_baseline(baseline_obs, as_of_ts=args.as_of)

    verdict = pipeline.assess(observation, as_of_ts=args.as_of)
    _emit_json(verdict.to_dict())
    return 0


def _cmd_ingest_research(args: argparse.Namespace) -> int:
    content_path = Path(args.content_file)
    content_text = content_path.read_text(encoding="utf-8")
    acq_ts = int(args.acquisition_time) if args.acquisition_time is not None else int(time.time())
    pub_ts = int(args.publication_time) if args.publication_time is not None else None
    source_url = args.source_url or content_path.resolve().as_uri()

    ingestor = ResearchIngestor()
    doc, envelope, deduplicated = ingestor.ingest_with_envelope(
        title=args.title,
        source_url=source_url,
        content_text=content_text,
        acquisition_time=acq_ts,
        publication_time=pub_ts,
        source_type=args.source_type,
        doc_id=args.doc_id,
        is_retrospective=bool(args.is_retrospective),
    )

    payload = {
        "document": doc.to_dict(),
        "envelope_id": envelope.evidence_id,
        "envelope_sha256": envelope.envelope_sha256,
        "content_sha256": doc.content_sha256,
        "deduplicated": bool(deduplicated),
        "temporal_gate_blocked": bool(doc.temporal_gate_blocked),
        "extracted_mechanics": list(doc.extracted_mechanics),
        "testable_observables": list(doc.testable_observables),
    }
    _emit_json(payload)
    return 0


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    try:
        registry = ModelRegistry(storage_dir=args.bundle_dir)
    except BundleIntegrityError as exc:
        _emit_json(
            {
                "valid": False,
                "bundle_id": args.bundle_id,
                "audit_chain_valid": False,
                "error": str(exc),
            }
        )
        return 1

    try:
        manifest = registry.get_manifest(args.bundle_id)
    except BundleNotFoundError as exc:
        _emit_json(
            {
                "valid": False,
                "bundle_id": args.bundle_id,
                "audit_chain_valid": registry.verify_audit_chain(),
                "error": str(exc),
            }
        )
        return 2

    integrity = registry.verify_bundle_integrity(args.bundle_id)
    audit_chain_valid = registry.verify_audit_chain()
    overall_valid = bool(integrity.valid and audit_chain_valid)
    _emit_json(
        {
            "valid": overall_valid,
            "bundle_id": manifest.bundle_id,
            "version": manifest.version,
            "status": manifest.status,
            "bundle_sha256": manifest.bundle_sha256,
            "integrity": integrity.to_dict(),
            "audit_chain_valid": bool(audit_chain_valid),
        }
    )
    return 0 if overall_valid else 1


def _cmd_llm_status(args: argparse.Namespace) -> int:
    probe_local = bool(getattr(args, "probe_local", False))

    frontier_cfg = FrontierConfig.from_env()
    frontier_adapter = FrontierHTTPAdapter(frontier_cfg)
    frontier_ok, frontier_reason = frontier_adapter.is_available()

    mlx_adapter = MLXLocalAdapter()
    mlx_ok, mlx_reason = mlx_adapter.is_available()

    local_http = LocalHTTPAdapter(probe_on_check=probe_local)
    local_http_ok, local_http_reason = local_http.is_available()

    small_http_url = os.environ.get("BLOCKDAWG_SMALL_LLM_URL", "").strip()
    small_http_model = os.environ.get("BLOCKDAWG_SMALL_LLM_MODEL", "qwen2.5:1.5b").strip() or "qwen2.5:1.5b"
    if small_http_url:
        small_http = SmallLLMHTTPAdapter(small_http_url, model=small_http_model, probe_on_check=probe_local)
        small_http_ok, small_http_reason = small_http.is_available()
    else:
        small_http_ok, small_http_reason = False, "BLOCKDAWG_SMALL_LLM_URL_not_configured"

    small_model = SpecializedSmallModel()
    small_ok, small_reason = small_model.is_available()

    offline = HonestOfflineReasoner(small_model=small_model)
    offline_ok, offline_reason = offline.is_available()

    any_local_neural = bool(mlx_ok or local_http_ok or small_http_ok)
    report = {
        "paid_api_calls_made": 0,
        "outbound_network_probed": probe_local,
        "any_neural_llm_available": bool(frontier_ok or any_local_neural),
        "any_local_neural_llm_available": any_local_neural,
        "tier1_frontier": {
            "enabled": bool(frontier_cfg.enabled),
            "provider": frontier_cfg.provider,
            "model": frontier_cfg.model or None,
            "api_key_present": bool(frontier_cfg.api_key),
            "available": bool(frontier_ok),
            "reason": frontier_reason,
            "is_neural_llm": True,
            "paid_api_used": False,
        },
        "tier2_local_open_weight": {
            "mlx": {
                "model_id": mlx_adapter.model_id,
                "available": bool(mlx_ok),
                "reason": mlx_reason,
                "is_neural_llm": True,
                "paid_api_used": False,
            },
            "local_http": {
                "base_url": local_http.base_url,
                "model": local_http.model,
                "available": bool(local_http_ok),
                "reason": local_http_reason,
                "is_neural_llm": True,
                "paid_api_used": False,
            },
        },
        "tier3_specialized_small": {
            "statistical_model": {
                "model_id": small_model.model_id,
                "available": bool(small_ok),
                "reason": small_reason,
                "is_neural_llm": False,
                "paid_api_used": False,
            },
            "small_http": {
                "base_url": small_http_url or None,
                "model": small_http_model if small_http_url else None,
                "available": bool(small_http_ok),
                "reason": small_http_reason,
                "is_neural_llm": True,
                "paid_api_used": False,
            },
        },
        "offline_fallback": {
            "backend_name": "honest_offline_reasoner",
            "available": bool(offline_ok),
            "reason": offline_reason,
            "is_neural_llm": False,
            "paid_api_used": False,
        },
    }
    _emit_json(report)
    return 0


def _cmd_mac_studio_guide(_args: argparse.Namespace) -> int:
    sys.stdout.write(MAC_STUDIO_GUIDE)
    return 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    try:
        from intelligence.continual_benchmark import (  # type: ignore[import-not-found]
            format_scorecard_markdown,
            run_v05_continual_evaluation,
        )
    except ImportError as exc:
        _emit_json(
            {
                "ok": False,
                "error": f"intelligence.continual_benchmark unavailable: {exc}",
            }
        )
        return 1

    scorecard = run_v05_continual_evaluation(seed=args.seed, fast_mode=args.fast)
    scorecard_dict = scorecard.to_dict() if hasattr(scorecard, "to_dict") else dict(scorecard)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(scorecard_dict, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.markdown:
        md_text = format_scorecard_markdown(scorecard)
        md_path = Path(args.markdown)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md_text, encoding="utf-8")

    summary = {
        "ok": True,
        "output_json": str(args.output) if args.output else None,
        "output_markdown": str(args.markdown) if args.markdown else None,
        "fast": bool(args.fast),
        "seed": args.seed,
        "scorecard": scorecard_dict,
    }
    _emit_json(summary)
    return 0


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = {}
    for name, value in pairs:
        if name in fields:
            raise ValueError(f"Duplicate scorecard field: {name}")
        fields[name] = value
    return fields


def _cmd_verify_scorecard(args: argparse.Namespace) -> int:
    """Reproduce the submitted run from the local corpus, ignoring only elapsed time."""
    from intelligence.continual_benchmark import BENCHMARK_VERSION, run_v05_continual_evaluation
    from intelligence.eval_metrics import CONTINUAL_SCORECARD_SCHEMA, verify_scorecard_pin

    card = json.loads(Path(args.input).read_text(encoding="utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(card, dict) or card.get("schema_version") != CONTINUAL_SCORECARD_SCHEMA:
        raise ValueError("Expected a continual evaluation scorecard")
    if card.get("benchmark_version") != BENCHMARK_VERSION:
        raise ValueError("Benchmark version differs from local checkout")
    if type(card.get("seed")) is not int or type(card.get("fast_mode")) is not bool:
        raise ValueError("Expected integer seed and boolean fast_mode")
    if "runtime_ms" in card:
        ms = card["runtime_ms"]
        if type(ms) not in (int, float) or ms < 0 or (isinstance(ms, float) and not math.isfinite(ms)):
            raise ValueError("Invalid runtime_ms")
    if not verify_scorecard_pin(card):
        raise ValueError("Scorecard SHA-256 mismatch")
    if args.expected_sha256 is not None and card["scorecard_sha256"] != args.expected_sha256:
        raise ValueError("Scorecard differs from expected SHA-256")

    replay = run_v05_continual_evaluation(seed=card["seed"], fast_mode=card["fast_mode"])
    if not verify_scorecard_pin(replay) or replay["scorecard_sha256"] != card["scorecard_sha256"]:
        raise ValueError("Local replay differs from submitted scorecard")
    if not replay["anti_leakage_audit"]["ok"]:
        raise ValueError("Local replay failed the anti-leakage audit")
    _emit_json({
        "ok": True,
        "reproduced": True,
        "seed": card["seed"],
        "fast_mode": card["fast_mode"],
        "dataset_manifest_sha256": replay["dataset_manifest_sha256"],
        "scorecard_sha256": replay["scorecard_sha256"],
    })
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -B -S -m intelligence.cli",
        description="BlockDawg v0.5 Continual Intelligence CLI (pure Python 3.12 stdlib).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_assess = sub.add_parser("assess", help="Assess a SignalObservation JSON file as-of a timestamp.")
    p_assess.add_argument("--input", required=True, help="Path to SignalObservation JSON file.")
    p_assess.add_argument("--as-of", required=True, type=int, help="ADR-005 as-of Unix timestamp.")
    p_assess.add_argument("--baseline", default=None, help="Optional JSON file of normal observations for baseline fitting.")
    p_assess.add_argument("--bundle-dir", default=None, help="Optional ModelRegistry storage directory.")
    p_assess.add_argument("--bundle-id", default=None, help="Optional specific bundle ID to restore from --bundle-dir.")
    p_assess.set_defaults(func=_cmd_assess)

    p_ingest = sub.add_parser("ingest-research", help="Ingest a security research document with ADR-005 temporal gating.")
    p_ingest.add_argument("--title", required=True, help="Document title.")
    p_ingest.add_argument("--source-type", required=True, help="Evidence source type (e.g. public_disclosure).")
    p_ingest.add_argument("--content-file", required=True, help="Path to UTF-8 text content file.")
    p_ingest.add_argument("--publication-time", type=int, default=None, help="Unix publication timestamp (omit to mark temporal_gate_blocked=true).")
    p_ingest.add_argument("--acquisition-time", type=int, default=None, help="Unix acquisition timestamp (defaults to current time).")
    p_ingest.add_argument("--source-url", default=None, help="Source URL (defaults to file:// URI).")
    p_ingest.add_argument("--doc-id", default=None, help="Optional explicit document ID.")
    p_ingest.add_argument("--is-retrospective", action="store_true", help="Flag document as retrospective.")
    p_ingest.set_defaults(func=_cmd_ingest_research)

    p_verify = sub.add_parser("verify-bundle", help="Verify SHA-256 integrity of a model bundle and audit hash chain.")
    p_verify.add_argument("--bundle-dir", required=True, help="ModelRegistry storage directory.")
    p_verify.add_argument("--bundle-id", required=True, help="Bundle ID to verify.")
    p_verify.set_defaults(func=_cmd_verify_bundle)

    p_llm = sub.add_parser("llm-status", help="Show honest 3-tier LLM backend availability with zero paid calls.")
    p_llm.add_argument("--probe-local", action="store_true", help="Explicitly probe local loopback HTTP endpoints.")
    p_llm.set_defaults(func=_cmd_llm_status)

    p_mac = sub.add_parser("mac-studio-guide", help="Print Apple Silicon Mac Studio local intelligence setup guide.")
    p_mac.set_defaults(func=_cmd_mac_studio_guide)

    p_eval = sub.add_parser("evaluate", help="Run the blind continual-learning evaluation suite.")
    p_eval.add_argument("--output", default=None, help="Optional output path for JSON scorecard.")
    p_eval.add_argument("--markdown", default=None, help="Optional output path for Markdown scorecard.")
    p_eval.add_argument("--seed", type=int, default=42, help="Optional deterministic RNG seed.")
    p_eval.add_argument("--fast", action="store_true", help="Run fast evaluation profile.")
    p_eval.set_defaults(func=_cmd_evaluate)

    p_replay = sub.add_parser("verify-scorecard", help="Check a JSON scorecard and reproduce it offline.")
    p_replay.add_argument("--input", required=True, help="Scorecard JSON written by evaluate --output.")
    p_replay.add_argument("--expected-sha256", help="Trusted semantic scorecard pin for the desired run.")
    p_replay.set_defaults(func=_cmd_verify_scorecard)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, KeyError, OSError, BundleIntegrityError, BundleNotFoundError) as exc:
        _emit_json({"ok": False, "error": str(exc)}, stream=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
