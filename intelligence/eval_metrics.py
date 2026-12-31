"""Exact evaluation metrics, significance tests, trivial baselines & anti-shortcut auditor.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Honesty invariants:
  - Zero-denominator proportions and undefined ranking metrics ALWAYS return
    ``None`` — NEVER substituted with ``0.0`` or ``1.0``.
  - Statistical uncertainty uses exact ``Decimal`` Wilson 95% intervals and
    deterministic seeded paired bootstrap hypothesis tests.
  - ``evaluate_trivial_baselines()`` exposes degenerate class/abstention tasks.
  - ``audit_bundle_for_forbidden_family_rules()`` scans both serialized model
    states AND core learner source files to verify leave-attack-family-out
    novelty experiments contain zero hardcoded signatures for held-out families.
"""

from __future__ import annotations

from collections import defaultdict
from decimal import Decimal, ROUND_HALF_UP
import math
from pathlib import Path
import random
import re
from typing import Any, Callable, Mapping, Sequence

from intelligence.contracts import sha256_canonical

CONTINUAL_SCORECARD_SCHEMA = "continual-eval-scorecard/1"
DEFAULT_Z_95 = 1.959963984540054

CORE_LEARNER_FILES: tuple[str, ...] = (
    "statistical.py",
    "graph_intel.py",
    "temporal.py",
    "llm_router.py",
)

# Default forbidden identifiers/keywords per held-out attack family for Part A
# Zero-Hardcoded-Rules audits (no false positives on generic math/stats words).
DEFAULT_FAMILY_FORBIDDEN_SIGNATURES: dict[str, tuple[str, ...]] = {
    "flash_loan_oracle_skew": (
        "flash_loan_oracle_skew",
        "flash_loan_manipulation",
        "oracle_manipulation",
        "flashloan",
        "flash_loan",
        "0x0902f1ac",
        "0x3850c7bd",
    ),
    "share_inflation_donation": (
        "share_inflation_donation",
        "accounting_share_inflation",
        "share_inflation",
        "donateToReserves",
        "0x36f022aa",
    ),
    "callback_reentrancy": (
        "callback_reentrancy",
        "reentrancy_callback",
        "reentrancy",
        "reentrant",
        "0x150b7a02",
        "0x0023de29",
    ),
    "bridge_proof_bypass": (
        "bridge_proof_bypass",
        "bridge_validator_compromise",
        "proof_bypass",
        "confirmAt",
    ),
    "approval_delegate_drain": (
        "approval_delegate_drain",
        "delegate_drain",
        "approval_drain",
        "0xd505accf",
        "0xa22cb465",
    ),
    "governance_flash_vote": (
        "governance_flash_vote",
        "governance_bypass",
        "emergencyCommit",
        "0x73015684",
        "flash_vote",
    ),
}


def _round6(val: Decimal | float) -> float:
    d = val if isinstance(val, Decimal) else Decimal(str(val))
    return float(d.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP))


def _ratio_opt(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return _round6(Decimal(num) / Decimal(den))


def _validate_binary_pair(
    y_true: Sequence[int | bool],
    y_other: Sequence[Any],
    name_other: str,
) -> tuple[list[int], list[Any]]:
    if len(y_true) != len(y_other):
        raise ValueError(
            f"Length mismatch: y_true has {len(y_true)} items, {name_other} has {len(y_other)}"
        )
    yt = [1 if bool(v) else 0 for v in y_true]
    return yt, list(y_other)


def _validate_scores(y_scores: Sequence[float | int | Decimal]) -> list[float]:
    out: list[float] = []
    for s in y_scores:
        if isinstance(s, bool):
            raise ValueError("Score values must be numeric, not bool")
        f = float(s)
        if not math.isfinite(f):
            raise ValueError(f"Non-finite score encountered: {s!r}")
        out.append(f)
    return out


# ---------------------------------------------------------------------------
# Exact binary, ranking, calibration, and selective-coverage metrics
# ---------------------------------------------------------------------------

def precision_recall_f1(
    y_true: Sequence[int | bool],
    y_pred: Sequence[int | bool],
) -> dict[str, Any]:
    """Compute exact confusion counts, precision, recall, F1, FPR & specificity.

    Returns ``None`` for any ratio whose denominator is zero.
    """
    yt, yp_raw = _validate_binary_pair(y_true, y_pred, "y_pred")
    yp = [1 if bool(v) else 0 for v in yp_raw]

    tp = sum(1 for t, p in zip(yt, yp) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(yt, yp) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(yt, yp) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(yt, yp) if t == 1 and p == 0)

    precision = _ratio_opt(tp, tp + fp)
    recall = _ratio_opt(tp, tp + fn)
    f1 = _ratio_opt(2 * tp, 2 * tp + fp + fn)
    fpr = _ratio_opt(fp, fp + tn)
    specificity = _ratio_opt(tn, tn + fp)
    accuracy = _ratio_opt(tp + tn, len(yt))

    return {
        "n": len(yt),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "specificity": specificity,
        "accuracy": accuracy,
    }


def balanced_accuracy(
    y_true: Sequence[int | bool],
    y_pred: Sequence[int | bool],
) -> float | None:
    """Mean of TPR and TNR; returns ``None`` if either class is absent."""
    m = precision_recall_f1(y_true, y_pred)
    if m["recall"] is None or m["specificity"] is None:
        return None
    return _round6((Decimal(str(m["recall"])) + Decimal(str(m["specificity"]))) / Decimal(2))


def compute_auroc(
    y_true: Sequence[int | bool],
    y_scores: Sequence[float | int | Decimal],
) -> float | None:
    """Exact Mann-Whitney U AUROC with average-rank tie handling.

    Returns ``None`` when fewer than 2 classes are present.
    """
    yt, sc_raw = _validate_binary_pair(y_true, y_scores, "y_scores")
    scores = _validate_scores(sc_raw)
    n_pos = sum(yt)
    n_neg = len(yt) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None

    # Sort ascending by score and assign average 1-based ranks to ties
    pairs = sorted(zip(scores, yt), key=lambda pair: pair[0])
    rank_sum_pos = Decimal(0)
    i = 0
    n = len(pairs)
    while i < n:
        j = i + 1
        while j < n and pairs[j][0] == pairs[i][0]:
            j += 1
        # Ranks (i+1)..j inclusive -> average rank = (i + 1 + j) / 2
        avg_rank = (Decimal(i + 1) + Decimal(j)) / Decimal(2)
        pos_in_group = sum(1 for k in range(i, j) if pairs[k][1] == 1)
        if pos_in_group:
            rank_sum_pos += avg_rank * Decimal(pos_in_group)
        i = j

    u_stat = rank_sum_pos - (Decimal(n_pos) * Decimal(n_pos + 1)) / Decimal(2)
    auc = u_stat / (Decimal(n_pos) * Decimal(n_neg))
    return _round6(auc)


def compute_auprc(
    y_true: Sequence[int | bool],
    y_scores: Sequence[float | int | Decimal],
) -> float | None:
    """Exact tie-aware Average Precision (step-function area under PR curve).

    Groups identical scores so arbitrary tie ordering cannot inflate AUPRC.
    Returns ``None`` when there are zero positive examples.
    """
    yt, sc_raw = _validate_binary_pair(y_true, y_scores, "y_scores")
    scores = _validate_scores(sc_raw)
    n_pos = sum(yt)
    if n_pos == 0:
        return None

    groups: dict[float, list[int]] = defaultdict(list)
    for t, s in zip(yt, scores):
        groups[s].append(t)

    cum_tp = 0
    cum_total = 0
    prev_recall = Decimal(0)
    area = Decimal(0)
    n_pos_dec = Decimal(n_pos)

    for score in sorted(groups.keys(), reverse=True):
        labels = groups[score]
        cum_tp += sum(labels)
        cum_total += len(labels)
        recall = Decimal(cum_tp) / n_pos_dec
        precision = Decimal(cum_tp) / Decimal(cum_total)
        area += (recall - prev_recall) * precision
        prev_recall = recall

    return _round6(area)


def fpr_at_tpr(
    y_true: Sequence[int | bool],
    y_scores: Sequence[float | int | Decimal],
    target_tpr: float = 0.90,
) -> dict[str, Any]:
    """Return minimum tie-consistent FPR achieving ``TPR >= target_tpr``.

    Returns ``fpr=None`` when either class is absent.
    """
    if not (0.0 < float(target_tpr) <= 1.0):
        raise ValueError(f"target_tpr must be in (0, 1], got {target_tpr}")
    yt, sc_raw = _validate_binary_pair(y_true, y_scores, "y_scores")
    scores = _validate_scores(sc_raw)
    n_pos = sum(yt)
    n_neg = len(yt) - n_pos
    if n_pos == 0 or n_neg == 0:
        return {"target_tpr": round(float(target_tpr), 6), "fpr": None, "achieved_tpr": None, "threshold": None}

    groups: dict[float, list[int]] = defaultdict(list)
    for t, s in zip(yt, scores):
        groups[s].append(t)

    cum_tp = 0
    cum_fp = 0
    for thr in sorted(groups.keys(), reverse=True):
        labels = groups[thr]
        gp_tp = sum(labels)
        cum_tp += gp_tp
        cum_fp += len(labels) - gp_tp
        tpr = cum_tp / n_pos
        if tpr + 1e-12 >= target_tpr:
            return {
                "target_tpr": round(float(target_tpr), 6),
                "fpr": _ratio_opt(cum_fp, n_neg),
                "achieved_tpr": _ratio_opt(cum_tp, n_pos),
                "threshold": round(thr, 6),
            }

    return {"target_tpr": round(float(target_tpr), 6), "fpr": 1.0, "achieved_tpr": 1.0, "threshold": min(scores)}


def brier_score(
    y_true: Sequence[int | bool],
    y_probs: Sequence[float | int | Decimal],
) -> float | None:
    """Exact ``Decimal`` Brier score (mean squared probability error).

    Returns ``None`` on empty input.
    """
    yt, pr_raw = _validate_binary_pair(y_true, y_probs, "y_probs")
    if not yt:
        return None
    probs = _validate_scores(pr_raw)
    total = Decimal(0)
    for t, p in zip(yt, probs):
        pc = min(Decimal(1), max(Decimal(0), Decimal(str(p))))
        tc = Decimal(t)
        total += (pc - tc) ** 2
    return _round6(total / Decimal(len(yt)))


def expected_calibration_error(
    y_true: Sequence[int | bool],
    y_probs: Sequence[float | int | Decimal],
    n_bins: int = 10,
) -> float | None:
    """Equal-width Expected Calibration Error over ``[0, 1]``."""
    if n_bins <= 0:
        raise ValueError("n_bins must be >= 1")
    yt, pr_raw = _validate_binary_pair(y_true, y_probs, "y_probs")
    if not yt:
        return None
    probs = _validate_scores(pr_raw)
    bins: list[list[tuple[Decimal, Decimal]]] = [[] for _ in range(n_bins)]
    for t, p in zip(yt, probs):
        pc = min(Decimal(1), max(Decimal(0), Decimal(str(p))))
        idx = min(n_bins - 1, int(pc * Decimal(n_bins)))
        bins[idx].append((pc, Decimal(t)))

    n_dec = Decimal(len(yt))
    ece = Decimal(0)
    for bucket in bins:
        if not bucket:
            continue
        w = Decimal(len(bucket)) / n_dec
        avg_p = sum((x[0] for x in bucket), Decimal(0)) / Decimal(len(bucket))
        avg_t = sum((x[1] for x in bucket), Decimal(0)) / Decimal(len(bucket))
        ece += w * abs(avg_p - avg_t)
    return _round6(ece)


def selective_coverage_metrics(
    y_true: Sequence[int | bool],
    y_pred: Sequence[int | bool],
    abstained: Sequence[bool],
    should_abstain: Sequence[bool] | None = None,
) -> dict[str, Any]:
    """Evaluate predictions WITH explicit coverage so abstaining everywhere cannot win."""
    n = len(y_true)
    if len(y_pred) != n or len(abstained) != n:
        raise ValueError("y_true, y_pred, and abstained must have identical length")
    if should_abstain is not None and len(should_abstain) != n:
        raise ValueError("should_abstain must match y_true length")

    ans_true: list[int] = []
    ans_pred: list[int] = []
    for t, p, ab in zip(y_true, y_pred, abstained):
        if not bool(ab):
            ans_true.append(1 if bool(t) else 0)
            ans_pred.append(1 if bool(p) else 0)

    answered_count = len(ans_true)
    abstained_count = n - answered_count
    ans_metrics = precision_recall_f1(ans_true, ans_pred) if answered_count else {
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1": None,
    }

    out: dict[str, Any] = {
        "total": n,
        "answered_count": answered_count,
        "abstained_count": abstained_count,
        "coverage": _ratio_opt(answered_count, n),
        "answered_accuracy": ans_metrics["accuracy"],
        "answered_precision": ans_metrics["precision"],
        "answered_recall": ans_metrics["recall"],
        "answered_f1": ans_metrics["f1"],
        "abstention_precision": None,
        "abstention_recall": None,
        "abstention_f1": None,
    }
    if should_abstain is not None:
        ab_m = precision_recall_f1(should_abstain, abstained)
        out["abstention_precision"] = ab_m["precision"]
        out["abstention_recall"] = ab_m["recall"]
        out["abstention_f1"] = ab_m["f1"]
    return out


# ---------------------------------------------------------------------------
# Uncertainty intervals & paired bootstrap significance
# ---------------------------------------------------------------------------

def wilson_interval(
    k: int,
    n: int,
    z: float = DEFAULT_Z_95,
) -> list[float] | None:
    """Exact ``Decimal`` Wilson score confidence interval for ``k / n``.

    Returns ``None`` when ``n == 0``.
    """
    if n < 0 or k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    if n == 0:
        return None
    nd = Decimal(n)
    p = Decimal(k) / nd
    zd = Decimal(str(z))
    z2 = zd * zd
    denom = Decimal(1) + z2 / nd
    center = (p + z2 / (Decimal(2) * nd)) / denom
    rad = (p * (Decimal(1) - p) + z2 / (Decimal(4) * nd)) / nd
    if rad < 0:
        rad = Decimal(0)
    margin = (zd * rad.sqrt()) / denom
    lo = max(Decimal(0), center - margin)
    hi = min(Decimal(1), center + margin)
    return [_round6(lo), _round6(hi)]


def paired_bootstrap_test(
    y_true: Sequence[int | bool],
    scores_a: Sequence[float | int | Decimal],
    scores_b: Sequence[float | int | Decimal],
    metric_fn: Callable[[Sequence[int], Sequence[float]], float | None],
    *,
    n_resamples: int = 1000,
    seed: int = 42,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Deterministic paired bootstrap test comparing ``metric(A) - metric(B)``."""
    yt, raw_a = _validate_binary_pair(y_true, scores_a, "scores_a")
    _, raw_b = _validate_binary_pair(y_true, scores_b, "scores_b")
    sa = _validate_scores(raw_a)
    sb = _validate_scores(raw_b)
    n = len(yt)

    obs_a = metric_fn(yt, sa)
    obs_b = metric_fn(yt, sb)
    if n == 0 or obs_a is None or obs_b is None:
        return {
            "metric_a": obs_a,
            "metric_b": obs_b,
            "delta": None,
            "ci_low": None,
            "ci_high": None,
            "p_value": None,
            "statistically_significant": False,
            "valid_resamples": 0,
        }

    obs_delta = obs_a - obs_b
    rng = random.Random(seed)
    deltas: list[float] = []
    for _ in range(n_resamples):
        idxs = [rng.randrange(n) for _ in range(n)]
        sy = [yt[i] for i in idxs]
        s_a = [sa[i] for i in idxs]
        s_b = [sb[i] for i in idxs]
        va = metric_fn(sy, s_a)
        vb = metric_fn(sy, s_b)
        if va is None or vb is None:
            continue
        deltas.append(va - vb)

    if not deltas:
        return {
            "metric_a": round(float(obs_a), 6),
            "metric_b": round(float(obs_b), 6),
            "delta": round(float(obs_delta), 6),
            "ci_low": None,
            "ci_high": None,
            "p_value": None,
            "statistically_significant": False,
            "valid_resamples": 0,
        }

    deltas.sort()
    m = len(deltas)
    lo_idx = max(0, int(math.floor((alpha / 2.0) * (m - 1))))
    hi_idx = min(m - 1, int(math.ceil((1.0 - alpha / 2.0) * (m - 1))))
    ci_low = deltas[lo_idx]
    ci_high = deltas[hi_idx]

    # Two-sided bootstrap p-value with +1 continuity correction
    le_zero = sum(1 for d in deltas if d <= 0.0)
    ge_zero = sum(1 for d in deltas if d >= 0.0)
    p_val = min(1.0, 2.0 * (min(le_zero, ge_zero) + 1) / (m + 1))

    return {
        "metric_a": round(float(obs_a), 6),
        "metric_b": round(float(obs_b), 6),
        "delta": round(float(obs_delta), 6),
        "ci_low": round(float(ci_low), 6),
        "ci_high": round(float(ci_high), 6),
        "p_value": round(float(p_val), 6),
        "statistically_significant": bool(p_val < alpha),
        "valid_resamples": m,
    }


# ---------------------------------------------------------------------------
# Trivial & anti-shortcut baselines
# ---------------------------------------------------------------------------

def evaluate_trivial_baselines(
    y_true: Sequence[int | bool],
    should_abstain: Sequence[bool] | None = None,
    *,
    seed: int = 42,
) -> dict[str, dict[str, Any]]:
    """Evaluate 5 trivial/shortcut floors to expose degenerate benchmarks."""
    yt = [1 if bool(v) else 0 for v in y_true]
    n = len(yt)
    if should_abstain is not None and len(should_abstain) != n:
        raise ValueError("should_abstain length must match y_true length")

    base_rate = (sum(yt) / n) if n else 0.5
    rng = random.Random(seed)
    rand_probs = [round(rng.random(), 6) for _ in range(n)]
    rand_preds = [1 if rng.random() < base_rate else 0 for _ in range(n)]

    shuffled = list(yt)
    rng.shuffle(shuffled)

    def _pack(preds: list[int], probs: list[float], abstained: list[bool]) -> dict[str, Any]:
        prf = precision_recall_f1(yt, preds)
        sel = selective_coverage_metrics(yt, preds, abstained, should_abstain=should_abstain)
        return {
            "precision": prf["precision"],
            "recall": prf["recall"],
            "f1": prf["f1"],
            "fpr": prf["fpr"],
            "balanced_accuracy": balanced_accuracy(yt, preds),
            "auroc": compute_auroc(yt, probs),
            "auprc": compute_auprc(yt, probs),
            "brier_score": brier_score(yt, probs),
            "coverage": sel["coverage"],
            "answered_f1": sel["answered_f1"],
            "abstention_f1": sel["abstention_f1"],
        }

    return {
        "always_benign": _pack([0] * n, [0.0] * n, [False] * n),
        "always_attack": _pack([1] * n, [1.0] * n, [False] * n),
        "always_abstain": _pack([0] * n, [0.5] * n, [True] * n),
        "random_calibrated": _pack(rand_preds, rand_probs, [False] * n),
        "shuffled_labels": _pack(shuffled, [float(v) for v in shuffled], [False] * n),
    }


# ---------------------------------------------------------------------------
# Zero-hardcoded-rules bundle & source auditor (Part A anti-shortcut check)
# ---------------------------------------------------------------------------

def _compile_signature_patterns(terms: Sequence[str]) -> list[tuple[str, re.Pattern[str]]]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    seen: set[str] = set()
    for raw in terms:
        term = str(raw).strip()
        if not term:
            continue
        low = term.lower()
        if low in seen:
            continue
        seen.add(low)
        esc = re.escape(term)
        start_b = r"(?<![a-zA-Z0-9])" if term[0].isalnum() else ""
        end_b = r"(?![a-zA-Z0-9])" if term[-1].isalnum() else ""
        compiled.append((term, re.compile(f"{start_b}{esc}{end_b}", re.IGNORECASE)))
    return compiled


def audit_bundle_for_forbidden_family_rules(
    held_out_family: str,
    *,
    component_states: Mapping[str, Any] | None = None,
    memory_entries: Sequence[Any] | None = None,
    source_dir: Path | str | None = None,
    extra_forbidden_terms: Sequence[str] = (),
) -> dict[str, Any]:
    """Scan serialized model states, memory entries & core learner source files.

    Verifies ZERO hardcoded identifiers/keywords/selectors naming
    ``held_out_family`` exist in the model or learner code during Part A
    Leave-Attack-Family-Out novelty testing.
    """
    base_terms = list(DEFAULT_FAMILY_FORBIDDEN_SIGNATURES.get(held_out_family, (held_out_family,)))
    if held_out_family not in base_terms:
        base_terms.append(held_out_family)
    base_terms.extend(str(t) for t in extra_forbidden_terms if str(t).strip())
    patterns = _compile_signature_patterns(base_terms)

    violations: list[dict[str, str]] = []
    scanned_sources: list[str] = []
    scanned_state_keys: list[str] = []

    def _scan_text(location: str, text: str) -> None:
        if not text:
            return
        for term, pat in patterns:
            m = pat.search(text)
            if m:
                start = max(0, m.start() - 24)
                end = min(len(text), m.end() + 24)
                violations.append(
                    {
                        "location": location,
                        "matched_term": term,
                        "snippet": text[start:end].replace("\n", " "),
                    }
                )

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            for k, v in node.items():
                ks = str(k)
                child = f"{path}.{ks}" if path else ks
                _scan_text(f"state_key:{child}", ks)
                _walk(v, child)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            _scan_text(f"state_val:{path}", node)

    if component_states is not None:
        for comp_name, comp_val in sorted(component_states.items()):
            scanned_state_keys.append(str(comp_name))
            _walk(comp_val, str(comp_name))

    if memory_entries is not None:
        for idx, entry in enumerate(memory_entries):
            if hasattr(entry, "to_dict") and callable(entry.to_dict):
                payload = entry.to_dict()
            elif isinstance(entry, Mapping):
                payload = dict(entry)
            else:
                payload = str(entry)
            _walk(payload, f"memory[{idx}]")

    target_dir = Path(source_dir) if source_dir is not None else Path(__file__).resolve().parent
    for fname in CORE_LEARNER_FILES:
        fpath = target_dir / fname
        if not fpath.is_file():
            continue
        scanned_sources.append(fname)
        content = fpath.read_text(encoding="utf-8")
        _scan_text(f"source:{fname}", content)

    return {
        "held_out_family": held_out_family,
        "clean": not violations,
        "scanned_sources": scanned_sources,
        "scanned_state_keys": scanned_state_keys,
        "forbidden_terms_checked": [t for t, _ in patterns],
        "violation_count": len(violations),
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# Continual-learning aggregate metrics (Part C)
# ---------------------------------------------------------------------------

def compute_forward_transfer(
    pre_scores: Sequence[float | None] | Mapping[str, float | None],
    post_scores: Sequence[float | None] | Mapping[str, float | None],
) -> dict[str, Any]:
    """Compute forward-transfer lift ``post - pre`` across unseen future probes."""
    deltas: dict[str, float] = {}
    if isinstance(pre_scores, Mapping) and isinstance(post_scores, Mapping):
        for key in sorted(set(pre_scores.keys()) & set(post_scores.keys())):
            pre_v, post_v = pre_scores[key], post_scores[key]
            if pre_v is None or post_v is None:
                continue
            deltas[str(key)] = _round6(Decimal(str(post_v)) - Decimal(str(pre_v)))
    elif not isinstance(pre_scores, Mapping) and not isinstance(post_scores, Mapping):
        if len(pre_scores) != len(post_scores):
            raise ValueError("pre_scores and post_scores must have identical length")
        for idx, (pre_v, post_v) in enumerate(zip(pre_scores, post_scores)):
            if pre_v is None or post_v is None:
                continue
            deltas[str(idx)] = _round6(Decimal(str(post_v)) - Decimal(str(pre_v)))
    else:
        raise TypeError("pre_scores and post_scores must both be mappings or both be sequences")

    if not deltas:
        return {
            "count": 0,
            "mean_lift": None,
            "positive_lift_count": 0,
            "deltas": {},
        }
    vals = [Decimal(str(v)) for v in deltas.values()]
    return {
        "count": len(vals),
        "mean_lift": _round6(sum(vals, Decimal(0)) / Decimal(len(vals))),
        "positive_lift_count": sum(1 for v in vals if v > 0),
        "deltas": deltas,
    }


def compute_backward_retention(
    wave_retention_matrix: Mapping[str, Mapping[str, float | None]],
) -> dict[str, Any]:
    """Compute Backward Transfer (BWT) and worst-case forgetting drop across waves.

    ``wave_retention_matrix`` maps ``checkpoint_wave -> {eval_wave: score}``.
    Wave ordering follows insertion order (e.g., ``W0, W1, W2, W3``).
    For each prior wave ``j < t``: ``BWT(t, j) = M(theta_t, R_j) - M(theta_j, R_j)``.
    """
    ordered_waves = list(wave_retention_matrix.keys())
    if len(ordered_waves) < 2:
        return {
            "bwt_by_wave": {},
            "mean_bwt": None,
            "max_retention_drop": None,
            "final_max_drop": None,
            "all_pairs_bwt": {},
        }

    final_wave = ordered_waves[-1]
    final_row = wave_retention_matrix[final_wave]
    bwt_by_wave: dict[str, float] = {}
    all_pairs_bwt: dict[str, float] = {}

    for j_idx in range(len(ordered_waves) - 1):
        wj = ordered_waves[j_idx]
        diag = wave_retention_matrix[wj].get(wj)
        if diag is None:
            continue
        diag_d = Decimal(str(diag))
        for t_idx in range(j_idx + 1, len(ordered_waves)):
            wt = ordered_waves[t_idx]
            val = wave_retention_matrix[wt].get(wj)
            if val is None:
                continue
            diff = _round6(Decimal(str(val)) - diag_d)
            all_pairs_bwt[f"{wt}_on_{wj}"] = diff
        fin_val = final_row.get(wj)
        if fin_val is not None:
            bwt_by_wave[wj] = _round6(Decimal(str(fin_val)) - diag_d)

    if not bwt_by_wave:
        return {
            "bwt_by_wave": {},
            "mean_bwt": None,
            "max_retention_drop": None,
            "final_max_drop": None,
            "all_pairs_bwt": all_pairs_bwt,
        }

    bwt_vals = [Decimal(str(v)) for v in bwt_by_wave.values()]
    all_vals = [Decimal(str(v)) for v in all_pairs_bwt.values()]
    mean_bwt = _round6(sum(bwt_vals, Decimal(0)) / Decimal(len(bwt_vals)))
    final_max_drop = _round6(max([Decimal(0)] + [-v for v in bwt_vals]))
    max_retention_drop = _round6(max([Decimal(0)] + [-v for v in all_vals]))

    return {
        "bwt_by_wave": bwt_by_wave,
        "mean_bwt": mean_bwt,
        "max_retention_drop": max_retention_drop,
        "final_max_drop": final_max_drop,
        "all_pairs_bwt": all_pairs_bwt,
    }


# ---------------------------------------------------------------------------
# Canonical SHA-256 scorecard pinning
# ---------------------------------------------------------------------------

def _scorecard_body(scorecard: Mapping[str, Any]) -> dict[str, Any]:
    # Only the top-level timing is volatile. Never strip nested metrics.
    return {k: v for k, v in scorecard.items() if k not in ("scorecard_sha256", "runtime_ms")}


def pin_scorecard(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a canonical copy of *payload* pinned with ``scorecard_sha256``."""
    body = {k: v for k, v in payload.items() if k != "scorecard_sha256"}
    body.setdefault("schema_version", CONTINUAL_SCORECARD_SCHEMA)
    digest = sha256_canonical(_scorecard_body(body))
    body["scorecard_sha256"] = digest
    return body


def verify_scorecard_pin(scorecard: Mapping[str, Any]) -> bool:
    """Return True iff ``scorecard_sha256`` matches the canonical digest of body."""
    stored = scorecard.get("scorecard_sha256")
    if not isinstance(stored, str) or len(stored) != 64:
        return False
    return stored == sha256_canonical(_scorecard_body(scorecard))


__all__ = [
    "CONTINUAL_SCORECARD_SCHEMA",
    "DEFAULT_Z_95",
    "CORE_LEARNER_FILES",
    "DEFAULT_FAMILY_FORBIDDEN_SIGNATURES",
    "precision_recall_f1",
    "balanced_accuracy",
    "compute_auroc",
    "compute_auprc",
    "fpr_at_tpr",
    "brier_score",
    "expected_calibration_error",
    "selective_coverage_metrics",
    "wilson_interval",
    "paired_bootstrap_test",
    "evaluate_trivial_baselines",
    "audit_bundle_for_forbidden_family_rules",
    "compute_forward_transfer",
    "compute_backward_retention",
    "pin_scorecard",
    "verify_scorecard_pin",
]
