"""Statistical Intelligence subsystem for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible; zero
``numpy`` / ``scipy`` / ``sklearn`` dependencies).

Implements ``StatisticalIntelligence`` conforming to
``intelligence.contracts.IntelligenceSubsystem`` (``modality = "statistical"``):
  - Online per-cohort and global behavioral baseline learning (zero hardcoded
    attack signatures or protocol names).
  - Welford online mean & full covariance matrix with Ledoit-Wolf-style
    shrinkage + ridge regularization and pure-Python Cholesky Mahalanobis ``D^2``.
  - Exact chi-square survival probability via regularized upper incomplete
    gamma function (``math.lgamma`` series / Lentz continued fraction).
  - Dual-timescale EWMA (``H_fast``, ``H_slow``) with effective sample size
    ``n_eff = (sum w)^2 / sum w^2``.
  - Deterministic bounded reservoir median & MAD robust per-feature z-scores.
  - Dirichlet-Multinomial conjugate categorical surprise & entropy.
  - Benign regime-shift vs true anomaly discrimination via fast-vs-slow JSD/PSI,
    fast-window consistency, and distinct-subject cohort diffusion ratio.
  - Explicit epistemic vs aleatoric uncertainty decomposition.
  - Replay/clamping-safe updates and validated-only Platt probability calibration.
  - Canonical SHA-256 content-pinned ``to_state_dict()`` / ``from_state_dict()``.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import math
from typing import Any, Mapping, Sequence

from intelligence.contracts import (
    SignalObservation,
    SubsystemVerdict,
    sha256_canonical,
    validate_exact_decimal_str,  # noqa: F401 - explicit ADR-001 awareness
    validate_non_negative_float,
    validate_unit_float,
)

STATISTICAL_VERSION = "0.5.0"
STATISTICAL_STATE_SCHEMA = "statistical-baseline-state/1"

_LN2 = math.log(2.0)
_MAD_SCALE = 1.4826
_EPS = 1e-9
_HIST_BINS = 10
_HIST_Z_MAX = 3.5


# ---------------------------------------------------------------------------
# Pure-Python numerical helpers
# ---------------------------------------------------------------------------

def _sigmoid(x: float) -> float:
    if x >= 40.0:
        return 1.0
    if x <= -40.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def _clamp01(x: float) -> float:
    if not math.isfinite(x):
        return 0.0
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    return x


def _logit(p: float) -> float:
    cp = max(1e-6, min(1.0 - 1e-6, p))
    return math.log(cp / (1.0 - cp))


def _regularized_gamma_p(a: float, x: float) -> float:
    """Regularized lower incomplete gamma P(a, x) via power series."""
    if x <= 0.0:
        return 0.0
    if a <= 0.0:
        return 1.0
    gln = math.lgamma(a)
    ap = a
    term = 1.0 / a
    total = term
    for _ in range(250):
        ap += 1.0
        term *= x / ap
        total += term
        if abs(term) <= abs(total) * 1e-12:
            break
    val = total * math.exp(-x + a * math.log(x) - gln)
    return _clamp01(val)


def _regularized_gamma_q(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x) via Lentz continued fraction."""
    if x <= 0.0:
        return 1.0
    if a <= 0.0:
        return 0.0
    gln = math.lgamma(a)
    tiny = 1e-30
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / (b if abs(b) > tiny else tiny)
    h = d
    for i in range(1, 250):
        an = -float(i) * (float(i) - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= 1e-12:
            break
    val = math.exp(-x + a * math.log(x) - gln) * h
    return _clamp01(val)


def _require_finite_num(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite int/float (not bool), got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return num


def chi2_survival(x: float, df: int) -> float:
    """Exact upper-tail probability P(chi^2_df >= x) for df >= 1.

    Uses Wilson-Hilferty normal approximation when ``df > 1000`` so tail
    accuracy stays tight at arbitrarily large degrees of freedom.
    """
    x_f = _require_finite_num(x, "x")
    if isinstance(df, bool) or not isinstance(df, int):
        raise ValueError(f"df must be int, got {type(df).__name__}")
    if df <= 0:
        return 1.0
    if x_f <= 0.0:
        return 1.0
    if df > 1000:
        k = float(df)
        two_over_9k = 2.0 / (9.0 * k)
        z = ((x_f / k) ** (1.0 / 3.0) - (1.0 - two_over_9k)) / math.sqrt(two_over_9k)
        return _clamp01(0.5 * math.erfc(z / math.sqrt(2.0)))
    a = 0.5 * float(df)
    half_x = 0.5 * x_f
    if half_x < a + 1.0:
        return _clamp01(1.0 - _regularized_gamma_p(a, half_x))
    return _regularized_gamma_q(a, half_x)


def _cholesky_decompose(matrix: list[list[float]]) -> list[list[float]] | None:
    """Lower-triangular Cholesky decomposition L such that L @ L^T = matrix."""
    n = len(matrix)
    lower = [[0.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1):
            s = 0.0
            for k in range(j):
                s += lower[i][k] * lower[j][k]
            if i == j:
                diag = matrix[i][i] - s
                if diag <= 0.0 or not math.isfinite(diag):
                    return None
                lower[i][j] = math.sqrt(diag)
            else:
                denom = lower[j][j]
                if denom <= 0.0:
                    return None
                lower[i][j] = (matrix[i][j] - s) / denom
    return lower


def _mahalanobis_sq(diff: list[float], cov: list[list[float]], shrinkage: float) -> float:
    """Regularized, overflow-safe squared Mahalanobis distance D^2 = diff^T Sigma_reg^{-1} diff."""
    d = len(diff)
    if d == 0:
        return 0.0
    diff_f = [_require_finite_num(v, f"diff[{i}]") for i, v in enumerate(diff)]
    if len(cov) != d or any(len(row) != d for row in cov):
        raise ValueError("Covariance matrix shape must match diff length")
    for i in range(d):
        for j in range(d):
            _require_finite_num(cov[i][j], f"cov[{i}][{j}]")

    lam = max(0.0, min(1.0, _require_finite_num(shrinkage, "shrinkage")))
    diag_vars = [max(float(cov[i][i]), 0.0) for i in range(d)]
    mean_var = sum(diag_vars) / float(d) if d > 0 else 1.0
    ridge = max(1e-6, 1e-4 * max(mean_var, 1e-6))

    # Rescale diff by its infinity norm to prevent intermediate squaring overflow on extreme inputs.
    diff_scale = max(1.0, max(abs(v) for v in diff_f))
    scaled_diff = [v / diff_scale for v in diff_f]

    reg: list[list[float]] = [[0.0] * d for _ in range(d)]
    for i in range(d):
        for j in range(d):
            if i == j:
                reg[i][j] = diag_vars[i] + ridge
            else:
                reg[i][j] = (1.0 - lam) * float(cov[i][j])

    # Adaptive jitter fallback guarantees SPD invertibility under floating rounding.
    lower = _cholesky_decompose(reg)
    if lower is None:
        jitter = ridge * 10.0
        for _ in range(6):
            for i in range(d):
                reg[i][i] += jitter
            lower = _cholesky_decompose(reg)
            if lower is not None:
                break
            jitter *= 10.0
    if lower is None:
        # Pure diagonal fallback (overflow-safe).
        scaled_norm = math.hypot(
            *(scaled_diff[i] / math.sqrt(max(diag_vars[i] + ridge, 1e-6)) for i in range(d))
        )
    else:
        # Forward substitution: L y_scaled = scaled_diff
        y = [0.0] * d
        for i in range(d):
            s = scaled_diff[i]
            for k in range(i):
                s -= lower[i][k] * y[k]
            y[i] = s / lower[i][i]
        scaled_norm = math.hypot(*y)

    if not math.isfinite(scaled_norm):
        return 1e300
    full_norm = scaled_norm * diff_scale
    if not math.isfinite(full_norm) or full_norm >= 1e150:
        return 1e300
    return max(0.0, full_norm * full_norm)


def _median(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    n = len(s)
    mid = n // 2
    if n % 2 == 1:
        return s[mid]
    return 0.5 * (s[mid - 1] + s[mid])


def _histogram_bin(value: float, mean: float, std: float) -> int:
    scale = max(std, 1e-6)
    z = (value - mean) / scale
    if z <= -_HIST_Z_MAX:
        return 0
    if z >= _HIST_Z_MAX:
        return _HIST_BINS - 1
    pos = ((z + _HIST_Z_MAX) / (2.0 * _HIST_Z_MAX)) * float(_HIST_BINS)
    return max(0, min(_HIST_BINS - 1, int(pos)))


def jensen_shannon_divergence(p: Sequence[float], q: Sequence[float]) -> float:
    """Normalized Jensen-Shannon divergence in ``[0.0, 1.0]`` (base-2)."""
    if len(p) != len(q):
        raise ValueError(f"Distribution length mismatch: len(p)={len(p)} != len(q)={len(q)}")
    pf = [_require_finite_num(x, "p") for x in p]
    qf = [_require_finite_num(x, "q") for x in q]
    if any(x < 0.0 for x in pf) or any(x < 0.0 for x in qf):
        raise ValueError("Distributions must be non-negative")
    sp = sum(pf)
    sq = sum(qf)
    if sp <= 0.0 or sq <= 0.0:
        return 0.0
    pn = [x / sp for x in pf]
    qn = [x / sq for x in qf]
    kl_pm = 0.0
    kl_qm = 0.0
    for pi, qi in zip(pn, qn):
        mi = 0.5 * (pi + qi)
        if pi > 0.0 and mi > 0.0:
            kl_pm += pi * math.log2(pi / mi)
        if qi > 0.0 and mi > 0.0:
            kl_qm += qi * math.log2(qi / mi)
    return _clamp01(0.5 * (kl_pm + kl_qm))


def population_stability_index(p_fast: Sequence[float], p_slow: Sequence[float]) -> float:
    """Smoothed Population Stability Index ``sum (p - q) ln(p / q) >= 0``."""
    if len(p_fast) != len(p_slow):
        raise ValueError(
            f"Distribution length mismatch: len(p_fast)={len(p_fast)} != len(p_slow)={len(p_slow)}"
        )
    pf = [_require_finite_num(x, "p_fast") for x in p_fast]
    qf = [_require_finite_num(x, "p_slow") for x in p_slow]
    if any(x < 0.0 for x in pf) or any(x < 0.0 for x in qf):
        raise ValueError("Distributions must be non-negative")
    sp = sum(pf)
    sq = sum(qf)
    if sp <= 0.0 or sq <= 0.0:
        return 0.0
    eps = 1e-4
    k = len(pf)
    pn = [(x / sp) + eps for x in pf]
    qn = [(x / sq) + eps for x in qf]
    norm_p = 1.0 + eps * k
    norm_q = 1.0 + eps * k
    total = 0.0
    for pi, qi in zip(pn, qn):
        pr = pi / norm_p
        qr = qi / norm_q
        total += (pr - qr) * math.log(pr / qr)
    return max(0.0, total)


def _deterministic_slot(seq_index: int, reservoir_size: int) -> int:
    """Deterministic Knuth/SplitMix-style reservoir replacement index (no RNG)."""
    h = ((seq_index + 1) * 0x9E3779B1) & 0xFFFFFFFF
    h ^= (h >> 16)
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= (h >> 13)
    return h % (seq_index + 1) if seq_index >= reservoir_size else seq_index


# ---------------------------------------------------------------------------
# Internal online baseline state
# ---------------------------------------------------------------------------

@dataclass
class _FeatureState:
    """Welford + dual-timescale EWMA + bounded reservoir + dual histogram."""

    count: float = 0.0
    mean: float = 0.0
    m2: float = 0.0

    # Dual-timescale EWMA moments
    fast_mean: float = 0.0
    fast_var: float = 0.0
    fast_w_sum: float = 0.0
    fast_w_sq_sum: float = 0.0

    slow_mean: float = 0.0
    slow_var: float = 0.0
    slow_w_sum: float = 0.0
    slow_w_sq_sum: float = 0.0

    # Bounded deterministic reservoir for streaming median & MAD
    reservoir: list[float] = field(default_factory=list)
    seen_count: int = 0

    # Dual histograms for fast-vs-slow JSD / PSI shift detection
    hist_anchor_mean: float = 0.0
    hist_anchor_std: float = 1.0
    hist_anchored: bool = False
    slow_hist: list[float] = field(default_factory=lambda: [0.0] * _HIST_BINS)
    fast_hist: list[float] = field(default_factory=lambda: [0.0] * _HIST_BINS)

    def update(
        self,
        value: float,
        *,
        weight: float,
        fast_decay: float,
        slow_decay: float,
        reservoir_size: int,
        anchor_cap: float | None,
    ) -> None:
        w = max(0.0, weight)
        if w == 0.0:
            return

        # Weighted Welford online recurrence (optionally capped to prevent count domination)
        eff_count = self.count + w
        if anchor_cap is not None and eff_count > anchor_cap:
            eff_scale = anchor_cap / eff_count
            self.count *= eff_scale
            self.m2 *= eff_scale
            eff_count = self.count + w

        old_mean = self.mean
        delta = value - old_mean
        new_mean = old_mean + (w / eff_count) * delta
        delta2 = value - new_mean
        self.mean = new_mean
        self.m2 = max(0.0, self.m2 + w * delta * delta2)
        self.count = eff_count

        # Fast EWMA
        if self.fast_w_sum <= 0.0:
            self.fast_mean = value
            self.fast_var = 0.0
            self.fast_w_sum = w
            self.fast_w_sq_sum = w * w
        else:
            prev_ws = self.fast_w_sum * fast_decay
            prev_wss = self.fast_w_sq_sum * (fast_decay * fast_decay)
            new_ws = prev_ws + w
            alpha = w / max(new_ws, _EPS)
            diff = value - self.fast_mean
            self.fast_mean += alpha * diff
            diff2 = value - self.fast_mean
            self.fast_var = max(
                0.0,
                (1.0 - alpha) * self.fast_var + alpha * diff * diff2,
            )
            self.fast_w_sum = new_ws
            self.fast_w_sq_sum = prev_wss + w * w

        # Slow EWMA
        if self.slow_w_sum <= 0.0:
            self.slow_mean = value
            self.slow_var = 0.0
            self.slow_w_sum = w
            self.slow_w_sq_sum = w * w
        else:
            prev_ws = self.slow_w_sum * slow_decay
            prev_wss = self.slow_w_sq_sum * (slow_decay * slow_decay)
            new_ws = prev_ws + w
            alpha = w / max(new_ws, _EPS)
            diff = value - self.slow_mean
            self.slow_mean += alpha * diff
            diff2 = value - self.slow_mean
            self.slow_var = max(
                0.0,
                (1.0 - alpha) * self.slow_var + alpha * diff * diff2,
            )
            self.slow_w_sum = new_ws
            self.slow_w_sq_sum = prev_wss + w * w

        # Deterministic bounded reservoir for median / MAD
        idx = _deterministic_slot(self.seen_count, reservoir_size)
        if len(self.reservoir) < reservoir_size:
            self.reservoir.append(value)
        elif idx < reservoir_size:
            self.reservoir[idx] = value
        self.seen_count += 1

        # Dual histogram update (lock anchor once slow baseline has stabilized).
        # Use elif so the anchoring sample (already present in self.reservoir) is NOT double-counted.
        if not self.hist_anchored and self.count >= 8.0:
            self.hist_anchor_mean = self.mean
            self.hist_anchor_std = max(self.std, 1e-3)
            self.hist_anchored = True
            self.slow_hist = [0.0] * _HIST_BINS
            self.fast_hist = [0.0] * _HIST_BINS
            for sample in self.reservoir:
                b = _histogram_bin(sample, self.hist_anchor_mean, self.hist_anchor_std)
                self.slow_hist[b] += 1.0
                self.fast_hist = [c * fast_decay for c in self.fast_hist]
                self.fast_hist[b] += 1.0
        elif self.hist_anchored:
            b = _histogram_bin(value, self.hist_anchor_mean, self.hist_anchor_std)
            self.slow_hist = [c * slow_decay for c in self.slow_hist]
            self.slow_hist[b] += w
            self.fast_hist = [c * fast_decay for c in self.fast_hist]
            self.fast_hist[b] += w

    @property
    def variance(self) -> float:
        if self.count <= 1.0:
            return 0.0
        return max(0.0, self.m2 / max(self.count - 1.0, 1.0))

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    @property
    def fast_std(self) -> float:
        return math.sqrt(max(0.0, self.fast_var))

    @property
    def slow_std(self) -> float:
        return math.sqrt(max(0.0, self.slow_var))

    @property
    def fast_n_eff(self) -> float:
        if self.fast_w_sq_sum <= 0.0:
            return 0.0
        return (self.fast_w_sum * self.fast_w_sum) / self.fast_w_sq_sum

    @property
    def slow_n_eff(self) -> float:
        if self.slow_w_sq_sum <= 0.0:
            return 0.0
        return (self.slow_w_sum * self.slow_w_sum) / self.slow_w_sq_sum

    def median_and_mad(self) -> tuple[float, float]:
        if not self.reservoir:
            return self.mean, self.std
        med = _median(self.reservoir)
        abs_devs = [abs(x - med) for x in self.reservoir]
        mad = _MAD_SCALE * _median(abs_devs)
        return med, mad

    def fast_slow_jsd_psi(self) -> tuple[float, float]:
        if not self.hist_anchored:
            return 0.0, 0.0
        if sum(self.slow_hist) < 4.0 or sum(self.fast_hist) < 3.0:
            return 0.0, 0.0
        return (
            jensen_shannon_divergence(self.fast_hist, self.slow_hist),
            population_stability_index(self.fast_hist, self.slow_hist),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": round(self.count, 8),
            "mean": round(self.mean, 8),
            "m2": round(self.m2, 8),
            "fast_mean": round(self.fast_mean, 8),
            "fast_var": round(self.fast_var, 8),
            "fast_w_sum": round(self.fast_w_sum, 8),
            "fast_w_sq_sum": round(self.fast_w_sq_sum, 8),
            "slow_mean": round(self.slow_mean, 8),
            "slow_var": round(self.slow_var, 8),
            "slow_w_sum": round(self.slow_w_sum, 8),
            "slow_w_sq_sum": round(self.slow_w_sq_sum, 8),
            "reservoir": [round(x, 8) for x in self.reservoir],
            "seen_count": int(self.seen_count),
            "hist_anchor_mean": round(self.hist_anchor_mean, 8),
            "hist_anchor_std": round(self.hist_anchor_std, 8),
            "hist_anchored": bool(self.hist_anchored),
            "slow_hist": [round(x, 8) for x in self.slow_hist],
            "fast_hist": [round(x, 8) for x in self.fast_hist],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_FeatureState":
        return cls(
            count=float(data.get("count", 0.0)),
            mean=float(data.get("mean", 0.0)),
            m2=float(data.get("m2", 0.0)),
            fast_mean=float(data.get("fast_mean", 0.0)),
            fast_var=float(data.get("fast_var", 0.0)),
            fast_w_sum=float(data.get("fast_w_sum", 0.0)),
            fast_w_sq_sum=float(data.get("fast_w_sq_sum", 0.0)),
            slow_mean=float(data.get("slow_mean", 0.0)),
            slow_var=float(data.get("slow_var", 0.0)),
            slow_w_sum=float(data.get("slow_w_sum", 0.0)),
            slow_w_sq_sum=float(data.get("slow_w_sq_sum", 0.0)),
            reservoir=[float(x) for x in (data.get("reservoir") or ())],
            seen_count=int(data.get("seen_count", 0)),
            hist_anchor_mean=float(data.get("hist_anchor_mean", 0.0)),
            hist_anchor_std=float(data.get("hist_anchor_std", 1.0)),
            hist_anchored=bool(data.get("hist_anchored", False)),
            slow_hist=[float(x) for x in (data.get("slow_hist") or [0.0] * _HIST_BINS)],
            fast_hist=[float(x) for x in (data.get("fast_hist") or [0.0] * _HIST_BINS)],
        )


@dataclass
class _CohortBaseline:
    """Complete online statistical baseline for a single cohort scope."""

    feature_states: dict[str, _FeatureState] = field(default_factory=dict)
    # Pairwise co-moment accumulators keyed by canonical "feat_a||feat_b" (feat_a < feat_b)
    cov_m2: dict[str, float] = field(default_factory=dict)
    cov_count: dict[str, float] = field(default_factory=dict)
    # Dirichlet-Multinomial categorical counts: key -> {value -> count}
    cat_counts: dict[str, dict[str, float]] = field(default_factory=dict)
    # Total updates & effective sample weight tracking
    sample_count: float = 0.0
    w_sum: float = 0.0
    w_sq_sum: float = 0.0
    # Per-subject observation counts for established vs fresh detection
    subject_counts: dict[str, int] = field(default_factory=dict)
    # Sliding window of (timestamp, subject_id, shifted_from_slow, is_established)
    recent_window: list[dict[str, Any]] = field(default_factory=list)
    # Fast-window covariance mean proxy (tracks recent regime center)
    last_updated_ts: int | None = None

    @property
    def n_eff(self) -> float:
        if self.w_sq_sum <= 0.0:
            return 0.0
        return (self.w_sum * self.w_sum) / self.w_sq_sum

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_states": {
                k: self.feature_states[k].to_dict() for k in sorted(self.feature_states)
            },
            "cov_m2": {k: round(self.cov_m2[k], 8) for k in sorted(self.cov_m2)},
            "cov_count": {k: round(self.cov_count[k], 8) for k in sorted(self.cov_count)},
            "cat_counts": {
                k: {vk: round(vv, 8) for vk, vv in sorted(vmap.items())}
                for k, vmap in sorted(self.cat_counts.items())
            },
            "sample_count": round(self.sample_count, 8),
            "w_sum": round(self.w_sum, 8),
            "w_sq_sum": round(self.w_sq_sum, 8),
            "subject_counts": {k: int(v) for k, v in sorted(self.subject_counts.items())},
            "recent_window": [dict(item) for item in self.recent_window],
            "last_updated_ts": self.last_updated_ts,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_CohortBaseline":
        return cls(
            feature_states={
                str(k): _FeatureState.from_dict(v)
                for k, v in (data.get("feature_states") or {}).items()
            },
            cov_m2={str(k): float(v) for k, v in (data.get("cov_m2") or {}).items()},
            cov_count={str(k): float(v) for k, v in (data.get("cov_count") or {}).items()},
            cat_counts={
                str(k): {str(vk): float(vv) for vk, vv in (vmap or {}).items()}
                for k, vmap in (data.get("cat_counts") or {}).items()
            },
            sample_count=float(data.get("sample_count", 0.0)),
            w_sum=float(data.get("w_sum", 0.0)),
            w_sq_sum=float(data.get("w_sq_sum", 0.0)),
            subject_counts={str(k): int(v) for k, v in (data.get("subject_counts") or {}).items()},
            recent_window=[dict(item) for item in (data.get("recent_window") or ())],
            last_updated_ts=int(data["last_updated_ts"]) if data.get("last_updated_ts") is not None else None,
        )


# ---------------------------------------------------------------------------
# StatisticalIntelligence subsystem
# ---------------------------------------------------------------------------

class StatisticalIntelligence:
    """Online statistical baseline learning & anomaly/regime-shift detector."""

    modality = "statistical"
    version = STATISTICAL_VERSION

    def __init__(
        self,
        *,
        fast_half_life: float = 8.0,
        slow_half_life: float = 64.0,
        cov_shrinkage: float = 0.25,
        dirichlet_alpha: float = 0.5,
        reservoir_size: int = 128,
        max_features: int = 32,
        min_samples: int = 6,
        epistemic_n0: float = 20.0,
        recent_window_size: int = 32,
        min_diffusion_subjects: int = 3,
        diffusion_ratio_threshold: float = 0.45,
        jsd_shift_threshold: float = 0.12,
        psi_shift_threshold: float = 0.20,
        max_weight: float = 1.0,
        anchor_count_cap: float | None = 500.0,
        anchor_dirichlet_cap: float = 500.0,
    ) -> None:
        self.fast_half_life = max(1.0, float(fast_half_life))
        self.slow_half_life = max(self.fast_half_life + 1.0, float(slow_half_life))
        self.fast_decay = math.exp(-_LN2 / self.fast_half_life)
        self.slow_decay = math.exp(-_LN2 / self.slow_half_life)
        self.cov_shrinkage = validate_unit_float(cov_shrinkage, "cov_shrinkage")
        self.dirichlet_alpha = max(1e-3, float(dirichlet_alpha))
        self.reservoir_size = max(16, int(reservoir_size))
        self.max_features = max(4, int(max_features))
        self.min_samples = max(2, int(min_samples))
        self.epistemic_n0 = max(1.0, float(epistemic_n0))
        self.recent_window_size = max(6, int(recent_window_size))
        self.min_diffusion_subjects = max(2, int(min_diffusion_subjects))
        self.diffusion_ratio_threshold = validate_unit_float(
            diffusion_ratio_threshold, "diffusion_ratio_threshold"
        )
        self.jsd_shift_threshold = validate_unit_float(jsd_shift_threshold, "jsd_shift_threshold")
        self.psi_shift_threshold = validate_non_negative_float(psi_shift_threshold, "psi_shift_threshold")
        self.max_weight = max(1e-3, float(max_weight))
        self.anchor_count_cap = float(anchor_count_cap) if anchor_count_cap is not None else None
        self.anchor_dirichlet_cap = max(10.0, float(anchor_dirichlet_cap))

        # Platt calibration parameters (updated ONLY via validated/adjudicated labels)
        self.platt_a: float = 1.0
        self.platt_b: float = 0.0
        self.calibration_samples: int = 0

        self._cohorts: dict[str, _CohortBaseline] = {"__global__": _CohortBaseline()}

    def _get_or_create_cohort(self, cohort_id: str) -> _CohortBaseline:
        key = cohort_id or "default"
        if key not in self._cohorts:
            self._cohorts[key] = _CohortBaseline()
        return self._cohorts[key]

    def _select_baseline(self, cohort_id: str) -> tuple[_CohortBaseline, str]:
        cohort = self._cohorts.get(cohort_id)
        if cohort is not None and cohort.sample_count >= self.min_samples:
            return cohort, f"cohort:{cohort_id}"
        glob = self._cohorts["__global__"]
        if glob.sample_count >= self.min_samples:
            return glob, "global_fallback"
        return (cohort if cohort is not None else glob), "insufficient_baseline"

    def _update_single_baseline(
        self,
        base: _CohortBaseline,
        obs: SignalObservation,
        *,
        weight: float,
    ) -> None:
        # 1. Measure whether observation looks shifted relative to existing slow baseline
        # BEFORE updating so recent_window tracks diffusion honestly.
        shifted_from_slow = False
        if base.sample_count >= self.min_samples and obs.numeric_features:
            max_z = 0.0
            for fname, val in obs.numeric_features.items():
                fs = base.feature_states.get(fname)
                if fs is None or fs.count < self.min_samples:
                    continue
                med, mad = fs.median_and_mad()
                scale = max(mad, fs.slow_std, fs.std, 1e-3)
                z = abs(val - med) / scale
                if z > max_z:
                    max_z = z
            shifted_from_slow = max_z >= 2.2

        prior_subject_obs = base.subject_counts.get(obs.subject_id, 0)
        is_established = prior_subject_obs >= 2
        base.subject_counts[obs.subject_id] = prior_subject_obs + 1

        ts = obs.event_time if obs.event_time is not None else obs.observation_time
        base.recent_window.append(
            {
                "ts": int(ts),
                "subject_id": obs.subject_id,
                "shifted": bool(shifted_from_slow),
                "established": bool(is_established),
            }
        )
        if len(base.recent_window) > self.recent_window_size:
            base.recent_window = base.recent_window[-self.recent_window_size :]

        # 2. Compute old means for pairwise online covariance co-moment update
        active_feats = sorted(obs.numeric_features.keys())
        if len(base.feature_states) >= self.max_features:
            active_feats = [f for f in active_feats if f in base.feature_states]
        else:
            room = self.max_features - len(base.feature_states)
            new_feats = [f for f in active_feats if f not in base.feature_states][:room]
            allowed = set(base.feature_states) | set(new_feats)
            active_feats = [f for f in active_feats if f in allowed]

        old_means: dict[str, float] = {}
        for fname in active_feats:
            fs = base.feature_states.get(fname)
            old_means[fname] = fs.mean if fs is not None else obs.numeric_features[fname]

        # 3. Update per-feature univariate moments, EWMA, reservoir, histogram
        for fname in active_feats:
            val = float(obs.numeric_features[fname])
            fs = base.feature_states.setdefault(fname, _FeatureState())
            fs.update(
                val,
                weight=weight,
                fast_decay=self.fast_decay,
                slow_decay=self.slow_decay,
                reservoir_size=self.reservoir_size,
                anchor_cap=self.anchor_count_cap,
            )

        # 4. Update pairwise covariance co-moments (exact weighted online update)
        for i in range(len(active_feats)):
            fa = active_feats[i]
            xa = float(obs.numeric_features[fa])
            dx_old_a = xa - old_means[fa]
            for j in range(i + 1, len(active_feats)):
                fb = active_feats[j]
                xb = float(obs.numeric_features[fb])
                dx_new_b = xb - base.feature_states[fb].mean
                pair_key = f"{fa}||{fb}"
                prev_c = base.cov_count.get(pair_key, 0.0)
                new_c = prev_c + weight
                prev_m2 = base.cov_m2.get(pair_key, 0.0)
                if self.anchor_count_cap is not None and new_c > self.anchor_count_cap:
                    scale = self.anchor_count_cap / new_c
                    prev_m2 *= scale
                    new_c = self.anchor_count_cap
                base.cov_m2[pair_key] = prev_m2 + weight * dx_old_a * dx_new_b
                base.cov_count[pair_key] = new_c

        # 5. Update Dirichlet-Multinomial categorical counts (with capping)
        for ckey, cval in obs.categorical_features.items():
            cmap = base.cat_counts.setdefault(str(ckey), {})
            sv = str(cval)
            cmap[sv] = cmap.get(sv, 0.0) + weight
            total_c = sum(cmap.values())
            if total_c > self.anchor_dirichlet_cap:
                scale = self.anchor_dirichlet_cap / total_c
                for k in list(cmap):
                    cmap[k] *= scale

        # 6. Update global baseline sample weight tracking
        base.sample_count += weight
        base.w_sum = base.w_sum * self.slow_decay + weight
        base.w_sq_sum = base.w_sq_sum * (self.slow_decay * self.slow_decay) + weight * weight
        base.last_updated_ts = int(ts)

    def update(self, observation: SignalObservation, *, weight: float = 1.0) -> None:
        """Online baseline update with replay-safe weight clamping."""
        w = max(0.0, min(self.max_weight, validate_non_negative_float(weight, "weight")))
        if w == 0.0:
            return
        self._update_single_baseline(self._cohorts["__global__"], observation, weight=w)
        cohort = self._get_or_create_cohort(observation.cohort_id)
        self._update_single_baseline(cohort, observation, weight=w)

    def fit_baseline(
        self,
        observations: Sequence[SignalObservation],
        *,
        weight: float = 1.0,
    ) -> None:
        """Deterministically fit baselines over chronologically ordered observations."""
        ordered = sorted(
            observations,
            key=lambda o: (
                o.event_time if o.event_time is not None else o.observation_time,
                o.observation_id,
            ),
        )
        for obs in ordered:
            self.update(obs, weight=weight)

    def update_calibration(
        self,
        raw_scores: Sequence[float],
        labels: Sequence[int],
        *,
        learning_rate: float = 0.05,
        l2_anchor: float = 0.02,
        max_steps: int = 80,
    ) -> dict[str, float]:
        """Update Platt calibration ``(platt_a, platt_b)`` from validated labels only.

        Uses L2 anchoring toward ``(platt_a=1.0, platt_b=0.0)`` to prevent overfitting
        or catastrophic forgetting on small adjudication batches.
        """
        if len(raw_scores) != len(labels) or not raw_scores:
            raise ValueError("raw_scores and labels must be non-empty and equal length")
        ys = [1.0 if int(y) != 0 else 0.0 for y in labels]
        xs = [_logit(_clamp01(_require_finite_num(s, "raw_score"))) for s in raw_scores]
        a = _require_finite_num(self.platt_a, "platt_a")
        b = _require_finite_num(self.platt_b, "platt_b")
        n = float(len(xs))
        lr = max(1e-4, min(0.5, _require_finite_num(learning_rate, "learning_rate")))
        lam = max(0.0, _require_finite_num(l2_anchor, "l2_anchor"))

        for _ in range(max(1, int(max_steps))):
            grad_a = lam * (a - 1.0)
            grad_b = lam * b
            for x, y in zip(xs, ys):
                p = _sigmoid(a * x + b)
                err = p - y
                grad_a += (err * x) / n
                grad_b += err / n
            a = max(0.2, min(4.0, a - lr * grad_a))
            b = max(-4.0, min(4.0, b - lr * grad_b))

        self.platt_a = round(a, 6)
        self.platt_b = round(b, 6)
        self.calibration_samples += len(xs)
        return {"platt_a": self.platt_a, "platt_b": self.platt_b, "calibration_samples": float(self.calibration_samples)}

    def _calibrate(self, raw_score: float) -> float:
        s = _clamp01(_require_finite_num(raw_score, "raw_score"))
        if self.calibration_samples <= 0:
            return s
        a = _require_finite_num(self.platt_a, "platt_a")
        b = _require_finite_num(self.platt_b, "platt_b")
        return _sigmoid(a * _logit(s) + b)

    def _compute_cov_matrix(self, base: _CohortBaseline, feat_names: Sequence[str]) -> list[list[float]]:
        d = len(feat_names)
        cov = [[0.0] * d for _ in range(d)]
        for i, fa in enumerate(feat_names):
            cov[i][i] = base.feature_states[fa].variance
            for j in range(i + 1, d):
                fb = feat_names[j]
                pair_key = f"{fa}||{fb}" if fa < fb else f"{fb}||{fa}"
                cnt = base.cov_count.get(pair_key, 0.0)
                if cnt > 1.0:
                    cval = base.cov_m2.get(pair_key, 0.0) / (cnt - 1.0)
                    cov[i][j] = cval
                    cov[j][i] = cval
        return cov

    def _cohort_diffusion_metrics(
        self,
        base: _CohortBaseline,
        obs: SignalObservation,
        common_feats: Sequence[str],
    ) -> dict[str, Any]:
        """Measure cohort-wide benign regime shift vs isolated deviation."""
        jsd_vals: list[float] = []
        psi_vals: list[float] = []
        fast_z_vals: list[float] = []
        slow_z_vals: list[float] = []

        for fname in common_feats:
            fs = base.feature_states[fname]
            val = float(obs.numeric_features[fname])
            jsd, psi = fs.fast_slow_jsd_psi()
            jsd_vals.append(jsd)
            psi_vals.append(psi)
            slow_scale = max(fs.slow_std, fs.std, 1e-3)
            fast_scale = max(fs.fast_std, fs.slow_std * 0.5, fs.std * 0.5, 1e-3)
            slow_z_vals.append(abs(val - fs.slow_mean) / slow_scale)
            fast_z_vals.append(abs(val - fs.fast_mean) / fast_scale)

        max_jsd = max(jsd_vals) if jsd_vals else 0.0
        max_psi = max(psi_vals) if psi_vals else 0.0
        mean_slow_z = sum(slow_z_vals) / len(slow_z_vals) if slow_z_vals else 0.0
        mean_fast_z = sum(fast_z_vals) / len(fast_z_vals) if fast_z_vals else 0.0
        max_slow_z = max(slow_z_vals) if slow_z_vals else 0.0
        max_fast_z = max(fast_z_vals) if fast_z_vals else 0.0

        recent = base.recent_window
        distinct_recent = {str(r["subject_id"]) for r in recent}
        distinct_shifted = {str(r["subject_id"]) for r in recent if r.get("shifted")}
        distinct_shifted_est = {
            str(r["subject_id"]) for r in recent if r.get("shifted") and r.get("established")
        }
        diffusion_ratio = (
            len(distinct_shifted) / float(len(distinct_recent))
            if distinct_recent
            else 0.0
        )

        # Consistent with new fast regime iff observation is substantially closer
        # to the fast window than to the slow window (or moderate inside fast window).
        fast_consistent = (
            (mean_fast_z <= 2.4 and max_fast_z <= 3.6)
            and (mean_fast_z < mean_slow_z * 0.85 or max_fast_z < max_slow_z * 0.80)
        )
        distribution_shifted = (
            max_jsd >= self.jsd_shift_threshold or max_psi >= self.psi_shift_threshold
        )
        cohort_wide_diffusion = (
            len(distinct_shifted) >= self.min_diffusion_subjects
            and diffusion_ratio >= self.diffusion_ratio_threshold
        )
        # Allow regime shift even before histogram catches up if many distinct
        # established subjects are already shifted AND point aligns with fast center.
        is_regime_shift = bool(
            fast_consistent
            and (
                (distribution_shifted and len(distinct_shifted) >= max(2, self.min_diffusion_subjects - 1))
                or (cohort_wide_diffusion and len(distinct_shifted_est) >= 1)
            )
        )

        return {
            "max_jsd": round(max_jsd, 6),
            "max_psi": round(max_psi, 6),
            "mean_slow_z": round(mean_slow_z, 6),
            "mean_fast_z": round(mean_fast_z, 6),
            "max_slow_z": round(max_slow_z, 6),
            "max_fast_z": round(max_fast_z, 6),
            "distinct_recent_subjects": len(distinct_recent),
            "distinct_shifted_subjects": len(distinct_shifted),
            "distinct_shifted_established_subjects": len(distinct_shifted_est),
            "cohort_diffusion_ratio": round(diffusion_ratio, 6),
            "fast_consistent": fast_consistent,
            "is_benign_regime_shift": is_regime_shift,
        }

    def _categorical_surprise(
        self,
        base: _CohortBaseline,
        obs: SignalObservation,
    ) -> tuple[float, float, dict[str, float]]:
        """Return ``(mean_surprise, mean_entropy, per_key_surprise)`` in ``[0, 1]``."""
        if not obs.categorical_features:
            return 0.0, 0.0, {}
        surprises: list[float] = []
        entropies: list[float] = []
        per_key: dict[str, float] = {}
        for ckey, cval in sorted(obs.categorical_features.items()):
            cmap = base.cat_counts.get(ckey)
            if not cmap:
                continue
            total = sum(cmap.values())
            if total < float(self.min_samples):
                continue
            k_eff = len(cmap) + 1  # +1 reserves probability mass for unseen category
            denom = total + self.dirichlet_alpha * float(k_eff)
            prob = (cmap.get(str(cval), 0.0) + self.dirichlet_alpha) / denom
            max_ent = max(math.log(float(k_eff + 1)), 1.5)
            surp = _clamp01(-math.log(max(prob, 1e-12)) / max_ent)
            surprises.append(surp)
            per_key[ckey] = round(surp, 6)

            # Predictive Dirichlet-Multinomial entropy (aleatoric dispersion)
            ent = 0.0
            for vcount in cmap.values():
                pv = (vcount + self.dirichlet_alpha) / denom
                ent -= pv * math.log(max(pv, 1e-12))
            p_unseen = self.dirichlet_alpha / denom
            ent -= p_unseen * math.log(max(p_unseen, 1e-12))
            entropies.append(_clamp01(ent / max_ent))

        if not surprises:
            return 0.0, 0.0, {}
        return (
            sum(surprises) / len(surprises),
            sum(entropies) / len(entropies),
            per_key,
        )

    def assess(self, observation: SignalObservation, *, as_of_ts: int) -> SubsystemVerdict:
        """Assess *observation* without mutating baseline state (side-effect free)."""
        prov = {
            "backend_name": "statistical_online_baseline",
            "backend_mode": "stdlib_welford_ewma_mahalanobis_dirichlet",
            "is_neural_llm": False,
            "hardcoded_attack_signatures": False,
        }

        if not observation.is_visible_at(as_of_ts):
            return SubsystemVerdict(
                modality=self.modality,
                risk_score=0.0,
                confidence=0.0,
                epistemic_uncertainty=1.0,
                aleatoric_uncertainty=0.5,
                label="abstain",
                evidence_refs=observation.envelope_ids,
                reasons=("observation_not_visible_at_as_of",),
                metrics={"visible": False, "as_of_ts": int(as_of_ts)},
                backend_provenance=prov,
                version=self.version,
            )

        base, scope_used = self._select_baseline(observation.cohort_id)
        if base.sample_count < self.min_samples or (
            not observation.numeric_features and not observation.categorical_features
        ):
            return SubsystemVerdict(
                modality=self.modality,
                risk_score=0.0,
                confidence=0.1,
                epistemic_uncertainty=0.9,
                aleatoric_uncertainty=0.5,
                label="abstain",
                evidence_refs=observation.envelope_ids,
                reasons=("insufficient_baseline_samples_or_features",),
                metrics={
                    "baseline_scope": scope_used,
                    "baseline_sample_count": round(base.sample_count, 4),
                    "min_samples": self.min_samples,
                },
                backend_provenance=prov,
                version=self.version,
            )

        common_feats = sorted(
            f
            for f in observation.numeric_features
            if f in base.feature_states and base.feature_states[f].count >= self.min_samples
        )
        unseen_feats = sorted(f for f in observation.numeric_features if f not in common_feats)

        # 1. Per-feature robust MAD z-scores
        robust_zs: dict[str, float] = {}
        dispersion_terms: list[float] = []
        for fname in common_feats:
            fs = base.feature_states[fname]
            val = float(observation.numeric_features[fname])
            med, mad = fs.median_and_mad()
            scale = max(mad, fs.std, 1e-3)
            z = abs(val - med) / scale
            robust_zs[fname] = round(z, 6)
            # Aleatoric spread ratio: relative dispersion vs scale magnitude
            mag = max(abs(med), abs(fs.mean), 1.0)
            dispersion_terms.append(_clamp01(scale / (mag + scale)))

        max_z = max(robust_zs.values()) if robust_zs else 0.0
        mean_z = (sum(robust_zs.values()) / len(robust_zs)) if robust_zs else 0.0
        top_features = sorted(robust_zs.items(), key=lambda kv: (-kv[1], kv[0]))[:4]

        # 2. Regularized Mahalanobis D^2 & exact chi-square survival p-value
        mahal_d2 = 0.0
        chi2_p = 1.0
        mahal_score = 0.0
        if common_feats:
            diff = [
                float(observation.numeric_features[f]) - base.feature_states[f].mean
                for f in common_feats
            ]
            cov = self._compute_cov_matrix(base, common_feats)
            mahal_d2 = _mahalanobis_sq(diff, cov, self.cov_shrinkage)
            chi2_p = chi2_survival(mahal_d2, len(common_feats))
            mahal_score = _clamp01(1.0 - chi2_p)

        # Robust z-score tail probability mapping (catches single-axis spikes even in high-d)
        z_tail_p = math.erfc(max_z / math.sqrt(2.0))
        z_score_norm = _clamp01(1.0 - z_tail_p)

        # 3. Dirichlet-Multinomial categorical surprise & entropy
        cat_surprise, cat_entropy, cat_detail = self._categorical_surprise(base, observation)

        # 4. Dual-timescale benign regime-shift vs true anomaly discrimination
        shift_info = self._cohort_diffusion_metrics(base, observation, common_feats)
        is_regime_shift = bool(shift_info["is_benign_regime_shift"])

        # 5. Combined raw anomaly score
        has_num = bool(common_feats)
        has_cat = bool(cat_detail)
        if has_num and has_cat:
            raw_anomaly = 0.50 * mahal_score + 0.30 * z_score_norm + 0.20 * cat_surprise
        elif has_num:
            raw_anomaly = 0.62 * mahal_score + 0.38 * z_score_norm
        else:
            raw_anomaly = cat_surprise

        # 6. Epistemic vs Aleatoric uncertainty decomposition
        n_eff = max(base.n_eff, 0.0)
        sample_ep = 1.0 / (1.0 + n_eff / self.epistemic_n0)
        df = max(1, len(common_feats))
        ood_ep = _clamp01(math.sqrt(max(0.0, mahal_d2 / float(df)) / 9.0) * 0.45) if common_feats else 0.25
        unseen_ratio = (
            len(unseen_feats) / float(len(observation.numeric_features))
            if observation.numeric_features
            else 0.0
        )
        scope_penalty = 0.15 if scope_used == "global_fallback" else 0.0
        epistemic = _clamp01(sample_ep + ood_ep + 0.35 * unseen_ratio + scope_penalty)

        num_aleatoric = (sum(dispersion_terms) / len(dispersion_terms)) if dispersion_terms else 0.5
        if has_num and has_cat:
            aleatoric = _clamp01(0.65 * num_aleatoric + 0.35 * cat_entropy)
        elif has_num:
            aleatoric = _clamp01(num_aleatoric)
        else:
            aleatoric = _clamp01(cat_entropy)

        reasons: list[str] = []
        tags: list[str] = []

        if is_regime_shift and cat_surprise < 0.75:
            # Cohort-wide shift consistent with fast baseline: suppress false-positive alarm!
            risk_score = min(0.34, max(0.12, raw_anomaly * 0.35))
            label = "benign_regime_shift"
            tags.append("cohort_regime_shift")
            reasons.append(
                f"Cohort-wide shift detected across {shift_info['distinct_shifted_subjects']}/"
                f"{shift_info['distinct_recent_subjects']} subjects (JSD={shift_info['max_jsd']:.3f}, "
                f"PSI={shift_info['max_psi']:.3f}); observation matches fast baseline center."
            )
        else:
            risk_score = self._calibrate(raw_anomaly)
            if risk_score >= 0.85 and (mahal_d2 >= float(df) * 6.0 or max_z >= 4.0 or cat_surprise >= 0.85):
                label = "critical"
                tags.append("extreme_statistical_outlier")
            elif risk_score >= 0.60 and (chi2_p < 0.05 or max_z >= 2.8 or cat_surprise >= 0.70):
                label = "anomalous"
                tags.append("statistical_anomaly")
            elif risk_score >= 0.35 or max_z >= 2.2:
                label = "watch"
                tags.append("moderate_statistical_deviation")
            else:
                label = "normal"

            if top_features and top_features[0][1] >= 2.2:
                top_str = ", ".join(f"{k}=z{v:.2f}" for k, v in top_features[:3])
                reasons.append(f"Robust MAD deviation on features: {top_str}.")
            if common_feats and chi2_p < 0.05:
                reasons.append(
                    f"Regularized Mahalanobis D^2={mahal_d2:.2f} (df={df}, p={chi2_p:.4g})."
                )
            if cat_surprise >= 0.65:
                reasons.append(f"Elevated Dirichlet-Multinomial categorical surprise ({cat_surprise:.3f}).")
            if unseen_feats:
                reasons.append(f"Unseen feature(s) increased epistemic uncertainty: {unseen_feats[:4]}.")
            if not reasons:
                reasons.append("Observation lies within learned statistical baseline envelope.")

        confidence = _clamp01((1.0 - 0.65 * epistemic) * (1.0 - 0.25 * aleatoric))

        return SubsystemVerdict(
            modality=self.modality,
            risk_score=risk_score,
            confidence=confidence,
            epistemic_uncertainty=epistemic,
            aleatoric_uncertainty=aleatoric,
            label=label,
            hypothesis_tags=tuple(tags),
            evidence_refs=observation.envelope_ids,
            reasons=tuple(reasons),
            metrics={
                "baseline_scope": scope_used,
                "baseline_sample_count": round(base.sample_count, 4),
                "baseline_n_eff": round(n_eff, 4),
                "mahalanobis_d2": round(mahal_d2, 6),
                "chi2_df": len(common_feats),
                "chi2_p_value": round(chi2_p, 8),
                "max_robust_z": round(max_z, 6),
                "mean_robust_z": round(mean_z, 6),
                "categorical_surprise": round(cat_surprise, 6),
                "categorical_entropy": round(cat_entropy, 6),
                "categorical_details": cat_detail,
                "raw_anomaly_score": round(raw_anomaly, 6),
                "unseen_feature_count": len(unseen_feats),
                "top_feature_z_scores": {k: v for k, v in top_features},
                "calibration_samples": self.calibration_samples,
                **shift_info,
            },
            backend_provenance=prov,
            version=self.version,
        )

    def to_state_dict(self) -> dict[str, Any]:
        """Serialize complete learned state canonically with SHA-256 content pin."""
        body: dict[str, Any] = {
            "schema_version": STATISTICAL_STATE_SCHEMA,
            "version": self.version,
            "params": {
                "fast_half_life": self.fast_half_life,
                "slow_half_life": self.slow_half_life,
                "cov_shrinkage": self.cov_shrinkage,
                "dirichlet_alpha": self.dirichlet_alpha,
                "reservoir_size": self.reservoir_size,
                "max_features": self.max_features,
                "min_samples": self.min_samples,
                "epistemic_n0": self.epistemic_n0,
                "recent_window_size": self.recent_window_size,
                "min_diffusion_subjects": self.min_diffusion_subjects,
                "diffusion_ratio_threshold": self.diffusion_ratio_threshold,
                "jsd_shift_threshold": self.jsd_shift_threshold,
                "psi_shift_threshold": self.psi_shift_threshold,
                "max_weight": self.max_weight,
                "anchor_count_cap": self.anchor_count_cap,
                "anchor_dirichlet_cap": self.anchor_dirichlet_cap,
            },
            "calibration": {
                "platt_a": self.platt_a,
                "platt_b": self.platt_b,
                "calibration_samples": self.calibration_samples,
            },
            "cohorts": {k: self._cohorts[k].to_dict() for k in sorted(self._cohorts)},
        }
        body["state_sha256"] = sha256_canonical(body)
        return body

    @classmethod
    def from_state_dict(cls, data: Mapping[str, Any]) -> "StatisticalIntelligence":
        """Restore ``StatisticalIntelligence`` and verify SHA-256 state integrity."""
        if data.get("schema_version") != STATISTICAL_STATE_SCHEMA:
            raise ValueError(f"Unsupported schema_version: {data.get('schema_version')!r}")
        expected_sha = data.get("state_sha256")
        if not isinstance(expected_sha, str) or len(expected_sha.strip()) != 64:
            raise ValueError("Missing or invalid statistical state_sha256 (fail-closed)")
        body = {k: v for k, v in data.items() if k != "state_sha256"}
        actual_sha = sha256_canonical(body)
        if actual_sha != expected_sha.strip():
            raise ValueError(f"Statistical state SHA-256 mismatch: {actual_sha} != {expected_sha}")
        params = dict(data.get("params") or {})
        inst = cls(**params)
        cal = dict(data.get("calibration") or {})
        inst.platt_a = float(cal.get("platt_a", 1.0))
        inst.platt_b = float(cal.get("platt_b", 0.0))
        inst.calibration_samples = int(cal.get("calibration_samples", 0))
        inst._cohorts = {
            str(k): _CohortBaseline.from_dict(v)
            for k, v in (data.get("cohorts") or {}).items()
        }
        if "__global__" not in inst._cohorts:
            inst._cohorts["__global__"] = _CohortBaseline()
        return inst
