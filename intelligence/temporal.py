"""Temporal Intelligence subsystem for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible; zero
``numpy`` / ``scipy`` / ``sklearn`` dependencies).

Implements ``TemporalIntelligence`` conforming to
``intelligence.contracts.IntelligenceSubsystem`` (``modality = "temporal"``):
  - Variable-order Markov / Prediction-by-Partial-Matching (PPM, orders ``0..3``
    with Dirichlet-smoothed recursive backoff) over ``observation.sequence_tokens``
    yielding ``mean_surprisal`` and ``max_surprisal`` (bits per token).
  - Two-sided Page-Hinkley / CUSUM drift & jump detector on scalar and
    step-wise surprisal trajectories.
  - Bayesian Online Change-Point Detection (BOCPD, Adams & MacKay 2007) using
    exact log-space Normal-Inverse-Gamma Student-t predictive updates capped at
    ``R_max = 200``.
  - Generic 4-state behavioral HMM (``idle -> staging -> trigger -> extraction``)
    trained ONLY from observed normal behavior and validated/adjudicated
    episodes (ZERO hardcoded attack signatures or protocol names), computing
    normalized log-likelihood ratio ``hmm_llr`` via exact log-space Forward.
  - Goh-Barabasi inter-arrival burstiness index ``B = (sigma - mu) / (sigma + mu)``
    from ``observation.sequence_timestamps``.
  - Replay/clamping-safe anchored updates and SHA-256 pinned serialization.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
from typing import Any, Mapping, Sequence

from intelligence.contracts import (
    SignalObservation,
    SubsystemVerdict,
    sha256_canonical,
    validate_non_negative_float,
    validate_unit_float,
)

TEMPORAL_VERSION = "0.5.0"
TEMPORAL_STATE_SCHEMA = "temporal-intelligence-state/1"

# Generic behavioral phase labels (protocol- and attack-family-agnostic).
TEMPORAL_STATES: tuple[str, ...] = ("idle", "staging", "trigger", "extraction")
_NUM_STATES = len(TEMPORAL_STATES)
_LOG_NEG_INF = -1e300
_EPS = 1e-9
_UNSEEN_TOKEN = "<UNK>"
_MAX_SAFE_DX = 1e150


# ---------------------------------------------------------------------------
# Pure-Python numerical helpers
# ---------------------------------------------------------------------------

def _clamp01(x: float) -> float:
    if not math.isfinite(x):
        return 0.0
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    return x


def _require_finite(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite int/float (not bool), got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return num


def _sigmoid(x: float) -> float:
    if x >= 40.0:
        return 1.0
    if x <= -40.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def _logsumexp(values: Sequence[float]) -> float:
    if not values:
        return _LOG_NEG_INF
    m = max(values)
    if m <= _LOG_NEG_INF * 0.5:
        return _LOG_NEG_INF
    total = sum(math.exp(v - m) for v in values)
    if total <= 0.0:
        return _LOG_NEG_INF
    return m + math.log(total)


def _student_t_logpdf(x: float, mu: float, scale: float, df: float) -> float:
    """Exact overflow-safe log PDF of Student-t(df, loc=mu, scale=scale)."""
    x_f = _require_finite(x, "x")
    mu_f = _require_finite(mu, "mu")
    s = max(_require_finite(scale, "scale"), 1e-6)
    v = max(_require_finite(df, "df"), 1e-3)
    z = (x_f - mu_f) / s
    if not math.isfinite(z) or abs(z) > _MAX_SAFE_DX:
        # Asymptotic log1p(z^2 / v) ~= 2 * log(|z|) - log(v) when |z| is huge.
        abs_z = max(abs(x_f - mu_f), 1.0)
        log_term = 2.0 * (math.log(abs_z) - math.log(s)) - math.log(v)
    else:
        log_term = math.log1p((z * z) / v)
    return (
        math.lgamma(0.5 * (v + 1.0))
        - math.lgamma(0.5 * v)
        - 0.5 * math.log(v * math.pi)
        - math.log(s)
        - 0.5 * (v + 1.0) * log_term
    )


def compute_burstiness(timestamps: Sequence[int]) -> tuple[float, bool, float, float]:
    """Compute Goh-Barabasi burstiness ``B = (sigma - mu) / (sigma + mu)``.

    Returns ``(burstiness, out_of_order, mean_dt, std_dt)``.
    """
    if len(timestamps) < 2:
        return 0.0, False, 0.0, 0.0
    out_of_order = any(timestamps[i] < timestamps[i - 1] for i in range(1, len(timestamps)))
    ordered = sorted(timestamps) if out_of_order else list(timestamps)
    deltas = [float(ordered[i] - ordered[i - 1]) for i in range(1, len(ordered))]
    n = len(deltas)
    mean_dt = sum(deltas) / float(n)
    if n < 2:
        return 0.0, out_of_order, mean_dt, 0.0
    var_dt = sum((d - mean_dt) ** 2 for d in deltas) / float(n - 1)
    std_dt = math.sqrt(max(0.0, var_dt))
    denom = std_dt + mean_dt
    if denom <= _EPS:
        return 0.0, out_of_order, mean_dt, std_dt
    b = max(-1.0, min(1.0, (std_dt - mean_dt) / denom))
    return b, out_of_order, mean_dt, std_dt


# ---------------------------------------------------------------------------
# Lightweight online Welford scalar tracker
# ---------------------------------------------------------------------------

@dataclass
class _ScalarStats:
    count: float = 0.0
    mean: float = 0.0
    m2: float = 0.0

    def update(self, value: float, *, weight: float = 1.0, cap: float | None = None) -> None:
        val_f = _require_finite(value, "scalar_value")
        w = max(0.0, _require_finite(weight, "scalar_weight"))
        if w == 0.0:
            return
        eff = self.count + w
        if cap is not None and eff > cap:
            scale = cap / eff
            self.count *= scale
            self.m2 *= scale
            eff = self.count + w
        delta = val_f - self.mean
        new_mean = self.mean + (w / eff) * delta
        if not math.isfinite(new_mean):
            new_mean = math.copysign(1e150, val_f)
        delta2 = val_f - new_mean
        self.mean = new_mean
        if not math.isfinite(delta) or not math.isfinite(delta2) or abs(delta) > _MAX_SAFE_DX or abs(delta2) > _MAX_SAFE_DX:
            self.m2 = 1e300
        else:
            inc = w * delta * delta2
            new_m2 = self.m2 + inc
            self.m2 = 1e300 if (not math.isfinite(new_m2) or new_m2 > 1e300) else max(0.0, new_m2)
        self.count = eff

    @property
    def variance(self) -> float:
        if self.count <= 1.0:
            return 0.0
        return max(0.0, self.m2 / max(self.count - 1.0, 1.0))

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    def z_score(self, value: float, *, min_std: float = 0.25) -> float:
        if self.count < 2.0:
            return 0.0
        return (value - self.mean) / max(self.std, min_std)

    def to_dict(self) -> dict[str, float]:
        return {
            "count": round(self.count, 8),
            "mean": round(self.mean, 8),
            "m2": round(self.m2, 8),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_ScalarStats":
        return cls(
            count=float(data.get("count", 0.0)),
            mean=float(data.get("mean", 0.0)),
            m2=float(data.get("m2", 0.0)),
        )


# ---------------------------------------------------------------------------
# Variable-order Markov / PPM sequence model (orders 0..max_order)
# ---------------------------------------------------------------------------

@dataclass
class _PPMModel:
    """Variable-order Markov / PPM with recursive Dirichlet backoff."""

    max_order: int = 3
    backoff_alpha: float = 1.0
    max_total_per_ctx: float = 500.0
    # context_key -> {token: count}
    tables: dict[str, dict[str, float]] = field(default_factory=dict)
    vocab: list[str] = field(default_factory=list)
    _vocab_set: set[str] = field(default_factory=set, repr=False)
    episode_count: float = 0.0

    def __post_init__(self) -> None:
        self._vocab_set = set(self.vocab)

    @staticmethod
    def _ctx_key(ctx: Sequence[str]) -> str:
        return json.dumps([str(t) for t in ctx], separators=(",", ":"), ensure_ascii=True)

    def _add_count(self, ctx_key: str, token: str, weight: float) -> None:
        cmap = self.tables.setdefault(ctx_key, {})
        cmap[token] = cmap.get(token, 0.0) + weight
        total = sum(cmap.values())
        if total > self.max_total_per_ctx:
            scale = self.max_total_per_ctx / total
            for k in list(cmap):
                cmap[k] *= scale

    def update_sequence(self, tokens: Sequence[str], *, weight: float = 1.0) -> None:
        if not tokens or weight <= 0.0:
            return
        for tok in tokens:
            t = str(tok)
            if t not in self._vocab_set:
                self._vocab_set.add(t)
                self.vocab.append(t)
        for i, tok in enumerate(tokens):
            t = str(tok)
            for order in range(0, min(self.max_order, i) + 1):
                ctx = tokens[i - order : i]
                self._add_count(self._ctx_key(ctx), t, weight)
        self.episode_count += weight

    def prob_token(self, token: str, context: Sequence[str]) -> float:
        """Recursive Dirichlet-smoothed backoff probability P(token | context)."""
        v_size = max(1, len(self._vocab_set))
        p = 1.0 / float(v_size + 1)
        tok = str(token)
        alpha = max(1e-3, self.backoff_alpha)
        max_k = min(self.max_order, len(context))
        for order in range(0, max_k + 1):
            ctx = context[len(context) - order :] if order > 0 else ()
            cmap = self.tables.get(self._ctx_key(ctx))
            if not cmap:
                continue
            total = sum(cmap.values())
            if total <= 0.0:
                continue
            c = cmap.get(tok, 0.0)
            p = (c + alpha * p) / (total + alpha)
        return max(1e-12, min(1.0, p))

    def score_sequence(self, tokens: Sequence[str]) -> list[float]:
        """Return causal per-token surprisal in bits ``[-log2 P(t_i | ctx)]``."""
        if not tokens:
            return []
        out: list[float] = []
        for i, tok in enumerate(tokens):
            ctx = tokens[max(0, i - self.max_order) : i]
            p = self.prob_token(tok, ctx)
            out.append(-math.log2(p))
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_order": self.max_order,
            "backoff_alpha": self.backoff_alpha,
            "max_total_per_ctx": self.max_total_per_ctx,
            "vocab": sorted(self._vocab_set),
            "episode_count": round(self.episode_count, 8),
            "tables": {
                ck: {tk: round(tv, 8) for tk, tv in sorted(cmap.items())}
                for ck, cmap in sorted(self.tables.items())
            },
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_PPMModel":
        return cls(
            max_order=int(data.get("max_order", 3)),
            backoff_alpha=float(data.get("backoff_alpha", 1.0)),
            max_total_per_ctx=float(data.get("max_total_per_ctx", 500.0)),
            vocab=[str(v) for v in (data.get("vocab") or ())],
            episode_count=float(data.get("episode_count", 0.0)),
            tables={
                str(ck): {str(tk): float(tv) for tk, tv in (cmap or {}).items()}
                for ck, cmap in (data.get("tables") or {}).items()
            },
        )


# ---------------------------------------------------------------------------
# Two-sided Page-Hinkley / CUSUM detector
# ---------------------------------------------------------------------------

@dataclass
class _CUSUMState:
    pos: float = 0.0
    neg: float = 0.0
    stats: _ScalarStats = field(default_factory=_ScalarStats)
    slack_sigma: float = 0.5
    threshold_sigma: float = 4.0
    min_baseline_count: int = 5
    one_sided_positive: bool = False

    def copy(self) -> "_CUSUMState":
        return _CUSUMState(
            pos=self.pos,
            neg=self.neg,
            stats=_ScalarStats(self.stats.count, self.stats.mean, self.stats.m2),
            slack_sigma=self.slack_sigma,
            threshold_sigma=self.threshold_sigma,
            min_baseline_count=self.min_baseline_count,
            one_sided_positive=self.one_sided_positive,
        )

    def evaluate(self, value: float) -> dict[str, Any]:
        """Compute updated CUSUM metrics without mutating ``self``."""
        if self.stats.count < self.min_baseline_count:
            return {
                "pos": round(self.pos, 6),
                "neg": round(self.neg, 6),
                "stat": round(self.pos if self.one_sided_positive else max(self.pos, self.neg), 6),
                "threshold": self.threshold_sigma,
                "score": 0.0,
                "alarm": False,
            }
        scale = max(self.stats.std, 0.25)
        z = (value - self.stats.mean) / scale
        new_pos = max(0.0, self.pos + (z - self.slack_sigma))
        new_neg = 0.0 if self.one_sided_positive else max(0.0, self.neg + (-z - self.slack_sigma))
        stat = new_pos if self.one_sided_positive else max(new_pos, new_neg)
        alarm = stat > self.threshold_sigma
        score = _clamp01(stat / max(self.threshold_sigma * 1.5, _EPS))
        return {
            "pos": round(new_pos, 6),
            "neg": round(new_neg, 6),
            "stat": round(stat, 6),
            "threshold": self.threshold_sigma,
            "score": round(score, 6),
            "alarm": alarm,
        }

    def update(self, value: float, *, weight: float = 1.0, cap: float | None = 500.0) -> dict[str, Any]:
        res = self.evaluate(value)
        if self.stats.count >= self.min_baseline_count:
            self.pos = float(res["pos"])
            self.neg = float(res["neg"])
        # Slowly adapt baseline mean/var with capped weight so shifts aren't masked immediately.
        self.stats.update(value, weight=weight, cap=cap)
        return res

    def to_dict(self) -> dict[str, Any]:
        return {
            "pos": round(self.pos, 8),
            "neg": round(self.neg, 8),
            "stats": self.stats.to_dict(),
            "slack_sigma": self.slack_sigma,
            "threshold_sigma": self.threshold_sigma,
            "min_baseline_count": self.min_baseline_count,
            "one_sided_positive": bool(self.one_sided_positive),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_CUSUMState":
        return cls(
            pos=float(data.get("pos", 0.0)),
            neg=float(data.get("neg", 0.0)),
            stats=_ScalarStats.from_dict(data.get("stats") or {}),
            slack_sigma=float(data.get("slack_sigma", 0.5)),
            threshold_sigma=float(data.get("threshold_sigma", 4.0)),
            min_baseline_count=int(data.get("min_baseline_count", 5)),
            one_sided_positive=bool(data.get("one_sided_positive", False)),
        )


# ---------------------------------------------------------------------------
# Bayesian Online Change-Point Detection (Adams & MacKay 2007)
# ---------------------------------------------------------------------------

@dataclass
class _BOCPDState:
    """Exact log-space NIG conjugate BOCPD capped at ``r_max``."""

    r_max: int = 200
    hazard: float = 0.02  # 1 / 50 expected run length
    mu0: float = 0.0
    kappa0: float = 1.0
    alpha0: float = 1.0
    beta0: float = 1.0

    # Parallel lists indexed by run length r = 0..len-1
    log_r: list[float] = field(default_factory=lambda: [0.0])
    mu_params: list[float] = field(default_factory=lambda: [0.0])
    kappa_params: list[float] = field(default_factory=lambda: [1.0])
    alpha_params: list[float] = field(default_factory=lambda: [1.0])
    beta_params: list[float] = field(default_factory=lambda: [1.0])
    steps: int = 0

    def __post_init__(self) -> None:
        if not self.log_r:
            self.log_r = [0.0]
            self.mu_params = [self.mu0]
            self.kappa_params = [self.kappa0]
            self.alpha_params = [self.alpha0]
            self.beta_params = [self.beta0]

    def _step_core(self, x: float) -> tuple[
        list[float], list[float], list[float], list[float], list[float], dict[str, Any]
    ]:
        x_f = _require_finite(x, "bocpd_x")
        h = max(1e-6, min(1.0 - 1e-6, self.hazard))
        log_h = math.log(h)
        log_1mh = math.log(1.0 - h)

        k_len = len(self.log_r)
        prev_map_rl = max(range(k_len), key=lambda r: self.log_r[r])

        # Compute Student-t log predictive probability for every active run length r
        log_preds: list[float] = []
        for r in range(k_len):
            kr = self.kappa_params[r]
            ar = self.alpha_params[r]
            br = self.beta_params[r]
            scale = math.sqrt(max(1e-9, br * (kr + 1.0) / max(ar * kr, 1e-9)))
            df = 2.0 * ar
            log_preds.append(_student_t_logpdf(x_f, self.mu_params[r], scale, df))

        # Growth probabilities: r+1
        new_log_growth = [
            self.log_r[r] + log_preds[r] + log_1mh for r in range(k_len)
        ]
        # Change-point probability: r=0
        new_log_cp = _logsumexp(
            [self.log_r[r] + log_preds[r] + log_h for r in range(k_len)]
        )

        raw_log_r = [new_log_cp, *new_log_growth]
        # Truncate to r_max + 1 entries while preserving normalization
        if len(raw_log_r) > self.r_max + 1:
            raw_log_r = raw_log_r[: self.r_max + 1]
        log_z = _logsumexp(raw_log_r)
        norm_log_r = [v - log_z for v in raw_log_r]

        # Update NIG sufficient statistics (overflow-safe for extreme finite inputs)
        new_mu = [self.mu0]
        new_kappa = [self.kappa0]
        new_alpha = [self.alpha0]
        new_beta = [self.beta0]
        max_grow = min(k_len, self.r_max)
        for r in range(max_grow):
            kr = self.kappa_params[r]
            mr = self.mu_params[r]
            ar = self.alpha_params[r]
            br = self.beta_params[r]
            k_next = kr + 1.0
            m_next = (kr * mr + x_f) / k_next
            if not math.isfinite(m_next):
                m_next = math.copysign(1e150, x_f)
            a_next = ar + 0.5
            dx = x_f - mr
            if not math.isfinite(dx) or abs(dx) > _MAX_SAFE_DX:
                b_next = 1e300
            else:
                inc = 0.5 * (kr * (dx * dx)) / k_next
                b_next = br + inc
                if not math.isfinite(b_next) or b_next > 1e300:
                    b_next = 1e300
            new_mu.append(m_next)
            new_kappa.append(k_next)
            new_alpha.append(a_next)
            new_beta.append(b_next)

        cp_mass = _clamp01(math.exp(max(-700.0, norm_log_r[0])))
        short_run_mass = _clamp01(
            sum(math.exp(max(-700.0, norm_log_r[r])) for r in range(min(4, len(norm_log_r))))
        )
        new_map_rl = max(range(len(norm_log_r)), key=lambda r: norm_log_r[r])
        rl_drop = max(0, prev_map_rl - new_map_rl)
        # Note: in Adams & MacKay, an abrupt jump spikes r=1 (grown from heavy-tailed prior r=0),
        # causing MAP run length to collapse from >=4 down to <=2 and short_run_mass to spike.
        change_detected = bool(
            self.steps >= 5
            and (
                (prev_map_rl >= 4 and new_map_rl <= 2)
                or (short_run_mass >= 0.45 and prev_map_rl >= 4)
                or cp_mass >= 0.35
            )
        )
        # Smooth [0, 1] change-point score emphasizing unexpected short-run collapse
        if self.steps < 5:
            cp_score = 0.0
        elif change_detected:
            cp_score = max(short_run_mass, 0.70 if rl_drop >= 4 else 0.55)
        else:
            cp_score = _clamp01(short_run_mass)

        info = {
            "bocpd_cp_mass": round(cp_mass, 6),
            "bocpd_short_run_mass": round(short_run_mass, 6),
            "bocpd_map_run_length": int(new_map_rl),
            "bocpd_prev_map_run_length": int(prev_map_rl),
            "bocpd_run_length_drop": int(rl_drop),
            "bocpd_change_detected": change_detected,
            "bocpd_score": round(_clamp01(cp_score), 6),
        }
        return norm_log_r, new_mu, new_kappa, new_alpha, new_beta, info

    def evaluate(self, x: float) -> dict[str, Any]:
        """Peek at BOCPD posterior after observing *x* without mutating state."""
        _, _, _, _, _, info = self._step_core(float(x))
        return info

    def update(self, x: float) -> dict[str, Any]:
        norm_log_r, new_mu, new_kappa, new_alpha, new_beta, info = self._step_core(float(x))
        self.log_r = norm_log_r
        self.mu_params = new_mu
        self.kappa_params = new_kappa
        self.alpha_params = new_alpha
        self.beta_params = new_beta
        self.steps += 1
        return info

    def to_dict(self) -> dict[str, Any]:
        return {
            "r_max": self.r_max,
            "hazard": self.hazard,
            "mu0": self.mu0,
            "kappa0": self.kappa0,
            "alpha0": self.alpha0,
            "beta0": self.beta0,
            "steps": self.steps,
            "log_r": [round(v, 8) for v in self.log_r],
            "mu_params": [round(v, 8) for v in self.mu_params],
            "kappa_params": [round(v, 8) for v in self.kappa_params],
            "alpha_params": [round(v, 8) for v in self.alpha_params],
            "beta_params": [round(v, 8) for v in self.beta_params],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_BOCPDState":
        return cls(
            r_max=int(data.get("r_max", 200)),
            hazard=float(data.get("hazard", 0.02)),
            mu0=float(data.get("mu0", 0.0)),
            kappa0=float(data.get("kappa0", 1.0)),
            alpha0=float(data.get("alpha0", 1.0)),
            beta0=float(data.get("beta0", 1.0)),
            steps=int(data.get("steps", 0)),
            log_r=[float(v) for v in (data.get("log_r") or [0.0])],
            mu_params=[float(v) for v in (data.get("mu_params") or [0.0])],
            kappa_params=[float(v) for v in (data.get("kappa_params") or [1.0])],
            alpha_params=[float(v) for v in (data.get("alpha_params") or [1.0])],
            beta_params=[float(v) for v in (data.get("beta_params") or [1.0])],
        )


# ---------------------------------------------------------------------------
# Generic 4-state Behavioral HMM (idle -> staging -> trigger -> extraction)
# ---------------------------------------------------------------------------

@dataclass
class _FourStateHMM:
    """Learned 4-state discrete HMM with Dirichlet-smoothed parameters."""

    alpha_prior: float = 0.5
    max_total_count: float = 500.0
    init_counts: list[float] = field(default_factory=lambda: [1.0, 0.25, 0.15, 0.1])
    trans_counts: list[list[float]] = field(
        default_factory=lambda: [
            [1.5, 0.6, 0.15, 0.1],
            [0.2, 1.2, 0.7, 0.15],
            [0.15, 0.15, 1.1, 0.8],
            [0.3, 0.1, 0.1, 1.3],
        ]
    )
    emit_counts: list[dict[str, float]] = field(
        default_factory=lambda: [{} for _ in range(_NUM_STATES)]
    )
    vocab: list[str] = field(default_factory=list)
    _vocab_set: set[str] = field(default_factory=set, repr=False)
    episode_count: float = 0.0

    def __post_init__(self) -> None:
        self._vocab_set = set(self.vocab)

    def _log_params(self, shared_vocab_size: int) -> tuple[list[float], list[list[float]], list[dict[str, float]], list[float]]:
        init_sum = sum(self.init_counts) + self.alpha_prior * _NUM_STATES
        log_init = [
            math.log(max(_EPS, (self.init_counts[s] + self.alpha_prior) / init_sum))
            for s in range(_NUM_STATES)
        ]

        log_trans: list[list[float]] = []
        for s in range(_NUM_STATES):
            row_sum = sum(self.trans_counts[s]) + self.alpha_prior * _NUM_STATES
            log_trans.append(
                [
                    math.log(max(_EPS, (self.trans_counts[s][t] + self.alpha_prior) / row_sum))
                    for t in range(_NUM_STATES)
                ]
            )

        v_eff = max(1, shared_vocab_size) + 1  # +1 for <UNK>
        log_emit: list[dict[str, float]] = []
        log_emit_unk: list[float] = []
        for s in range(_NUM_STATES):
            emap = self.emit_counts[s]
            denom = sum(emap.values()) + self.alpha_prior * float(v_eff)
            log_emit.append(
                {tok: math.log(max(_EPS, (cnt + self.alpha_prior) / denom)) for tok, cnt in emap.items()}
            )
            log_emit_unk.append(math.log(max(_EPS, self.alpha_prior / denom)))
        return log_init, log_trans, log_emit, log_emit_unk

    def log_likelihood(self, tokens: Sequence[str], *, shared_vocab_size: int | None = None) -> float:
        """Exact log-space Forward algorithm computing ``log P(tokens | HMM)``."""
        if not tokens:
            return 0.0
        v_size = shared_vocab_size if shared_vocab_size is not None else len(self._vocab_set)
        log_init, log_trans, log_emit, log_emit_unk = self._log_params(v_size)

        alpha = [
            log_init[s] + log_emit[s].get(str(tokens[0]), log_emit_unk[s])
            for s in range(_NUM_STATES)
        ]
        for i in range(1, len(tokens)):
            tok = str(tokens[i])
            next_alpha = [_LOG_NEG_INF] * _NUM_STATES
            for s_to in range(_NUM_STATES):
                emit_lp = log_emit[s_to].get(tok, log_emit_unk[s_to])
                prev_sum = _logsumexp([alpha[s_from] + log_trans[s_from][s_to] for s_from in range(_NUM_STATES)])
                next_alpha[s_to] = prev_sum + emit_lp
            alpha = next_alpha
        return _logsumexp(alpha)

    def _cap_counts(self) -> None:
        init_tot = sum(self.init_counts)
        if init_tot > self.max_total_count:
            sc = self.max_total_count / init_tot
            self.init_counts = [c * sc for c in self.init_counts]
        for s in range(_NUM_STATES):
            t_tot = sum(self.trans_counts[s])
            if t_tot > self.max_total_count:
                sc = self.max_total_count / t_tot
                self.trans_counts[s] = [c * sc for c in self.trans_counts[s]]
            e_tot = sum(self.emit_counts[s].values())
            if e_tot > self.max_total_count:
                sc = self.max_total_count / e_tot
                for tok in list(self.emit_counts[s]):
                    self.emit_counts[s][tok] *= sc

    def update_episode(self, tokens: Sequence[str], *, weight: float = 1.0) -> None:
        """One bounded Baum-Welch (soft EM) update step with positional phase seeding."""
        if not tokens or weight <= 0.0:
            return
        for tok in tokens:
            t = str(tok)
            if t not in self._vocab_set:
                self._vocab_set.add(t)
                self.vocab.append(t)

        t_len = len(tokens)
        if self.episode_count < 1.0:
            # Break initial symmetry purely by relative sequence position (no hardcoded tokens!).
            for i, tok in enumerate(tokens):
                st = min(_NUM_STATES - 1, int((i / float(max(1, t_len))) * _NUM_STATES))
                if i == 0:
                    self.init_counts[st] += weight
                else:
                    prev_st = min(_NUM_STATES - 1, int(((i - 1) / float(max(1, t_len))) * _NUM_STATES))
                    self.trans_counts[prev_st][st] += weight
                s_tok = str(tok)
                self.emit_counts[st][s_tok] = self.emit_counts[st].get(s_tok, 0.0) + weight
            self.episode_count += weight
            self._cap_counts()
            return

        # Standard log-space Forward-Backward E-step
        log_init, log_trans, log_emit, log_emit_unk = self._log_params(len(self._vocab_set))
        fwd: list[list[float]] = []
        fwd.append(
            [log_init[s] + log_emit[s].get(str(tokens[0]), log_emit_unk[s]) for s in range(_NUM_STATES)]
        )
        for i in range(1, t_len):
            tok = str(tokens[i])
            cur = [_LOG_NEG_INF] * _NUM_STATES
            for s_to in range(_NUM_STATES):
                emit_lp = log_emit[s_to].get(tok, log_emit_unk[s_to])
                cur[s_to] = _logsumexp([fwd[i - 1][s_from] + log_trans[s_from][s_to] for s_from in range(_NUM_STATES)]) + emit_lp
            fwd.append(cur)
        log_ll = _logsumexp(fwd[-1])

        bwd: list[list[float]] = [[0.0] * _NUM_STATES for _ in range(t_len)]
        for i in range(t_len - 2, -1, -1):
            next_tok = str(tokens[i + 1])
            for s_from in range(_NUM_STATES):
                bwd[i][s_from] = _logsumexp(
                    [
                        log_trans[s_from][s_to]
                        + log_emit[s_to].get(next_tok, log_emit_unk[s_to])
                        + bwd[i + 1][s_to]
                        for s_to in range(_NUM_STATES)
                    ]
                )

        # Soft M-step accumulators scaled by bounded weight
        for s in range(_NUM_STATES):
            gamma0 = math.exp(max(-700.0, fwd[0][s] + bwd[0][s] - log_ll))
            self.init_counts[s] += weight * gamma0

        for i in range(t_len):
            tok = str(tokens[i])
            for s in range(_NUM_STATES):
                gamma = math.exp(max(-700.0, fwd[i][s] + bwd[i][s] - log_ll))
                if gamma > 1e-6:
                    self.emit_counts[s][tok] = self.emit_counts[s].get(tok, 0.0) + weight * gamma
            if i < t_len - 1:
                next_tok = str(tokens[i + 1])
                for s_from in range(_NUM_STATES):
                    for s_to in range(_NUM_STATES):
                        xi = math.exp(
                            max(
                                -700.0,
                                fwd[i][s_from]
                                + log_trans[s_from][s_to]
                                + log_emit[s_to].get(next_tok, log_emit_unk[s_to])
                                + bwd[i + 1][s_to]
                                - log_ll,
                            )
                        )
                        if xi > 1e-6:
                            self.trans_counts[s_from][s_to] += weight * xi

        self.episode_count += weight
        self._cap_counts()

    def to_dict(self) -> dict[str, Any]:
        return {
            "alpha_prior": self.alpha_prior,
            "max_total_count": self.max_total_count,
            "init_counts": [round(x, 8) for x in self.init_counts],
            "trans_counts": [[round(x, 8) for x in row] for row in self.trans_counts],
            "emit_counts": [
                {k: round(v, 8) for k, v in sorted(emap.items())}
                for emap in self.emit_counts
            ],
            "vocab": sorted(self._vocab_set),
            "episode_count": round(self.episode_count, 8),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_FourStateHMM":
        return cls(
            alpha_prior=float(data.get("alpha_prior", 0.5)),
            max_total_count=float(data.get("max_total_count", 500.0)),
            init_counts=[float(x) for x in (data.get("init_counts") or [1.0, 0.25, 0.15, 0.1])],
            trans_counts=[
                [float(x) for x in row]
                for row in (data.get("trans_counts") or [[1.0] * _NUM_STATES for _ in range(_NUM_STATES)])
            ],
            emit_counts=[
                {str(k): float(v) for k, v in (emap or {}).items()}
                for emap in (data.get("emit_counts") or [{} for _ in range(_NUM_STATES)])
            ],
            vocab=[str(v) for v in (data.get("vocab") or ())],
            episode_count=float(data.get("episode_count", 0.0)),
        )


# ---------------------------------------------------------------------------
# Per-cohort temporal state container
# ---------------------------------------------------------------------------

@dataclass
class _CohortTemporalState:
    ppm: _PPMModel = field(default_factory=_PPMModel)
    mean_surprisal_stats: _ScalarStats = field(default_factory=_ScalarStats)
    max_surprisal_stats: _ScalarStats = field(default_factory=_ScalarStats)
    burstiness_stats: _ScalarStats = field(default_factory=_ScalarStats)
    cusum_surprisal: _CUSUMState = field(default_factory=_CUSUMState)
    cusum_scalar: _CUSUMState = field(default_factory=_CUSUMState)
    bocpd_surprisal: _BOCPDState = field(default_factory=_BOCPDState)
    bocpd_scalar: _BOCPDState = field(default_factory=_BOCPDState)
    normal_hmm: _FourStateHMM = field(default_factory=_FourStateHMM)
    anomalous_hmm: _FourStateHMM = field(default_factory=_FourStateHMM)
    normal_episode_count: float = 0.0
    anomalous_episode_count: float = 0.0
    last_updated_ts: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ppm": self.ppm.to_dict(),
            "mean_surprisal_stats": self.mean_surprisal_stats.to_dict(),
            "max_surprisal_stats": self.max_surprisal_stats.to_dict(),
            "burstiness_stats": self.burstiness_stats.to_dict(),
            "cusum_surprisal": self.cusum_surprisal.to_dict(),
            "cusum_scalar": self.cusum_scalar.to_dict(),
            "bocpd_surprisal": self.bocpd_surprisal.to_dict(),
            "bocpd_scalar": self.bocpd_scalar.to_dict(),
            "normal_hmm": self.normal_hmm.to_dict(),
            "anomalous_hmm": self.anomalous_hmm.to_dict(),
            "normal_episode_count": round(self.normal_episode_count, 8),
            "anomalous_episode_count": round(self.anomalous_episode_count, 8),
            "last_updated_ts": self.last_updated_ts,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_CohortTemporalState":
        return cls(
            ppm=_PPMModel.from_dict(data.get("ppm") or {}),
            mean_surprisal_stats=_ScalarStats.from_dict(data.get("mean_surprisal_stats") or {}),
            max_surprisal_stats=_ScalarStats.from_dict(data.get("max_surprisal_stats") or {}),
            burstiness_stats=_ScalarStats.from_dict(data.get("burstiness_stats") or {}),
            cusum_surprisal=_CUSUMState.from_dict(data.get("cusum_surprisal") or {}),
            cusum_scalar=_CUSUMState.from_dict(data.get("cusum_scalar") or {}),
            bocpd_surprisal=_BOCPDState.from_dict(data.get("bocpd_surprisal") or {}),
            bocpd_scalar=_BOCPDState.from_dict(data.get("bocpd_scalar") or {}),
            normal_hmm=_FourStateHMM.from_dict(data.get("normal_hmm") or {}),
            anomalous_hmm=_FourStateHMM.from_dict(data.get("anomalous_hmm") or {}),
            normal_episode_count=float(data.get("normal_episode_count", 0.0)),
            anomalous_episode_count=float(data.get("anomalous_episode_count", 0.0)),
            last_updated_ts=int(data["last_updated_ts"]) if data.get("last_updated_ts") is not None else None,
        )


# ---------------------------------------------------------------------------
# TemporalIntelligence subsystem
# ---------------------------------------------------------------------------

class TemporalIntelligence:
    """Sequence surprise, change-point detection, HMM & burstiness subsystem."""

    modality = "temporal"
    version = TEMPORAL_VERSION

    def __init__(
        self,
        *,
        max_order: int = 3,
        backoff_alpha: float = 1.0,
        bocpd_r_max: int = 200,
        bocpd_hazard: float = 0.02,
        cusum_slack_sigma: float = 0.5,
        cusum_threshold_sigma: float = 4.0,
        min_episodes: int = 4,
        epistemic_n0: float = 15.0,
        max_weight: float = 1.0,
        anchor_count_cap: float = 500.0,
        primary_scalar_key: str | None = None,
    ) -> None:
        self.max_order = max(1, min(5, int(max_order)))
        self.backoff_alpha = max(1e-3, float(backoff_alpha))
        self.bocpd_r_max = max(10, min(500, int(bocpd_r_max)))
        self.bocpd_hazard = max(1e-4, min(0.5, float(bocpd_hazard)))
        self.cusum_slack_sigma = max(0.05, float(cusum_slack_sigma))
        self.cusum_threshold_sigma = max(1.0, float(cusum_threshold_sigma))
        self.min_episodes = max(2, int(min_episodes))
        self.epistemic_n0 = max(1.0, float(epistemic_n0))
        self.max_weight = max(1e-3, float(max_weight))
        self.anchor_count_cap = max(20.0, float(anchor_count_cap))
        self.primary_scalar_key = primary_scalar_key

        self._cohorts: dict[str, _CohortTemporalState] = {"__global__": self._new_state()}

    def _new_state(self) -> _CohortTemporalState:
        return _CohortTemporalState(
            ppm=_PPMModel(
                max_order=self.max_order,
                backoff_alpha=self.backoff_alpha,
                max_total_per_ctx=self.anchor_count_cap,
            ),
            cusum_surprisal=_CUSUMState(
                slack_sigma=self.cusum_slack_sigma,
                threshold_sigma=self.cusum_threshold_sigma,
                min_baseline_count=max(2, self.min_episodes),
                one_sided_positive=True,
            ),
            cusum_scalar=_CUSUMState(
                slack_sigma=self.cusum_slack_sigma,
                threshold_sigma=self.cusum_threshold_sigma,
                min_baseline_count=max(2, self.min_episodes),
            ),
            bocpd_surprisal=_BOCPDState(
                r_max=self.bocpd_r_max,
                hazard=self.bocpd_hazard,
            ),
            bocpd_scalar=_BOCPDState(
                r_max=self.bocpd_r_max,
                hazard=self.bocpd_hazard,
            ),
            normal_hmm=_FourStateHMM(max_total_count=self.anchor_count_cap),
            anomalous_hmm=_FourStateHMM(max_total_count=self.anchor_count_cap),
        )

    def _get_or_create_cohort(self, cohort_id: str) -> _CohortTemporalState:
        key = cohort_id or "default"
        if key not in self._cohorts:
            self._cohorts[key] = self._new_state()
        return self._cohorts[key]

    def _select_state(self, cohort_id: str) -> tuple[_CohortTemporalState, str]:
        cohort = self._cohorts.get(cohort_id)
        if cohort is not None and (
            cohort.normal_episode_count >= self.min_episodes
            or cohort.bocpd_scalar.steps >= self.min_episodes
        ):
            return cohort, f"cohort:{cohort_id}"
        glob = self._cohorts["__global__"]
        if glob.normal_episode_count >= self.min_episodes or glob.bocpd_scalar.steps >= self.min_episodes:
            return glob, "global_fallback"
        return (cohort if cohort is not None else glob), "insufficient_baseline"

    def _extract_scalar_summary(self, obs: SignalObservation) -> float | None:
        if not obs.numeric_features:
            return None
        if self.primary_scalar_key and self.primary_scalar_key in obs.numeric_features:
            val = float(obs.numeric_features[self.primary_scalar_key])
            return val if math.isfinite(val) else None
        # Deterministic overflow-safe RMS magnitude proxy across sorted finite numeric keys
        vals = [
            float(obs.numeric_features[k])
            for k in sorted(obs.numeric_features)
            if isinstance(obs.numeric_features[k], (int, float))
            and not isinstance(obs.numeric_features[k], bool)
            and math.isfinite(float(obs.numeric_features[k]))
        ]
        if not vals:
            return None
        scale = max(abs(v) for v in vals)
        if scale == 0.0:
            return 0.0
        scaled_rms = math.sqrt(sum((v / scale) ** 2 for v in vals) / float(len(vals)))
        out = scale * scaled_rms
        return out if math.isfinite(out) else None

    def _update_state_normal(
        self,
        state: _CohortTemporalState,
        obs: SignalObservation,
        *,
        weight: float,
    ) -> None:
        ts = obs.event_time if obs.event_time is not None else obs.observation_time
        if obs.sequence_tokens:
            # Score against current model BEFORE updating so surprisal baseline isn't artificially zero.
            step_surp = state.ppm.score_sequence(obs.sequence_tokens)
            mean_s = sum(step_surp) / float(len(step_surp))
            max_s = max(step_surp)
            if state.ppm.episode_count >= 1.0:
                state.mean_surprisal_stats.update(mean_s, weight=weight, cap=self.anchor_count_cap)
                state.max_surprisal_stats.update(max_s, weight=weight, cap=self.anchor_count_cap)
                state.cusum_surprisal.update(mean_s, weight=weight, cap=self.anchor_count_cap)
                state.bocpd_surprisal.update(mean_s)
            state.ppm.update_sequence(obs.sequence_tokens, weight=weight)
            state.normal_hmm.update_episode(obs.sequence_tokens, weight=weight)
            state.normal_episode_count += weight

        if len(obs.sequence_timestamps) >= 2:
            b, _, _, _ = compute_burstiness(obs.sequence_timestamps)
            state.burstiness_stats.update(b, weight=weight, cap=self.anchor_count_cap)

        scalar = self._extract_scalar_summary(obs)
        if scalar is not None:
            state.cusum_scalar.update(scalar, weight=weight, cap=self.anchor_count_cap)
            state.bocpd_scalar.update(scalar)

        state.last_updated_ts = int(ts)

    def update_normal(self, observation: SignalObservation, *, weight: float = 1.0) -> None:
        """Online update from a validated/normal temporal observation."""
        w = max(0.0, min(self.max_weight, validate_non_negative_float(weight, "weight")))
        if w == 0.0:
            return
        self._update_state_normal(self._cohorts["__global__"], observation, weight=w)
        cohort = self._get_or_create_cohort(observation.cohort_id)
        self._update_state_normal(cohort, observation, weight=w)

    def update_validated_episode(
        self,
        observation: SignalObservation,
        is_anomalous: bool,
        *,
        weight: float = 1.0,
    ) -> None:
        """Update from a human-adjudicated/validated episode (normal or anomalous)."""
        w = max(0.0, min(self.max_weight, validate_non_negative_float(weight, "weight")))
        if w == 0.0:
            return
        if not is_anomalous:
            self.update_normal(observation, weight=w)
            return

        # Anomalous episodes train ONLY anomalous_hmm (never pollute normal PPM/CUSUM/BOCPD!).
        for state in (self._cohorts["__global__"], self._get_or_create_cohort(observation.cohort_id)):
            if observation.sequence_tokens:
                state.anomalous_hmm.update_episode(observation.sequence_tokens, weight=w)
                state.anomalous_episode_count += w
            ts = observation.event_time if observation.event_time is not None else observation.observation_time
            state.last_updated_ts = int(ts)

    def observe_stream_point(
        self,
        value: float,
        *,
        cohort_id: str = "default",
    ) -> dict[str, Any]:
        """Update streaming CUSUM + BOCPD on a scalar value and return diagnostics."""
        v = _require_finite(value, "value")
        res_global: dict[str, Any] = {}
        for key, state in (("__global__", self._cohorts["__global__"]), (cohort_id or "default", self._get_or_create_cohort(cohort_id))):
            cusum_info = state.cusum_scalar.update(v, weight=1.0, cap=self.anchor_count_cap)
            bocpd_info = state.bocpd_scalar.update(v)
            if key != "__global__":
                res_global = {"cusum": cusum_info, "bocpd": bocpd_info}
        return res_global

    def assess(self, observation: SignalObservation, *, as_of_ts: int) -> SubsystemVerdict:
        """Evaluate *observation* causally without mutating temporal model state."""
        prov = {
            "backend_name": "temporal_ppm_cusum_bocpd_hmm",
            "backend_mode": "stdlib_variable_order_markov_bocpd_4state_hmm",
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

        has_seq = bool(observation.sequence_tokens)
        has_ts = len(observation.sequence_timestamps) >= 2
        scalar_val = self._extract_scalar_summary(observation)
        has_scalar = scalar_val is not None

        state, scope_used = self._select_state(observation.cohort_id)
        ready_seq = has_seq and state.ppm.episode_count >= self.min_episodes
        ready_scalar = has_scalar and state.bocpd_scalar.steps >= self.min_episodes

        if not (has_seq or has_ts or has_scalar) or (not ready_seq and not ready_scalar):
            return SubsystemVerdict(
                modality=self.modality,
                risk_score=0.0,
                confidence=0.1,
                epistemic_uncertainty=0.9,
                aleatoric_uncertainty=0.5,
                label="abstain",
                evidence_refs=observation.envelope_ids,
                reasons=("insufficient_temporal_baseline_or_sequence",),
                metrics={
                    "baseline_scope": scope_used,
                    "normal_episode_count": round(state.normal_episode_count, 4),
                    "scalar_steps": int(state.bocpd_scalar.steps),
                    "min_episodes": self.min_episodes,
                },
                backend_provenance=prov,
                version=self.version,
            )

        reasons: list[str] = []
        tags: list[str] = []
        component_scores: list[tuple[float, float]] = []  # (weight, score)

        mean_surprisal = 0.0
        max_surprisal = 0.0
        surprisal_z = 0.0
        max_surprisal_z = 0.0
        surprisal_score = 0.0
        hmm_llr_norm = 0.0
        hmm_trained = False
        hmm_score = 0.0
        intra_cusum_alarm = False
        intra_cusum_score = 0.0

        cusum_info: dict[str, Any] = {"score": 0.0, "alarm": False, "stat": 0.0}
        bocpd_info: dict[str, Any] = {
            "bocpd_cp_mass": 0.0,
            "bocpd_short_run_mass": 0.0,
            "bocpd_map_run_length": 0,
            "bocpd_change_detected": False,
            "bocpd_score": 0.0,
        }

        if ready_seq:
            step_surp = state.ppm.score_sequence(observation.sequence_tokens)
            mean_surprisal = sum(step_surp) / float(len(step_surp))
            max_surprisal = max(step_surp)

            surprisal_z = state.mean_surprisal_stats.z_score(mean_surprisal, min_std=0.35)
            max_surprisal_z = state.max_surprisal_stats.z_score(max_surprisal, min_std=0.5)
            # Combine absolute surprisal relative to baseline + single-step spike
            combined_z = max(surprisal_z, 0.7 * max_surprisal_z)
            surprisal_score = _clamp01(_sigmoid((combined_z - 2.2) * 1.1))
            if state.mean_surprisal_stats.count >= 2.0 and mean_surprisal > state.mean_surprisal_stats.mean + 1.2:
                surprisal_score = max(surprisal_score, _clamp01((mean_surprisal - state.mean_surprisal_stats.mean) / 4.0))
            component_scores.append((0.40, surprisal_score))

            if surprisal_score >= 0.55:
                reasons.append(
                    f"Elevated PPM sequence surprisal (mean={mean_surprisal:.2f} bits, "
                    f"max={max_surprisal:.2f} bits, z={surprisal_z:.2f})."
                )
                tags.append("sequence_transition_surprise")

            # Change-point evaluation on sequence mean surprisal
            cusum_info = state.cusum_surprisal.evaluate(mean_surprisal)
            bocpd_info = state.bocpd_surprisal.evaluate(mean_surprisal)

            # Intra-sequence CUSUM catches abrupt transitions inside a single long trace.
            # Evaluate on step_surp[1:] so unconditioned start-of-sequence entropy log2(|V|)
            # does not trigger false alarms on identical normal traces.
            if len(step_surp) >= 4 and state.mean_surprisal_stats.count >= 2.0:
                seq_cusum = _CUSUMState(
                    stats=_ScalarStats(
                        max(float(self.min_episodes), state.mean_surprisal_stats.count),
                        state.mean_surprisal_stats.mean,
                        max(state.mean_surprisal_stats.m2, state.max_surprisal_stats.m2),
                    ),
                    slack_sigma=self.cusum_slack_sigma,
                    threshold_sigma=self.cusum_threshold_sigma,
                    min_baseline_count=2,
                    one_sided_positive=True,
                )
                peak_sc = 0.0
                for s_val in step_surp[1:]:
                    ir = seq_cusum.update(s_val)
                    peak_sc = max(peak_sc, float(ir["score"]))
                    if ir["alarm"]:
                        intra_cusum_alarm = True
                intra_cusum_score = peak_sc

            cp_combined = max(float(cusum_info["score"]), float(bocpd_info["bocpd_score"]), intra_cusum_score)
            component_scores.append((0.25, cp_combined))
            if cusum_info["alarm"] or intra_cusum_alarm or bocpd_info["bocpd_change_detected"]:
                reasons.append(
                    f"Temporal change-point signal (CUSUM_alarm={cusum_info['alarm'] or intra_cusum_alarm}, "
                    f"BOCPD_cp={bocpd_info['bocpd_change_detected']}, "
                    f"map_run_len={bocpd_info['bocpd_map_run_length']})."
                )
                tags.append("temporal_change_point")

            # Generic 4-state HMM log-likelihood ratio (only active once anomalous episodes are learned)
            if state.anomalous_episode_count >= 1.0 and state.normal_episode_count >= 1.0:
                hmm_trained = True
                shared_v = len(state.normal_hmm._vocab_set | state.anomalous_hmm._vocab_set)
                ll_anom = state.anomalous_hmm.log_likelihood(observation.sequence_tokens, shared_vocab_size=shared_v)
                ll_norm = state.normal_hmm.log_likelihood(observation.sequence_tokens, shared_vocab_size=shared_v)
                hmm_llr_norm = (ll_anom - ll_norm) / float(len(observation.sequence_tokens))
                hmm_score = _clamp01(_sigmoid(hmm_llr_norm * 2.0))
                component_scores.append((0.25, hmm_score))
                if hmm_llr_norm > 0.35:
                    reasons.append(
                        f"4-state behavioral HMM favors anomalous trajectory (LLR/tok={hmm_llr_norm:.3f})."
                    )
                    tags.append("hmm_multi_step_sequence_anomaly")

        if ready_scalar and scalar_val is not None:
            sc_cusum = state.cusum_scalar.evaluate(scalar_val)
            sc_bocpd = state.bocpd_scalar.evaluate(scalar_val)
            # Merge with stronger signal if both sequence and scalar are present
            if float(sc_cusum["score"]) > float(cusum_info["score"]):
                cusum_info = sc_cusum
            if float(sc_bocpd["bocpd_score"]) > float(bocpd_info["bocpd_score"]):
                bocpd_info = sc_bocpd
            sc_cp_score = max(float(sc_cusum["score"]), float(sc_bocpd["bocpd_score"]))
            component_scores.append((0.35 if not ready_seq else 0.15, sc_cp_score))
            if sc_cusum["alarm"] or sc_bocpd["bocpd_change_detected"]:
                if "temporal_change_point" not in tags:
                    tags.append("temporal_change_point")
                reasons.append(
                    f"Scalar stream change-point (CUSUM={sc_cusum['stat']:.2f}, "
                    f"BOCPD_short_mass={sc_bocpd['bocpd_short_run_mass']:.3f}, "
                    f"map_run_len={sc_bocpd['bocpd_map_run_length']})."
                )

        # Inter-arrival burstiness
        burstiness = 0.0
        burst_z = 0.0
        burst_score = 0.0
        out_of_order = False
        mean_dt = 0.0
        std_dt = 0.0
        if has_ts:
            burstiness, out_of_order, mean_dt, std_dt = compute_burstiness(observation.sequence_timestamps)
            if state.burstiness_stats.count >= 2.0:
                burst_z = state.burstiness_stats.z_score(burstiness, min_std=0.2)
                burst_score = _clamp01(_sigmoid((abs(burst_z) - 2.0) * 1.1))
            if out_of_order:
                burst_score = max(burst_score, 0.70)
                reasons.append("Out-of-order timestamps detected in behavioral sequence.")
                tags.append("out_of_order_timestamps")
            elif burst_score >= 0.55:
                reasons.append(f"Abnormal inter-arrival burstiness (B={burstiness:.3f}, z={burst_z:.2f}).")
                tags.append("temporal_burstiness_anomaly")
            component_scores.append((0.15, burst_score))

        # Weighted combination (plus ensure strong single change-point/surprisal isn't diluted away)
        total_w = sum(w for w, _ in component_scores)
        weighted_risk = sum(w * s for w, s in component_scores) / total_w if total_w > 0.0 else 0.0
        peak_risk = max((s for _, s in component_scores), default=0.0)
        risk_score = _clamp01(max(weighted_risk, 0.78 * peak_risk))

        if risk_score >= 0.85:
            label = "critical"
        elif risk_score >= 0.60:
            label = "anomalous"
        elif risk_score >= 0.35:
            label = "watch"
        else:
            label = "normal"

        if not reasons:
            reasons.append("Temporal sequence and stream dynamics match learned baseline.")

        # Explicit epistemic vs aleatoric uncertainty
        eff_n = max(state.normal_episode_count, float(state.bocpd_scalar.steps))
        sample_ep = 1.0 / (1.0 + eff_n / self.epistemic_n0)
        unseen_tok_ratio = 0.0
        if has_seq:
            unseen_cnt = sum(1 for t in observation.sequence_tokens if str(t) not in state.ppm._vocab_set)
            unseen_tok_ratio = unseen_cnt / float(len(observation.sequence_tokens))
        scope_penalty = 0.15 if scope_used == "global_fallback" else 0.0
        epistemic = _clamp01(sample_ep + 0.35 * unseen_tok_ratio + scope_penalty)

        # Aleatoric: baseline transition entropy / variance normalized
        if ready_seq and state.mean_surprisal_stats.count >= 2.0:
            aleatoric = _clamp01(state.mean_surprisal_stats.mean / 6.0)
        else:
            aleatoric = 0.40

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
                "normal_episode_count": round(state.normal_episode_count, 4),
                "anomalous_episode_count": round(state.anomalous_episode_count, 4),
                "mean_surprisal_bits": round(mean_surprisal, 6),
                "max_surprisal_bits": round(max_surprisal, 6),
                "surprisal_z": round(surprisal_z, 6),
                "max_surprisal_z": round(max_surprisal_z, 6),
                "surprisal_score": round(surprisal_score, 6),
                "cusum_stat": cusum_info["stat"],
                "cusum_score": cusum_info["score"],
                "cusum_alarm": bool(cusum_info["alarm"] or intra_cusum_alarm),
                "intra_cusum_score": round(intra_cusum_score, 6),
                "hmm_trained": hmm_trained,
                "hmm_llr_per_token": round(hmm_llr_norm, 6),
                "hmm_score": round(hmm_score, 6),
                "burstiness": round(burstiness, 6),
                "burstiness_z": round(burst_z, 6),
                "burstiness_score": round(burst_score, 6),
                "mean_dt": round(mean_dt, 6),
                "std_dt": round(std_dt, 6),
                "out_of_order_timestamps": out_of_order,
                "unseen_token_ratio": round(unseen_tok_ratio, 6),
                **bocpd_info,
            },
            backend_provenance=prov,
            version=self.version,
        )

    def to_state_dict(self) -> dict[str, Any]:
        """Serialize complete learned temporal state with SHA-256 content pin."""
        body: dict[str, Any] = {
            "schema_version": TEMPORAL_STATE_SCHEMA,
            "version": self.version,
            "params": {
                "max_order": self.max_order,
                "backoff_alpha": self.backoff_alpha,
                "bocpd_r_max": self.bocpd_r_max,
                "bocpd_hazard": self.bocpd_hazard,
                "cusum_slack_sigma": self.cusum_slack_sigma,
                "cusum_threshold_sigma": self.cusum_threshold_sigma,
                "min_episodes": self.min_episodes,
                "epistemic_n0": self.epistemic_n0,
                "max_weight": self.max_weight,
                "anchor_count_cap": self.anchor_count_cap,
                "primary_scalar_key": self.primary_scalar_key,
            },
            "cohorts": {k: self._cohorts[k].to_dict() for k in sorted(self._cohorts)},
        }
        body["state_sha256"] = sha256_canonical(body)
        return body

    @classmethod
    def from_state_dict(cls, data: Mapping[str, Any]) -> "TemporalIntelligence":
        """Restore ``TemporalIntelligence`` and verify SHA-256 state integrity."""
        if data.get("schema_version") != TEMPORAL_STATE_SCHEMA:
            raise ValueError(f"Unsupported schema_version: {data.get('schema_version')!r}")
        expected_sha = data.get("state_sha256")
        if not isinstance(expected_sha, str) or len(expected_sha.strip()) != 64:
            raise ValueError("Missing or invalid temporal state_sha256 (fail-closed)")
        body = {k: v for k, v in data.items() if k != "state_sha256"}
        actual_sha = sha256_canonical(body)
        if actual_sha != expected_sha.strip():
            raise ValueError(f"Temporal state SHA-256 mismatch: {actual_sha} != {expected_sha}")
        params = dict(data.get("params") or {})
        inst = cls(**params)
        inst._cohorts = {
            str(k): _CohortTemporalState.from_dict(v)
            for k, v in (data.get("cohorts") or {}).items()
        }
        if "__global__" not in inst._cohorts:
            inst._cohorts["__global__"] = inst._new_state()
        return inst
