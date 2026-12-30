"""Dynamic Graph Intelligence subsystem for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).
Conforms to ``IntelligenceSubsystem`` (``modality = "graph"``).

Zero hardcoded anomalous-pattern names or protocol signatures. Detects anomalous
structural evolution strictly using edges active at or before ``as_of_ts``:
  - Node & ego-net drift (in/out/weighted degree, 1-hop & 2-hop density,
    clustering coefficient, sparse power-iteration Personalized PageRank,
    neighbor-type Shannon entropy, Welford z-scores, and JSD drift).
  - Novel motif / topology surprise (canonical typed 2-paths & 3-node triads
    with Dirichlet-smoothed surprisal ``-log((c(m)+alpha)/(N+alpha*|M_eff|))``).
  - Temporal edge-rate burstiness (Gamma-Poisson conjugate predictive
    negative-binomial tail p-value via overflow-safe ``math.lgamma``).
  - Short-hop (``k <= 3``) proximity to validated anomalous nodes strictly
    within ``<= as_of_ts`` edges and validations.
"""

from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timezone
import math
from typing import Any, Mapping, Sequence

from intelligence.contracts import (
    SignalObservation,
    SubsystemVerdict,
    sha256_canonical,
    validate_unit_float,
)

GRAPH_INTEL_VERSION = "0.5.0"


def _parse_ts_opt(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return int(value)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    return None


def _edge_timestamp(edge: Mapping[str, Any]) -> int | None:
    for key in ("timestamp", "observed_at", "valid_from", "event_time"):
        ts = _parse_ts_opt(edge.get(key))
        if ts is not None:
            return ts
    return None


def _is_edge_visible(edge: Mapping[str, Any], as_of_ts: int) -> bool:
    """Fail-closed edge visibility check under strict ``as_of_ts``."""
    has_valid_ts = False
    for key in ("timestamp", "observed_at", "valid_from", "event_time"):
        if key not in edge or edge.get(key) is None:
            continue
        ts = _parse_ts_opt(edge.get(key))
        if ts is None:
            return False  # fail closed on bool/NaN/Inf/unparseable timestamp
        has_valid_ts = True
        if ts > as_of_ts:
            return False
    if not has_valid_ts:
        return False  # fail closed on missing timestamp
    if "valid_to" in edge and edge.get("valid_to") is not None:
        vt = _parse_ts_opt(edge.get("valid_to"))
        if vt is None:
            return False
        if vt <= as_of_ts:
            return False
    return True


def _infer_node_type(
    node_id: str,
    explicit: Any,
    node_type_map: Mapping[str, str],
) -> str:
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().lower()
    mapped = node_type_map.get(node_id)
    if mapped:
        return mapped
    if ":" in node_id:
        prefix = node_id.split(":", 1)[0].strip().lower()
        if prefix:
            return prefix
    if "_" in node_id:
        prefix = node_id.split("_", 1)[0].strip().lower()
        if prefix in {"proto", "addr", "ent", "tx", "pool", "wallet", "bridge", "relay_pool", "acct", "node"}:
            return prefix
    return "entity"


def _normalize_edges(
    observation: SignalObservation,
    *,
    as_of_ts: int,
    knowledge_graph: Any | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Extract canonical strictly ``as_of_ts``-bounded edges and node types."""
    node_types: dict[str, str] = {}
    canonical: list[dict[str, Any]] = []

    if knowledge_graph is not None and hasattr(knowledge_graph, "snapshot_as_of"):
        snap = knowledge_graph.snapshot_as_of(int(as_of_ts))
        for n in getattr(snap, "nodes", ()):
            nid = str(getattr(n, "node_id", ""))
            ntype = str(getattr(n, "node_type", "entity")).strip().lower()
            if nid:
                node_types[nid] = ntype
        for e in getattr(snap, "edges", ()):
            src = str(getattr(e, "source", ""))
            dst = str(getattr(e, "target", ""))
            if not src or not dst:
                continue
            attrs = getattr(e, "attributes", {}) or {}
            weight = attrs.get("weight", 1.0)
            if isinstance(weight, bool) or not isinstance(weight, (int, float)) or not math.isfinite(float(weight)):
                weight = 1.0
            ts = _parse_ts_opt(getattr(e, "observed_at", None))
            if ts is None or ts > as_of_ts:
                continue
            vt_raw = getattr(e, "valid_to", None)
            vt = _parse_ts_opt(vt_raw) if vt_raw is not None else None
            if vt_raw is not None and vt is None:
                continue
            if vt is not None and vt <= as_of_ts:
                continue
            canonical.append(
                {
                    "source": src,
                    "target": dst,
                    "edge_type": str(getattr(e, "edge_type", "link")).strip().lower(),
                    "src_type": _infer_node_type(src, None, node_types),
                    "dst_type": _infer_node_type(dst, None, node_types),
                    "timestamp": ts,
                    "valid_to": vt,
                    "weight": max(0.0, float(weight)),
                }
            )

    for raw in observation.graph_edges:
        if not isinstance(raw, Mapping):
            continue
        if not _is_edge_visible(raw, as_of_ts):
            continue
        src = str(raw.get("source") or raw.get("src") or "").strip()
        dst = str(raw.get("target") or raw.get("dst") or "").strip()
        if not src or not dst:
            continue
        ts = _edge_timestamp(raw)
        if ts is None or ts > as_of_ts:
            # Never fabricate/rewrite missing or invalid edge timestamps!
            continue
        vt_raw = raw.get("valid_to")
        vt = _parse_ts_opt(vt_raw) if vt_raw is not None else None
        if vt_raw is not None and (vt is None or vt <= as_of_ts):
            continue
        raw_w = raw.get("weight", 1.0)
        if isinstance(raw_w, bool) or not isinstance(raw_w, (int, float)) or not math.isfinite(float(raw_w)):
            w = 1.0
        else:
            w = max(0.0, float(raw_w))
        src_t = _infer_node_type(src, raw.get("src_type") or raw.get("source_type"), node_types)
        dst_t = _infer_node_type(dst, raw.get("dst_type") or raw.get("target_type"), node_types)
        node_types.setdefault(src, src_t)
        node_types.setdefault(dst, dst_t)
        canonical.append(
            {
                "source": src,
                "target": dst,
                "edge_type": str(raw.get("edge_type") or raw.get("type") or "link").strip().lower(),
                "src_type": src_t,
                "dst_type": dst_t,
                "timestamp": int(ts),
                "valid_to": vt,
                "weight": w,
            }
        )

    canonical.sort(key=lambda e: (e["timestamp"], e["source"], e["target"], e["edge_type"]))
    return canonical, node_types


def _shannon_entropy(counts: Mapping[str, float]) -> float:
    total = sum(v for v in counts.values() if v > 0.0)
    if total <= 0.0:
        return 0.0
    h = 0.0
    for v in counts.values():
        if v <= 0.0:
            continue
        p = v / total
        h -= p * math.log2(p)
    return max(0.0, h)


def _jsd_normalized(counts_a: Mapping[str, float], counts_b: Mapping[str, float]) -> float:
    """Normalized Jensen-Shannon divergence in ``[0.0, 1.0]`` using log2."""
    total_a = sum(v for v in counts_a.values() if v > 0.0)
    total_b = sum(v for v in counts_b.values() if v > 0.0)
    if total_a <= 0.0 or total_b <= 0.0:
        return 0.0
    keys = set(counts_a) | set(counts_b)
    kl_a = 0.0
    kl_b = 0.0
    for k in keys:
        pa = max(0.0, float(counts_a.get(k, 0.0))) / total_a
        pb = max(0.0, float(counts_b.get(k, 0.0))) / total_b
        m = 0.5 * (pa + pb)
        if m > 0.0:
            if pa > 0.0:
                kl_a += pa * math.log2(pa / m)
            if pb > 0.0:
                kl_b += pb * math.log2(pb / m)
    jsd = 0.5 * (kl_a + kl_b)
    return validate_unit_float(max(0.0, min(1.0, jsd)), "jsd")


def _negbin_upper_tail(k: int, alpha: float, beta: float, dt: float) -> float:
    """Overflow-safe Gamma-Poisson predictive upper tail ``P(X >= k)``."""
    for name, val in (("alpha", alpha), ("beta", beta), ("dt", dt)):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            raise ValueError(f"Non-finite or invalid parameter {name}={val!r} in _negbin_upper_tail")
    if isinstance(k, bool) or not isinstance(k, int):
        raise ValueError(f"k must be int (not bool), got {type(k).__name__}")
    if k <= 0:
        return 1.0
    a = max(1e-6, float(alpha))
    b = max(1e-6, float(beta))
    d = max(1e-6, float(dt))
    mean_pred = a * (d / b)
    var_pred = max(mean_pred * (1.0 + d / b), 1e-12)

    # For large k or large mean, use continuity-corrected normal tail approximation
    # instead of truncating the CDF sum before reaching the mean!
    if k > 2000 or mean_pred > 1500.0:
        z = (float(k) - 0.5 - mean_pred) / math.sqrt(var_pred)
        tail_approx = 0.5 * math.erfc(z / math.sqrt(2.0))
        return max(1e-12, min(1.0, tail_approx))

    log_p = math.log(b) - math.log(b + d)
    log_q = math.log(d) - math.log(b + d)
    lg_a = math.lgamma(a)

    log_terms: list[float] = []
    for x in range(k):
        log_terms.append(math.lgamma(x + a) - math.lgamma(x + 1.0) - lg_a + a * log_p + x * log_q)
    max_lt = max(log_terms)
    if max_lt <= -745.0:
        return 1.0
    cdf = math.exp(max_lt) * sum(math.exp(lt - max_lt) for lt in log_terms)
    tail = max(1e-12, min(1.0, 1.0 - cdf))
    return tail


class _WelfordStats:
    """Compact serializable online mean/variance estimator (Welford recurrence)."""

    def __init__(self, count: float = 0.0, mean: float = 0.0, m2: float = 0.0) -> None:
        self.count = float(count)
        self.mean = float(mean)
        self.m2 = float(m2)

    def update(self, value: float, weight: float = 1.0) -> None:
        x = float(value)
        w = max(0.0, float(weight))
        if not math.isfinite(x) or w <= 0.0:
            return
        new_count = self.count + w
        delta = x - self.mean
        self.mean += (w / new_count) * delta
        delta2 = x - self.mean
        self.m2 += w * delta * delta2
        self.count = new_count

    @property
    def variance(self) -> float:
        if self.count <= 1.0:
            return 0.0
        return max(0.0, self.m2 / (self.count - 1.0))

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    def z_score(self, value: float, *, floor_std: float = 0.15) -> float:
        if self.count < 2.0:
            return 0.0
        denom = max(self.std, floor_std)
        return abs(float(value) - self.mean) / denom

    def to_dict(self) -> dict[str, float]:
        return {
            "count": round(self.count, 6),
            "mean": round(self.mean, 6),
            "m2": round(self.m2, 6),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_WelfordStats":
        return cls(
            count=float(data.get("count", 0.0)),
            mean=float(data.get("mean", 0.0)),
            m2=float(data.get("m2", 0.0)),
        )


def _extract_ego_metrics(
    subject_id: str,
    edges: Sequence[Mapping[str, Any]],
    *,
    ppr_steps: int = 12,
    ppr_damping: float = 0.85,
) -> dict[str, Any]:
    """Compute ego-net topology, clustering, PPR, entropy, and canonical motifs."""
    out_adj: dict[str, list[tuple[str, str, float]]] = {}
    in_adj: dict[str, list[tuple[str, str, float]]] = {}
    undir_nbrs: dict[str, set[str]] = {}
    node_types: dict[str, str] = {}
    edge_type_counts: Counter[str] = Counter()

    in_deg = 0
    out_deg = 0
    weighted_deg = 0.0
    nbr_type_counts: Counter[str] = Counter()

    for e in edges:
        src = str(e["source"])
        dst = str(e["target"])
        et = str(e["edge_type"])
        w = float(e.get("weight", 1.0))
        st = str(e.get("src_type", "entity"))
        dt = str(e.get("dst_type", "entity"))
        node_types[src] = st
        node_types[dst] = dt

        out_adj.setdefault(src, []).append((dst, et, w))
        in_adj.setdefault(dst, []).append((src, et, w))
        if src != dst:
            undir_nbrs.setdefault(src, set()).add(dst)
            undir_nbrs.setdefault(dst, set()).add(src)
        if src == subject_id or dst == subject_id:
            edge_type_counts[et] += 1
        if src == subject_id:
            out_deg += 1
            weighted_deg += w
            nbr_type_counts[dt] += 1.0
        if dst == subject_id:
            in_deg += 1
            weighted_deg += w
            nbr_type_counts[st] += 1.0

    # 1-hop & 2-hop ego-net densities
    hop1 = set(undir_nbrs.get(subject_id, set()))
    ego1_nodes = hop1 | {subject_id}
    ego1_edges = 0
    for u in ego1_nodes:
        for v in undir_nbrs.get(u, ()):
            if u < v and v in ego1_nodes:
                ego1_edges += 1
    n1 = len(ego1_nodes)
    ego_1hop_density = (2.0 * ego1_edges / (n1 * (n1 - 1))) if n1 >= 2 else 0.0

    hop2: set[str] = set(hop1)
    for u in hop1:
        hop2.update(undir_nbrs.get(u, ()))
    ego2_nodes = hop2 | {subject_id}
    ego2_edges = 0
    for u in ego2_nodes:
        for v in undir_nbrs.get(u, ()):
            if u < v and v in ego2_nodes:
                ego2_edges += 1
    n2 = len(ego2_nodes)
    ego_2hop_density = (2.0 * ego2_edges / (n2 * (n2 - 1))) if n2 >= 2 else 0.0

    # Local clustering coefficient of subject_id
    k_sub = len(hop1)
    if k_sub >= 2:
        hop1_list = sorted(hop1)
        tri = 0
        for i in range(len(hop1_list)):
            ui = hop1_list[i]
            ui_nbrs = undir_nbrs.get(ui, set())
            for j in range(i + 1, len(hop1_list)):
                if hop1_list[j] in ui_nbrs:
                    tri += 1
        clustering = (2.0 * tri) / (k_sub * (k_sub - 1))
    else:
        clustering = 0.0

    # Sparse power-iteration approximate Personalized PageRank centered on subject_id
    all_nodes = set(undir_nbrs) | {subject_id}
    if len(all_nodes) <= 1:
        subject_ppr = 1.0 if subject_id in all_nodes else 0.0
    else:
        pr: dict[str, float] = {subject_id: 1.0}
        for _ in range(ppr_steps):
            nxt: dict[str, float] = {subject_id: 1.0 - ppr_damping}
            for u, mass in pr.items():
                if mass <= 1e-12:
                    continue
                nbrs = undir_nbrs.get(u)
                if not nbrs:
                    nxt[subject_id] = nxt.get(subject_id, 0.0) + ppr_damping * mass
                    continue
                share = ppr_damping * mass / len(nbrs)
                for v in nbrs:
                    nxt[v] = nxt.get(v, 0.0) + share
            pr = nxt
        subject_ppr = pr.get(subject_id, 0.0)

    # Canonical typed 2-path and 3-node triad motif signatures (zero exploit names!)
    motifs: Counter[str] = Counter()
    # Directed 2-paths: (src_type, e1, mid_type, e2, dst_type)
    for e1 in edges:
        mid = str(e1["target"])
        for dst, et2, _ in out_adj.get(mid, ()):
            if dst == e1["source"]:
                continue
            sig = f"2p:{e1['src_type']}|{e1['edge_type']}|{e1['dst_type']}|{et2}|{node_types.get(dst, 'entity')}"
            motifs[sig] += 1.0
    # Undirected star 2-paths for sparse graphs where directed chains are length 1
    if not motifs:
        for u, nbrs in undir_nbrs.items():
            if len(nbrs) >= 2:
                types_sorted = sorted(node_types.get(v, "entity") for v in nbrs)
                ut = node_types.get(u, "entity")
                for i in range(min(len(types_sorted), 6)):
                    for j in range(i + 1, min(len(types_sorted), 6)):
                        motifs[f"star:{ut}|{types_sorted[i]}|{types_sorted[j]}"] += 1.0
    # Undirected 3-node triads
    for u in sorted(all_nodes):
        nbrs = sorted(v for v in undir_nbrs.get(u, ()) if v > u)
        for i in range(len(nbrs)):
            v = nbrs[i]
            v_nbrs = undir_nbrs.get(v, set())
            for j in range(i + 1, len(nbrs)):
                w_node = nbrs[j]
                if w_node > v and w_node in v_nbrs:
                    t_sig = "|".join(sorted([node_types.get(u, "entity"), node_types.get(v, "entity"), node_types.get(w_node, "entity")]))
                    motifs[f"tri:{t_sig}"] += 1.0

    # Time span for rate burstiness (seconds, floor 60s)
    timestamps = [int(e["timestamp"]) for e in edges if e["source"] == subject_id or e["target"] == subject_id]
    if len(timestamps) >= 2:
        dt_span = max(60.0, float(max(timestamps) - min(timestamps)))
    else:
        dt_span = 60.0

    return {
        "in_degree": float(in_deg),
        "out_degree": float(out_deg),
        "total_degree": float(in_deg + out_deg),
        "weighted_degree": round(weighted_deg, 6),
        "ego_1hop_density": round(ego_1hop_density, 6),
        "ego_2hop_density": round(ego_2hop_density, 6),
        "clustering_coefficient": round(clustering, 6),
        "approx_ppr": round(subject_ppr, 6),
        "neighbor_type_entropy": round(_shannon_entropy(nbr_type_counts), 6),
        "nbr_type_counts": dict(nbr_type_counts),
        "edge_type_counts": dict(edge_type_counts),
        "motifs": dict(motifs),
        "dt_span_s": dt_span,
        "undir_adj": {k: sorted(v) for k, v in undir_nbrs.items()},
    }


class GraphIntelligence:
    """Dynamic evolving relationship-graph intelligence (pure Python 3.12 stdlib)."""

    modality = "graph"
    version = GRAPH_INTEL_VERSION

    _SCALAR_KEYS: tuple[str, ...] = (
        "total_degree",
        "weighted_degree",
        "ego_1hop_density",
        "ego_2hop_density",
        "clustering_coefficient",
        "approx_ppr",
        "neighbor_type_entropy",
    )

    def __init__(
        self,
        *,
        motif_alpha: float = 1.0,
        rate_prior_alpha: float = 1.0,
        rate_prior_beta: float = 60.0,
        max_weight_per_update: float = 5.0,
        max_history_edges: int = 10_000,
    ) -> None:
        self.motif_alpha = max(1e-3, float(motif_alpha))
        self.rate_prior_alpha = max(1e-3, float(rate_prior_alpha))
        self.rate_prior_beta = max(1e-3, float(rate_prior_beta))
        self.max_weight_per_update = max(0.1, float(max_weight_per_update))
        self.max_history_edges = max(100, int(max_history_edges))

        self._history_edges: list[dict[str, Any]] = []
        self._motif_counts: dict[str, float] = {}
        self._motif_total: float = 0.0
        self._anomalous_motif_counts: dict[str, float] = {}
        self._anomalous_motif_total: float = 0.0
        self._global_stats: dict[str, _WelfordStats] = {k: _WelfordStats() for k in self._SCALAR_KEYS}
        self._node_stats: dict[str, dict[str, _WelfordStats]] = {}
        self._node_nbr_counts: dict[str, dict[str, float]] = {}
        self._edge_rate_priors: dict[str, list[float]] = {}  # key -> [alpha, beta]
        self._validated_anomalous_nodes: dict[str, int] = {}  # node_id -> validated_ts
        self._normal_updates: int = 0
        self._anomalous_updates: int = 0

    def _compute_motif_surprise(self, motifs: Mapping[str, float]) -> tuple[float, float, float]:
        """Return ``(raw_mean_surprise, normalized_surprise, validated_motif_llr)``."""
        if not motifs:
            return 0.0, 0.0, 0.0
        vocab = max(len(self._motif_counts) + len(motifs), 8)
        denom = self._motif_total + self.motif_alpha * vocab
        total_w = sum(motifs.values())
        if total_w <= 0.0:
            return 0.0, 0.0, 0.0

        surp_sum = 0.0
        anom_llr_sum = 0.0
        anom_vocab = max(len(self._anomalous_motif_counts) + len(motifs), 8)
        anom_denom = self._anomalous_motif_total + self.motif_alpha * anom_vocab

        for sig, cnt in motifs.items():
            p_norm = (self._motif_counts.get(sig, 0.0) + self.motif_alpha) / denom
            surp_sum += cnt * (-math.log(max(1e-12, p_norm)))
            if self._anomalous_motif_total > 0.0:
                p_anom = (self._anomalous_motif_counts.get(sig, 0.0) + self.motif_alpha) / anom_denom
                anom_llr_sum += cnt * math.log(max(1e-12, p_anom) / max(1e-12, p_norm))

        mean_surp = surp_sum / total_w
        # Expected baseline surprisal grows softly with vocab size
        baseline_surp = math.log(max(2.0, vocab / 2.0))
        excess = max(0.0, mean_surp - baseline_surp)
        # If no normal baseline exists yet, keep surprise modest (high epistemic uncertainty handles it)
        if self._normal_updates == 0:
            norm_surp = 0.0
        else:
            norm_surp = 1.0 - math.exp(-excess / 1.5)
        mean_llr = anom_llr_sum / total_w if self._anomalous_motif_total > 0.0 else 0.0
        return round(mean_surp, 6), validate_unit_float(norm_surp), round(mean_llr, 6)

    def _compute_burstiness(self, subject_id: str, edge_type_counts: Mapping[str, float], dt_span_s: float) -> tuple[float, float]:
        """Return ``(min_pvalue, burst_score)`` across edge types using Gamma-Poisson."""
        if not edge_type_counts:
            return 1.0, 0.0
        min_p = 1.0
        for et, cnt in edge_type_counts.items():
            key_node = f"{subject_id}|{et}"
            prior = self._edge_rate_priors.get(key_node) or self._edge_rate_priors.get(et)
            if prior is None:
                alpha, beta = self.rate_prior_alpha, self.rate_prior_beta
            else:
                alpha, beta = prior[0], prior[1]
            p_val = _negbin_upper_tail(int(round(cnt)), alpha, beta, dt_span_s)
            min_p = min(min_p, p_val)
        # Convert small p-value cleanly to [0, 1] score (p=0.05 -> ~0.35, p=1e-4 -> ~0.92)
        if min_p >= 0.5:
            score = 0.0
        else:
            score = min(1.0, max(0.0, -math.log10(max(1e-12, min_p)) / 4.0))
        return round(min_p, 8), validate_unit_float(score)

    def _anomalous_proximity(
        self,
        subject_id: str,
        adj: Mapping[str, Sequence[str]],
        as_of_ts: int,
        *,
        max_hops: int = 3,
    ) -> tuple[float, int | None]:
        """BFS over strictly ``as_of_ts``-visible edges to validated anomalous nodes."""
        if not self._validated_anomalous_nodes:
            return 0.0, None
        valid_bad = {
            nid for nid, v_ts in self._validated_anomalous_nodes.items() if v_ts <= as_of_ts
        }
        if not valid_bad:
            return 0.0, None
        if subject_id in valid_bad:
            return 1.0, 0
        visited = {subject_id}
        q: deque[tuple[str, int]] = deque([(subject_id, 0)])
        while q:
            node, dist = q.popleft()
            if dist >= max_hops:
                continue
            for nbr in adj.get(node, ()):
                if nbr in visited:
                    continue
                next_d = dist + 1
                if nbr in valid_bad:
                    return validate_unit_float(1.0 / float(next_d + 1)), next_d
                visited.add(nbr)
                q.append((nbr, next_d))
        return 0.0, None

    def _combine_history_edges(
        self,
        current_edges: Sequence[Mapping[str, Any]],
        *,
        as_of_ts: int,
    ) -> list[dict[str, Any]]:
        """Combine cutoff-visible historical edges with current observation edges (deduped)."""
        seen: set[tuple[str, str, str, int]] = set()
        merged: list[dict[str, Any]] = []
        for e in (*self._history_edges, *current_edges):
            ts = _parse_ts_opt(e.get("timestamp"))
            if ts is None or ts > as_of_ts:
                continue
            vt_raw = e.get("valid_to")
            if vt_raw is not None:
                vt = _parse_ts_opt(vt_raw)
                if vt is None or vt <= as_of_ts:
                    continue
            sig = (str(e["source"]), str(e["target"]), str(e["edge_type"]), ts)
            if sig in seen:
                continue
            seen.add(sig)
            merged.append(dict(e))
        return merged

    def assess(
        self,
        observation: SignalObservation,
        *,
        as_of_ts: int,
        knowledge_graph: Any | None = None,
    ) -> SubsystemVerdict:
        """Assess *observation* graph structure strictly at or before *as_of_ts*."""
        cutoff = int(as_of_ts)
        if not observation.is_visible_at(cutoff):
            return SubsystemVerdict(
                modality=self.modality,
                risk_score=0.0,
                confidence=0.1,
                epistemic_uncertainty=0.95,
                aleatoric_uncertainty=0.05,
                label="abstain",
                hypothesis_tags=("observation_not_visible_at_cutoff",),
                evidence_refs=(),
                reasons=(f"Observation is not visible at as_of_ts={cutoff}.",),
                metrics={"visible_edge_count": 0},
                backend_provenance={
                    "tier": "graph",
                    "backend_mode": "stdlib_temporal_graph",
                    "is_neural_llm": False,
                    "paid_api_used": False,
                },
                version=self.version,
            )
        cur_edges, _ = _normalize_edges(observation, as_of_ts=cutoff, knowledge_graph=knowledge_graph)
        subject_id = observation.subject_id

        if not cur_edges:
            return SubsystemVerdict(
                modality=self.modality,
                risk_score=0.0,
                confidence=0.15,
                epistemic_uncertainty=0.9,
                aleatoric_uncertainty=0.1,
                label="abstain",
                hypothesis_tags=("no_visible_graph_edges",),
                evidence_refs=observation.envelope_ids,
                reasons=("No graph edges visible at or before as_of_ts.",),
                metrics={"visible_edge_count": 0},
                backend_provenance={
                    "tier": "graph",
                    "backend_mode": "stdlib_temporal_graph",
                    "is_neural_llm": False,
                    "paid_api_used": False,
                },
                version=self.version,
            )

        # Measure current observation ego-net & motif structure
        cur_metrics = _extract_ego_metrics(subject_id, cur_edges)
        # Merge history strictly <= as_of_ts for short-hop proximity BFS
        combined_edges = self._combine_history_edges(cur_edges, as_of_ts=cutoff)
        combined_adj: dict[str, set[str]] = {}
        for e in combined_edges:
            u, v = str(e["source"]), str(e["target"])
            if u != v:
                combined_adj.setdefault(u, set()).add(v)
                combined_adj.setdefault(v, set()).add(u)
        prox_score, min_hop = self._anomalous_proximity(
            subject_id, {k: sorted(v) for k, v in combined_adj.items()}, cutoff
        )

        # Drift against entity's historical ego-net (fallback to global stats if entity is new)
        node_st = self._node_stats.get(subject_id)
        use_node = node_st is not None and node_st["total_degree"].count >= 2.0
        stats_ref = node_st if use_node else self._global_stats
        z_degree = stats_ref["total_degree"].z_score(cur_metrics["total_degree"], floor_std=1.0)
        z_entropy = stats_ref["neighbor_type_entropy"].z_score(cur_metrics["neighbor_type_entropy"], floor_std=0.25)
        z_cluster = stats_ref["clustering_coefficient"].z_score(cur_metrics["clustering_coefficient"], floor_std=0.15)
        z_max = max(z_degree, z_entropy, z_cluster)
        drift_score = validate_unit_float(1.0 - math.exp(-max(0.0, z_max - 1.5) / 2.5))

        hist_nbrs = self._node_nbr_counts.get(subject_id, {})
        jsd_drift = _jsd_normalized(cur_metrics["nbr_type_counts"], hist_nbrs) if hist_nbrs else 0.0

        # Motif surprise & validated motif log-likelihood ratio
        raw_motif_surp, norm_motif_surp, motif_llr = self._compute_motif_surprise(cur_metrics["motifs"])
        llr_score = validate_unit_float(1.0 / (1.0 + math.exp(-motif_llr))) if self._anomalous_motif_total > 0.0 else 0.0

        # Temporal edge-rate burstiness
        min_burst_p, burst_score = self._compute_burstiness(
            subject_id, cur_metrics["edge_type_counts"], cur_metrics["dt_span_s"]
        )

        # Combined graph anomaly risk (weights reflect learned signals without hardcoded exploit names)
        components = [
            0.32 * norm_motif_surp,
            0.24 * max(drift_score, jsd_drift),
            0.20 * burst_score,
            0.14 * prox_score,
            0.10 * llr_score,
        ]
        peak_signal = max(norm_motif_surp, drift_score, jsd_drift, burst_score, prox_score)
        raw_risk = max(sum(components), 0.72 * peak_signal)
        risk_score = validate_unit_float(min(1.0, raw_risk))

        # Epistemic uncertainty reflects baseline maturity & whether subject was seen before
        n_eff = float(self._normal_updates)
        base_ep = 1.0 / (1.0 + n_eff / 10.0)
        unseen_penalty = 0.0 if use_node else 0.18
        epistemic = validate_unit_float(min(1.0, base_ep + unseen_penalty))
        aleatoric = validate_unit_float(min(1.0, cur_metrics["neighbor_type_entropy"] / 4.0))
        confidence = validate_unit_float(max(0.15, 1.0 - 0.6 * epistemic))

        tags: list[str] = []
        reasons: list[str] = []
        if norm_motif_surp >= 0.45:
            tags.append("novel_topology_motif")
            reasons.append(f"Dirichlet motif surprise={raw_motif_surp:.2f} (norm={norm_motif_surp:.2f}).")
        if max(drift_score, jsd_drift) >= 0.45:
            tags.append("ego_net_drift")
            reasons.append(f"Ego-net drift z_max={z_max:.2f}, jsd={jsd_drift:.2f}.")
        if burst_score >= 0.50:
            tags.append("edge_rate_burst")
            reasons.append(f"Gamma-Poisson edge-rate burst p={min_burst_p:.2e}.")
        if prox_score >= 0.25 and min_hop is not None:
            tags.append("anomalous_neighborhood_proximity")
            reasons.append(f"Within {min_hop} hop(s) of validated anomalous node.")
        if self._anomalous_motif_total > 0.0 and motif_llr > 0.5:
            tags.append("validated_motif_similarity")
            reasons.append(f"Motif LLR vs normal baseline={motif_llr:.2f}.")

        if self._normal_updates == 0 and prox_score == 0.0:
            label = "abstain"
            reasons.append("No normal graph baseline fitted yet.")
        elif risk_score >= 0.78:
            label = "critical"
        elif risk_score >= 0.55:
            label = "anomalous"
        elif risk_score >= 0.32:
            label = "watch"
        else:
            label = "normal"

        if not reasons:
            reasons.append("Graph topology, ego-net drift, and edge rates are within learned baseline.")

        metrics_out: dict[str, Any] = {
            "visible_edge_count": len(cur_edges),
            "in_degree": cur_metrics["in_degree"],
            "out_degree": cur_metrics["out_degree"],
            "total_degree": cur_metrics["total_degree"],
            "weighted_degree": cur_metrics["weighted_degree"],
            "ego_1hop_density": cur_metrics["ego_1hop_density"],
            "ego_2hop_density": cur_metrics["ego_2hop_density"],
            "clustering_coefficient": cur_metrics["clustering_coefficient"],
            "approx_ppr": cur_metrics["approx_ppr"],
            "neighbor_type_entropy": cur_metrics["neighbor_type_entropy"],
            "ego_jsd_drift": jsd_drift,
            "degree_z_score": round(z_degree, 4),
            "entropy_z_score": round(z_entropy, 4),
            "clustering_z_score": round(z_cluster, 4),
            "motif_surprise_raw": raw_motif_surp,
            "motif_surprise_norm": norm_motif_surp,
            "motif_llr": motif_llr,
            "edge_rate_burst_pvalue": min_burst_p,
            "edge_rate_burst_score": burst_score,
            "anomalous_proximity_score": prox_score,
            "nearest_anomalous_hop": min_hop,
            "baseline_updates": self._normal_updates,
        }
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
            metrics=metrics_out,
            backend_provenance={
                "tier": "graph",
                "backend_mode": "stdlib_temporal_graph",
                "is_neural_llm": False,
                "paid_api_used": False,
                "used_entity_history": use_node,
            },
            version=self.version,
        )

    def _append_history(self, edges: Sequence[Mapping[str, Any]]) -> None:
        for e in edges:
            self._history_edges.append(dict(e))
        if len(self._history_edges) > self.max_history_edges:
            self._history_edges = self._history_edges[-self.max_history_edges :]

    def _validate_weight(self, weight: Any) -> float:
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            raise ValueError(f"weight must be a positive finite number (not bool), got {type(weight).__name__}")
        wf = float(weight)
        if not math.isfinite(wf) or wf <= 0.0:
            raise ValueError(f"weight must be finite and > 0.0, got {weight!r}")
        return min(self.max_weight_per_update, wf)

    def update_normal(
        self,
        observation: SignalObservation,
        *,
        as_of_ts: int | None = None,
        weight: float = 1.0,
        knowledge_graph: Any | None = None,
    ) -> None:
        """Update online baseline from a normal/benign graph observation."""
        w = self._validate_weight(weight)
        cutoff = int(as_of_ts) if as_of_ts is not None else int(observation.observation_time)
        edges, _ = _normalize_edges(observation, as_of_ts=cutoff, knowledge_graph=knowledge_graph)
        if not edges:
            return
        subj = observation.subject_id
        em = _extract_ego_metrics(subj, edges)

        # Update global and per-node Welford stats
        node_map = self._node_stats.setdefault(subj, {k: _WelfordStats() for k in self._SCALAR_KEYS})
        for k in self._SCALAR_KEYS:
            val = float(em[k])
            self._global_stats[k].update(val, weight=w)
            node_map[k].update(val, weight=w)

        # Update neighbor-type histogram
        nbr_hist = self._node_nbr_counts.setdefault(subj, {})
        for nt, cnt in em["nbr_type_counts"].items():
            nbr_hist[nt] = nbr_hist.get(nt, 0.0) + w * float(cnt)

        # Update Dirichlet motif priors
        for sig, cnt in em["motifs"].items():
            inc = w * float(cnt)
            self._motif_counts[sig] = self._motif_counts.get(sig, 0.0) + inc
            self._motif_total += inc

        # Update Gamma-Poisson edge-rate priors (alpha += k, beta += dt)
        dt = float(em["dt_span_s"])
        for et, cnt in em["edge_type_counts"].items():
            for key in (et, f"{subj}|{et}"):
                prior = self._edge_rate_priors.get(key)
                if prior is None:
                    self._edge_rate_priors[key] = [
                        self.rate_prior_alpha + w * float(cnt),
                        self.rate_prior_beta + w * dt,
                    ]
                else:
                    prior[0] += w * float(cnt)
                    prior[1] += w * dt

        self._append_history(edges)
        self._normal_updates += 1

    def update_validated_graph(
        self,
        observation: SignalObservation,
        *,
        is_anomalous: bool,
        as_of_ts: int | None = None,
        weight: float = 1.0,
        knowledge_graph: Any | None = None,
    ) -> None:
        """Update model ONLY from independently verified + human-adjudicated graph evidence."""
        cutoff = int(as_of_ts) if as_of_ts is not None else int(observation.observation_time)
        if not is_anomalous:
            self.update_normal(observation, as_of_ts=cutoff, weight=weight, knowledge_graph=knowledge_graph)
            return
        w = self._validate_weight(weight)
        edges, _ = _normalize_edges(observation, as_of_ts=cutoff, knowledge_graph=knowledge_graph)
        subj = observation.subject_id
        # Record earliest validated anomalous timestamp for strict as_of proximity checks
        existing_ts = self._validated_anomalous_nodes.get(subj)
        if existing_ts is None or cutoff < existing_ts:
            self._validated_anomalous_nodes[subj] = cutoff
        if edges:
            em = _extract_ego_metrics(subj, edges)
            for sig, cnt in em["motifs"].items():
                inc = w * float(cnt)
                self._anomalous_motif_counts[sig] = self._anomalous_motif_counts.get(sig, 0.0) + inc
                self._anomalous_motif_total += inc
            self._append_history(edges)
        self._anomalous_updates += 1

    def to_state_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "version": self.version,
            "motif_alpha": self.motif_alpha,
            "rate_prior_alpha": self.rate_prior_alpha,
            "rate_prior_beta": self.rate_prior_beta,
            "max_weight_per_update": self.max_weight_per_update,
            "max_history_edges": self.max_history_edges,
            "history_edges": [dict(e) for e in self._history_edges],
            "motif_counts": dict(sorted(self._motif_counts.items())),
            "motif_total": round(self._motif_total, 6),
            "anomalous_motif_counts": dict(sorted(self._anomalous_motif_counts.items())),
            "anomalous_motif_total": round(self._anomalous_motif_total, 6),
            "global_stats": {k: self._global_stats[k].to_dict() for k in sorted(self._global_stats)},
            "node_stats": {
                nid: {k: s.to_dict() for k, s in sorted(smap.items())}
                for nid, smap in sorted(self._node_stats.items())
            },
            "node_nbr_counts": {
                nid: dict(sorted(nmap.items())) for nid, nmap in sorted(self._node_nbr_counts.items())
            },
            "edge_rate_priors": {k: [round(v[0], 6), round(v[1], 6)] for k, v in sorted(self._edge_rate_priors.items())},
            "validated_anomalous_nodes": dict(sorted(self._validated_anomalous_nodes.items())),
            "normal_updates": self._normal_updates,
            "anomalous_updates": self._anomalous_updates,
        }
        body["state_sha256"] = sha256_canonical(body)
        return body

    @classmethod
    def from_state_dict(cls, data: Mapping[str, Any]) -> "GraphIntelligence":
        raw_sha = data.get("state_sha256")
        if not isinstance(raw_sha, str) or not raw_sha.strip():
            raise ValueError("GraphIntelligence.from_state_dict requires a non-empty state_sha256")
        body = {k: v for k, v in data.items() if k != "state_sha256"}
        expected_sha = sha256_canonical(body)
        if raw_sha.strip() != expected_sha:
            raise ValueError(
                f"GraphIntelligence state_sha256 mismatch: expected {expected_sha}, got {raw_sha.strip()}"
            )
        inst = cls(
            motif_alpha=float(data.get("motif_alpha", 1.0)),
            rate_prior_alpha=float(data.get("rate_prior_alpha", 1.0)),
            rate_prior_beta=float(data.get("rate_prior_beta", 60.0)),
            max_weight_per_update=float(data.get("max_weight_per_update", 5.0)),
            max_history_edges=int(data.get("max_history_edges", 10_000)),
        )
        inst._history_edges = [dict(e) for e in (data.get("history_edges") or ())]
        inst._motif_counts = {str(k): float(v) for k, v in (data.get("motif_counts") or {}).items()}
        inst._motif_total = float(data.get("motif_total", sum(inst._motif_counts.values())))
        inst._anomalous_motif_counts = {
            str(k): float(v) for k, v in (data.get("anomalous_motif_counts") or {}).items()
        }
        inst._anomalous_motif_total = float(
            data.get("anomalous_motif_total", sum(inst._anomalous_motif_counts.values()))
        )
        for k, sdict in (data.get("global_stats") or {}).items():
            if k in inst._global_stats:
                inst._global_stats[k] = _WelfordStats.from_dict(sdict)
        for nid, smap in (data.get("node_stats") or {}).items():
            inst._node_stats[str(nid)] = {
                str(k): _WelfordStats.from_dict(sdict) for k, sdict in smap.items()
            }
        inst._node_nbr_counts = {
            str(nid): {str(nt): float(cnt) for nt, cnt in nmap.items()}
            for nid, nmap in (data.get("node_nbr_counts") or {}).items()
        }
        inst._edge_rate_priors = {
            str(k): [float(v[0]), float(v[1])] for k, v in (data.get("edge_rate_priors") or {}).items()
        }
        inst._validated_anomalous_nodes = {
            str(k): int(v) for k, v in (data.get("validated_anomalous_nodes") or {}).items()
        }
        inst._normal_updates = int(data.get("normal_updates", 0))
        inst._anomalous_updates = int(data.get("anomalous_updates", 0))
        return inst
