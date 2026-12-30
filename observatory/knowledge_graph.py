"""Time-aware, versioned TemporalKnowledgeGraph for BlockDawg Observatory.

Pure Python 3.12 stdlib, JSON-serializable. Every node records ``created_at``
and every edge records ``valid_from``, optional ``valid_to``, ``observed_at``,
``confidence``, ``provenance``, ``revision_id``, and optional ``supersedes``.

Provides strict anti-future-leakage queries:
  - ``snapshot_as_of(as_of_ts)`` returns ONLY nodes/edges observed at or before
    ``as_of_ts`` with edges active at ``as_of_ts``.
  - ``find_similar_incidents(incident_or_vectors, as_of_ts)`` computes cosine
    similarity strictly against incidents known at or before ``as_of_ts``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any, Iterable, Mapping, Sequence

from observatory.incident_model import (
    IncidentRecord,
    iso_utc_from_ts,
    reconstruct_incident_as_of,
    sha256_hex,
    ts_from_iso_utc,
)
from observatory.taxonomy import VectorAssessment, resolve_vector_id

GRAPH_SCHEMA_VERSION = "temporal-kg/1"

NODE_TYPES: tuple[str, ...] = (
    "incident",
    "protocol",
    "contract",
    "address",
    "transaction",
    "attack_vector",
    "disclosure",
    "accounting_report",
    "recovery_event",
    "defensive_action",
)

EDGE_TYPES: tuple[str, ...] = (
    "AFFECTED",
    "EXPLOITED_BY",
    "TRANSFERRED_TO",
    "RECOVERED_TO",
    "DISCLOSED_BY",
    "DEPENDS_ON",
    "SIMILAR_TO",
    "MITIGATED_BY",
    "RECONCILED_BY",
)


def _clamp_conf(value: float) -> float:
    num = float(value)
    if num != num or num in (float("inf"), float("-inf")):
        raise ValueError("confidence must be finite")
    return round(max(0.0, min(1.0, num)), 4)


@dataclass(frozen=True)
class GraphNode:
    """Typed temporal node in the knowledge graph."""

    node_id: str
    node_type: str
    label: str
    created_at: int  # unix timestamp seconds
    provenance: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.node_type not in NODE_TYPES:
            raise ValueError(f"Invalid node_type {self.node_type!r}; expected {NODE_TYPES}")
        object.__setattr__(self, "created_at", int(self.created_at))

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "node_type": self.node_type,
            "label": self.label,
            "created_at": self.created_at,
            "created_at_iso": iso_utc_from_ts(self.created_at),
            "provenance": self.provenance,
            "attributes": dict(self.attributes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "GraphNode":
        return cls(
            node_id=str(data["node_id"]),
            node_type=str(data["node_type"]),
            label=str(data.get("label", data["node_id"])),
            created_at=int(data["created_at"]),
            provenance=str(data.get("provenance", "observatory")),
            attributes=dict(data.get("attributes") or {}),
        )


@dataclass(frozen=True)
class GraphEdge:
    """Typed, versioned, time-scoped edge in the knowledge graph."""

    edge_id: str
    source: str
    target: str
    edge_type: str
    valid_from: int  # unix timestamp seconds
    observed_at: int  # unix timestamp seconds (when fact entered graph)
    confidence: float
    provenance: str
    revision_id: str
    valid_to: int | None = None
    supersedes: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.edge_type not in EDGE_TYPES:
            raise ValueError(f"Invalid edge_type {self.edge_type!r}; expected {EDGE_TYPES}")
        object.__setattr__(self, "valid_from", int(self.valid_from))
        object.__setattr__(self, "observed_at", int(self.observed_at))
        if self.valid_to is not None:
            object.__setattr__(self, "valid_to", int(self.valid_to))
            if self.valid_to < self.valid_from:
                raise ValueError(f"edge {self.edge_id}: valid_to ({self.valid_to}) < valid_from ({self.valid_from})")
        object.__setattr__(self, "confidence", _clamp_conf(self.confidence))

    def is_active_at(self, as_of_ts: int) -> bool:
        """True iff edge was observed on/before ``as_of_ts`` and valid at ``as_of_ts``."""
        t = int(as_of_ts)
        if self.observed_at > t:
            return False
        if self.valid_from > t:
            return False
        if self.valid_to is not None and self.valid_to <= t:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "source": self.source,
            "target": self.target,
            "edge_type": self.edge_type,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "observed_at": self.observed_at,
            "observed_at_iso": iso_utc_from_ts(self.observed_at),
            "confidence": self.confidence,
            "provenance": self.provenance,
            "revision_id": self.revision_id,
            "supersedes": self.supersedes,
            "attributes": dict(self.attributes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "GraphEdge":
        return cls(
            edge_id=str(data["edge_id"]),
            source=str(data["source"]),
            target=str(data["target"]),
            edge_type=str(data["edge_type"]),
            valid_from=int(data["valid_from"]),
            valid_to=int(data["valid_to"]) if data.get("valid_to") is not None else None,
            observed_at=int(data["observed_at"]),
            confidence=float(data.get("confidence", 1.0)),
            provenance=str(data.get("provenance", "observatory")),
            revision_id=str(data.get("revision_id", "rev-001")),
            supersedes=str(data["supersedes"]) if data.get("supersedes") is not None else None,
            attributes=dict(data.get("attributes") or {}),
        )


@dataclass(frozen=True)
class GraphSnapshot:
    """Immutable point-in-time slice of a TemporalKnowledgeGraph."""

    version: str
    as_of_ts: int
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    snapshot_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "as_of_ts": self.as_of_ts,
            "as_of_iso": iso_utc_from_ts(self.as_of_ts),
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "snapshot_sha256": self.snapshot_sha256,
        }


@dataclass(frozen=True)
class SimilarityMatch:
    """Historical incident similarity match strictly bounded by ``as_of_ts``."""

    incident_id: str
    title: str
    protocol: str
    chain: str
    first_observed_ts: int
    similarity: float
    shared_vectors: tuple[str, ...]
    shared_signals: tuple[str, ...]
    as_of_ts: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "protocol": self.protocol,
            "chain": self.chain,
            "first_observed_ts": self.first_observed_ts,
            "first_observed_at": iso_utc_from_ts(self.first_observed_ts),
            "similarity": round(self.similarity, 4),
            "shared_vectors": list(self.shared_vectors),
            "shared_signals": list(self.shared_signals),
            "as_of_ts": self.as_of_ts,
        }


def _extract_vector_profile(
    source: IncidentRecord | Sequence[VectorAssessment | Mapping[str, Any] | str],
) -> tuple[str | None, dict[str, float], set[str], str]:
    """Return (exclude_incident_id, vector_weights, signal_set, chain)."""
    if isinstance(source, IncidentRecord):
        vec_weights = {v.vector_id: max(0.05, float(v.confidence)) for v in source.attack_vectors}
        sigs: set[str] = set()
        for v in source.attack_vectors:
            sigs.update(v.supporting_signals)
        return source.incident_id, vec_weights, sigs, source.chain

    vec_weights = {}
    sigs = set()
    for item in source:
        if isinstance(item, VectorAssessment):
            vec_weights[item.vector_id] = max(vec_weights.get(item.vector_id, 0.0), float(item.confidence))
            sigs.update(item.supporting_signals)
        elif isinstance(item, Mapping):
            vid = resolve_vector_id(str(item.get("vector_id", "unknown_anomalous_behavior")))
            conf = float(item.get("confidence", 0.5))
            vec_weights[vid] = max(vec_weights.get(vid, 0.0), conf)
            for s in item.get("supporting_signals") or ():
                sigs.add(str(s))
        else:
            vid = resolve_vector_id(str(item))
            vec_weights[vid] = max(vec_weights.get(vid, 0.0), 0.7)
            sigs.add(str(item))
    return None, vec_weights, sigs, ""


def _cosine_similarity(a: Mapping[str, float], b: Mapping[str, float]) -> float:
    if not a or not b:
        return 0.0
    common = set(a) & set(b)
    if not common:
        return 0.0
    dot = sum(a[k] * b[k] for k in common)
    mag_a = math.sqrt(sum(v * v for v in a.values()))
    mag_b = math.sqrt(sum(v * v for v in b.values()))
    if mag_a == 0.0 or mag_b == 0.0:
        return 0.0
    return dot / (mag_a * mag_b)


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / len(a | b)


class TemporalKnowledgeGraph:
    """Mutable builder / query container for versioned temporal graph facts."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._edges: dict[str, GraphEdge] = {}

    @property
    def nodes(self) -> list[GraphNode]:
        return list(self._nodes.values())

    @property
    def edges(self) -> list[GraphEdge]:
        return list(self._edges.values())

    def add_node(self, node: GraphNode) -> None:
        existing = self._nodes.get(node.node_id)
        if existing is None:
            self._nodes[node.node_id] = node
            return
        # Keep earliest creation timestamp so historical snapshots never lose shared nodes
        earliest = min(existing.created_at, node.created_at)
        merged_attrs = dict(existing.attributes)
        merged_attrs.update(node.attributes)
        self._nodes[node.node_id] = GraphNode(
            node_id=node.node_id,
            node_type=existing.node_type,
            label=node.label or existing.label,
            created_at=earliest,
            provenance=existing.provenance if existing.created_at <= node.created_at else node.provenance,
            attributes=merged_attrs,
        )

    def add_edge(self, edge: GraphEdge) -> None:
        self._edges[edge.edge_id] = edge

    def merge(self, other: "TemporalKnowledgeGraph") -> None:
        for node in other._nodes.values():
            self.add_node(node)
        for edge in other._edges.values():
            self.add_edge(edge)

    def snapshot_as_of(self, as_of_ts: int) -> GraphSnapshot:
        """Return ONLY nodes created at/before ``as_of_ts`` and edges active at ``as_of_ts``.

        Also excludes any edge superseded by another edge observed at or before ``as_of_ts``.
        """
        t = int(as_of_ts)
        active_nodes = [n for n in self._nodes.values() if n.created_at <= t]
        active_node_ids = {n.node_id for n in active_nodes}

        # Collect edge IDs superseded by newer edges observed <= as_of_ts
        superseded_ids: set[str] = set()
        for e in self._edges.values():
            if e.supersedes and e.observed_at <= t:
                superseded_ids.add(e.supersedes)

        active_edges = [
            e
            for e in self._edges.values()
            if e.edge_id not in superseded_ids
            and e.is_active_at(t)
            and e.source in active_node_ids
            and e.target in active_node_ids
        ]

        active_nodes.sort(key=lambda n: (n.created_at, n.node_type, n.node_id))
        active_edges.sort(key=lambda e: (e.observed_at, e.edge_type, e.edge_id))

        body = {
            "version": GRAPH_SCHEMA_VERSION,
            "as_of_ts": t,
            "nodes": [n.to_dict() for n in active_nodes],
            "edges": [e.to_dict() for e in active_edges],
        }
        return GraphSnapshot(
            version=GRAPH_SCHEMA_VERSION,
            as_of_ts=t,
            nodes=tuple(active_nodes),
            edges=tuple(active_edges),
            snapshot_sha256=sha256_hex(body),
        )

    def find_similar_incidents(
        self,
        incident_or_vectors: IncidentRecord | Sequence[VectorAssessment | Mapping[str, Any] | str],
        as_of_ts: int,
        *,
        top_k: int = 5,
        min_similarity: float = 0.05,
        incidents: Iterable[IncidentRecord] | None = None,
    ) -> list[SimilarityMatch]:
        """Find similar incidents STRICTLY from states known at or before ``as_of_ts``.

        When ``incidents`` is provided, every candidate is reconstructed via
        ``reconstruct_incident_as_of(cand, as_of_ts)`` so zero future vectors or
        revisions can ever leak into similarity scoring.
        """
        t = int(as_of_ts)
        if isinstance(incident_or_vectors, IncidentRecord):
            incident_or_vectors = reconstruct_incident_as_of(incident_or_vectors, t)
        exclude_id, query_vecs, query_sigs, query_chain = _extract_vector_profile(incident_or_vectors)
        if not query_vecs and not query_sigs:
            return []

        matches: list[SimilarityMatch] = []
        if incidents is not None:
            for raw_cand in incidents:
                if raw_cand.first_observed_ts > t:
                    continue
                if exclude_id and raw_cand.incident_id == exclude_id:
                    continue
                cand = reconstruct_incident_as_of(raw_cand, t)
                _, cand_vecs, cand_sigs, cand_chain = _extract_vector_profile(cand)
                vec_sim = _cosine_similarity(query_vecs, cand_vecs)
                sig_sim = _jaccard_similarity(query_sigs, cand_sigs)
                chain_bonus = 0.05 if (query_chain and cand_chain == query_chain) else 0.0
                score = min(1.0, 0.72 * vec_sim + 0.23 * sig_sim + chain_bonus)
                if score < min_similarity:
                    continue
                matches.append(
                    SimilarityMatch(
                        incident_id=cand.incident_id,
                        title=cand.title,
                        protocol=cand.protocol,
                        chain=cand.chain,
                        first_observed_ts=cand.first_observed_ts,
                        similarity=score,
                        shared_vectors=tuple(sorted(set(query_vecs) & set(cand_vecs))),
                        shared_signals=tuple(sorted(query_sigs & cand_sigs)),
                        as_of_ts=t,
                    )
                )
            matches.sort(key=lambda m: (-m.similarity, m.first_observed_ts, m.incident_id))
            return matches[: max(0, top_k)]

        snap = self.snapshot_as_of(t)
        node_map = {n.node_id: n for n in snap.nodes}
        # Reconstruct each incident's vector profile strictly from active EXPLOITED_BY edges
        inc_vecs: dict[str, dict[str, float]] = {}
        inc_sigs: dict[str, set[str]] = {}
        for edge in snap.edges:
            if edge.edge_type != "EXPLOITED_BY":
                continue
            src_node = node_map.get(edge.source)
            tgt_node = node_map.get(edge.target)
            if not src_node or src_node.node_type != "incident" or not tgt_node or tgt_node.node_type != "attack_vector":
                continue
            vid = str(tgt_node.attributes.get("vector_id") or tgt_node.node_id.removeprefix("vec:"))
            inc_vecs.setdefault(src_node.node_id, {})[vid] = max(
                inc_vecs.get(src_node.node_id, {}).get(vid, 0.0), edge.confidence
            )
            sigs = inc_sigs.setdefault(src_node.node_id, set())
            for s in edge.attributes.get("supporting_signals") or ():
                sigs.add(str(s))

        for node_id, cand_vecs in inc_vecs.items():
            node = node_map[node_id]
            inc_id = str(node.attributes.get("incident_id") or node_id.removeprefix("inc:"))
            if exclude_id and inc_id == exclude_id:
                continue
            if node.created_at > t:
                continue
            cand_sigs = inc_sigs.get(node_id, set())
            vec_sim = _cosine_similarity(query_vecs, cand_vecs)
            sig_sim = _jaccard_similarity(query_sigs, cand_sigs)
            chain_bonus = 0.05 if (query_chain and node.attributes.get("chain") == query_chain) else 0.0
            score = min(1.0, 0.72 * vec_sim + 0.23 * sig_sim + chain_bonus)
            if score < min_similarity:
                continue
            matches.append(
                SimilarityMatch(
                    incident_id=inc_id,
                    title=node.label,
                    protocol=str(node.attributes.get("protocol", "unknown")),
                    chain=str(node.attributes.get("chain", "unknown")),
                    first_observed_ts=node.created_at,
                    similarity=score,
                    shared_vectors=tuple(sorted(set(query_vecs) & set(cand_vecs))),
                    shared_signals=tuple(sorted(query_sigs & cand_sigs)),
                    as_of_ts=t,
                )
            )

        matches.sort(key=lambda m: (-m.similarity, m.first_observed_ts, m.incident_id))
        return matches[: max(0, top_k)]

    def to_dict(self) -> dict[str, Any]:
        nodes = sorted(self._nodes.values(), key=lambda n: (n.created_at, n.node_id))
        edges = sorted(self._edges.values(), key=lambda e: (e.observed_at, e.edge_id))
        return {
            "version": GRAPH_SCHEMA_VERSION,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "nodes": [n.to_dict() for n in nodes],
            "edges": [e.to_dict() for e in edges],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TemporalKnowledgeGraph":
        graph = cls()
        for n in data.get("nodes") or ():
            graph.add_node(GraphNode.from_dict(n))
        for e in data.get("edges") or ():
            graph.add_edge(GraphEdge.from_dict(e))
        return graph


def _edge_id(prefix: str, source: str, target: str, rev_id: str) -> str:
    return f"{prefix}:{sha256_hex(f'{source}|{target}|{rev_id}')[:12]}"


def timeline_milestones(
    incident: IncidentRecord,
    *,
    as_of_ts: int | None = None,
) -> list[dict[str, Any]]:
    """Return strictly non-future revision milestones (filtered by ``as_of_ts`` when given)."""
    if as_of_ts is not None:
        incident = reconstruct_incident_as_of(incident, int(as_of_ts))
    out: list[dict[str, Any]] = []
    for rev in sorted(incident.revisions, key=lambda r: (r.timestamp_ts, r.revision_id)):
        st = None
        if rev.state_snapshot is not None and rev.state_snapshot.get("status"):
            st = str(rev.state_snapshot["status"])
        else:
            raw_st = rev.changes.get("status")
            if isinstance(raw_st, str):
                st = raw_st
            elif isinstance(raw_st, Mapping) and raw_st.get("to"):
                st = str(raw_st["to"])
        out.append(
            {
                "revision_id": rev.revision_id,
                "timestamp": rev.timestamp_ts,
                "timestamp_iso": rev.timestamp,
                "reason": rev.reason,
                "status": st or incident.status,
            }
        )
    return out


def build_incident_graph(
    incident: IncidentRecord,
    *,
    as_of_ts: int | None = None,
) -> TemporalKnowledgeGraph:
    """Build a temporal knowledge graph from an ``IncidentRecord`` and its revisions.

    When ``as_of_ts`` is provided, the incident is FIRST reconstructed strictly via
    ``reconstruct_incident_as_of(incident, as_of_ts)`` so zero future revision
    milestones, reasons, timestamps, statuses, financials, or evidence leak.
    """
    if as_of_ts is not None:
        incident = reconstruct_incident_as_of(incident, int(as_of_ts))
    kg = TemporalKnowledgeGraph()
    obs_ts = incident.first_observed_ts
    first_rev = incident.revisions[0] if incident.revisions else None
    first_rev_id = first_rev.revision_id if first_rev else "rev-001"
    latest_rev_id = incident.revisions[-1].revision_id if incident.revisions else first_rev_id
    latest_ts = incident.revisions[-1].timestamp_ts if incident.revisions else obs_ts

    # Derive initial status/hash strictly from rev-001 so early snapshots never leak future revisions
    initial_status = incident.status
    initial_record_sha256 = incident.record_sha256
    if first_rev is not None:
        rev_status = first_rev.changes.get("status")
        if isinstance(rev_status, str) and rev_status:
            initial_status = rev_status
        elif isinstance(rev_status, Mapping) and rev_status.get("from"):
            initial_status = str(rev_status["from"])
        if first_rev.record_sha256:
            initial_record_sha256 = first_rev.record_sha256

    # Map each evidence_id to the earliest revision that introduced or referenced it
    evidence_to_rev: dict[str, str] = {}
    for rev in sorted(incident.revisions, key=lambda r: (r.timestamp_ts, r.revision_id)):
        added = rev.changes.get("evidence_added")
        if isinstance(added, Sequence) and not isinstance(added, (str, bytes)):
            for eid in added:
                evidence_to_rev.setdefault(str(eid), rev.revision_id)
        for eid in rev.evidence_refs:
            evidence_to_rev.setdefault(str(eid), rev.revision_id)

    def _introducing_rev_id(ev_id: str, ev_ts: int) -> str:
        if ev_id in evidence_to_rev:
            return evidence_to_rev[ev_id]
        for rev in sorted(incident.revisions, key=lambda r: (r.timestamp_ts, r.revision_id)):
            if rev.timestamp_ts >= ev_ts:
                return rev.revision_id
        return first_rev_id

    inc_node_id = f"inc:{incident.incident_id}"
    kg.add_node(
        GraphNode(
            node_id=inc_node_id,
            node_type="incident",
            label=incident.title,
            created_at=obs_ts,
            provenance=incident.provenance,
            attributes={
                "incident_id": incident.incident_id,
                "protocol": incident.protocol,
                "chain": incident.chain,
                "status": initial_status,
                "provenance": incident.provenance,
                "record_sha256": initial_record_sha256,
            },
        )
    )

    proto_id = f"proto:{incident.chain}:{incident.protocol.lower().replace(' ', '_')}"
    kg.add_node(
        GraphNode(
            node_id=proto_id,
            node_type="protocol",
            label=incident.protocol,
            created_at=obs_ts,
            provenance=incident.provenance,
            attributes={"chain": incident.chain, "protocol": incident.protocol},
        )
    )
    kg.add_edge(
        GraphEdge(
            edge_id=_edge_id("affected", inc_node_id, proto_id, first_rev_id),
            source=inc_node_id,
            target=proto_id,
            edge_type="AFFECTED",
            valid_from=obs_ts,
            observed_at=obs_ts,
            confidence=1.0,
            provenance=incident.provenance,
            revision_id=first_rev_id,
            attributes={"chain": incident.chain},
        )
    )

    # Optional contract / tx metadata nodes
    contract_addr = incident.metadata.get("contract_address")
    if isinstance(contract_addr, str) and contract_addr.strip():
        c_id = f"contract:{incident.chain}:{contract_addr.lower()}"
        kg.add_node(
            GraphNode(
                node_id=c_id,
                node_type="contract",
                label=contract_addr.lower(),
                created_at=obs_ts,
                provenance=incident.provenance,
                attributes={"address": contract_addr.lower(), "chain": incident.chain},
            )
        )
        kg.add_edge(
            GraphEdge(
                edge_id=_edge_id("affected_contract", inc_node_id, c_id, first_rev_id),
                source=inc_node_id,
                target=c_id,
                edge_type="AFFECTED",
                valid_from=obs_ts,
                observed_at=obs_ts,
                confidence=1.0,
                provenance=incident.provenance,
                revision_id=first_rev_id,
            )
        )
        kg.add_edge(
            GraphEdge(
                edge_id=_edge_id("depends_proto_contract", proto_id, c_id, first_rev_id),
                source=proto_id,
                target=c_id,
                edge_type="DEPENDS_ON",
                valid_from=obs_ts,
                observed_at=obs_ts,
                confidence=0.95,
                provenance=incident.provenance,
                revision_id=first_rev_id,
            )
        )

    tx_hash = incident.metadata.get("tx_hash")
    if isinstance(tx_hash, str) and tx_hash.strip():
        tx_id = f"tx:{incident.chain}:{tx_hash.lower()}"
        kg.add_node(
            GraphNode(
                node_id=tx_id,
                node_type="transaction",
                label=tx_hash.lower()[:14] + "...",
                created_at=obs_ts,
                provenance=incident.provenance,
                attributes={"tx_hash": tx_hash.lower(), "chain": incident.chain, "block_number": incident.first_observed_block},
            )
        )
        kg.add_edge(
            GraphEdge(
                edge_id=_edge_id("tx_rel", inc_node_id, tx_id, first_rev_id),
                source=inc_node_id,
                target=tx_id,
                edge_type="DEPENDS_ON",
                valid_from=obs_ts,
                observed_at=obs_ts,
                confidence=1.0,
                provenance=incident.provenance,
                revision_id=first_rev_id,
            )
        )

    # Attack vector nodes & EXPLOITED_BY edges
    for vec in incident.attack_vectors:
        v_id = f"vec:{vec.vector_id}"
        kg.add_node(
            GraphNode(
                node_id=v_id,
                node_type="attack_vector",
                label=vec.definition.label,
                created_at=obs_ts,
                provenance="observatory.taxonomy",
                attributes={
                    "vector_id": vec.vector_id,
                    "severity_baseline": vec.definition.severity_baseline,
                },
            )
        )
        kg.add_edge(
            GraphEdge(
                edge_id=_edge_id("exploited_by", inc_node_id, v_id, first_rev_id),
                source=inc_node_id,
                target=v_id,
                edge_type="EXPLOITED_BY",
                valid_from=obs_ts,
                observed_at=obs_ts,
                confidence=vec.confidence,
                provenance=incident.provenance,
                revision_id=first_rev_id,
                attributes={
                    "primary": vec.primary,
                    "supporting_signals": list(vec.supporting_signals),
                    "uncertainty_reasons": list(vec.uncertainty_reasons),
                },
            )
        )

    # Evidence items: disclosures, accounting reports, recovery events, address transfers
    for ev in incident.evidence:
        ev_ts = ev.observed_at_ts
        ev_rev_id = _introducing_rev_id(ev.evidence_id, ev_ts)
        if ev.kind in {"external_disclosure", "disclosure", "external_claim", "news_report"}:
            d_id = f"disc:{ev.evidence_id}"
            kg.add_node(
                GraphNode(
                    node_id=d_id,
                    node_type="disclosure",
                    label=ev.summary[:80],
                    created_at=ev_ts,
                    provenance=ev.source,
                    attributes={"evidence_id": ev.evidence_id, "fact_type": ev.fact_type, "sha256": ev.sha256},
                )
            )
            kg.add_edge(
                GraphEdge(
                    edge_id=_edge_id("disclosed_by", inc_node_id, d_id, ev_rev_id),
                    source=inc_node_id,
                    target=d_id,
                    edge_type="DISCLOSED_BY",
                    valid_from=ev_ts,
                    observed_at=ev_ts,
                    confidence=0.9 if ev.fact_type == "on_chain_fact" else 0.6,
                    provenance=ev.source,
                    revision_id=ev_rev_id,
                )
            )
        elif ev.kind in {"dual_accounting_report", "accounting_report", "reconciliation"}:
            r_id = f"acct:{ev.evidence_id}"
            kg.add_node(
                GraphNode(
                    node_id=r_id,
                    node_type="accounting_report",
                    label=ev.summary[:80],
                    created_at=ev_ts,
                    provenance=ev.source,
                    attributes={"evidence_id": ev.evidence_id, "sha256": ev.sha256, "data": dict(ev.data)},
                )
            )
            kg.add_edge(
                GraphEdge(
                    edge_id=_edge_id("reconciled_by", inc_node_id, r_id, ev_rev_id),
                    source=inc_node_id,
                    target=r_id,
                    edge_type="RECONCILED_BY",
                    valid_from=ev_ts,
                    observed_at=ev_ts,
                    confidence=1.0 if ev.data.get("conserved", True) else 0.5,
                    provenance=ev.source,
                    revision_id=ev_rev_id,
                )
            )
        elif ev.kind in {"recovery_event", "whitehat_return", "funds_recovered"}:
            rec_id = f"rec:{ev.evidence_id}"
            kg.add_node(
                GraphNode(
                    node_id=rec_id,
                    node_type="recovery_event",
                    label=ev.summary[:80],
                    created_at=ev_ts,
                    provenance=ev.source,
                    attributes={"evidence_id": ev.evidence_id, "sha256": ev.sha256, "data": dict(ev.data)},
                )
            )
            kg.add_edge(
                GraphEdge(
                    edge_id=_edge_id("recovered_to", inc_node_id, rec_id, ev_rev_id),
                    source=inc_node_id,
                    target=rec_id,
                    edge_type="RECOVERED_TO",
                    valid_from=ev_ts,
                    observed_at=ev_ts,
                    confidence=1.0 if ev.fact_type == "on_chain_fact" else 0.7,
                    provenance=ev.source,
                    revision_id=ev_rev_id,
                )
            )

        # Optional transfer destination addresses embedded in evidence data
        dest = ev.data.get("destination_address") or ev.data.get("recipient")
        if isinstance(dest, str) and dest.startswith("0x") and len(dest) >= 10:
            addr_id = f"addr:{incident.chain}:{dest.lower()}"
            kg.add_node(
                GraphNode(
                    node_id=addr_id,
                    node_type="address",
                    label=dest.lower()[:12] + "...",
                    created_at=ev_ts,
                    provenance=ev.source,
                    attributes={"address": dest.lower(), "chain": incident.chain},
                )
            )
            kg.add_edge(
                GraphEdge(
                    edge_id=_edge_id("transferred_to", inc_node_id, addr_id, ev.evidence_id),
                    source=inc_node_id,
                    target=addr_id,
                    edge_type="TRANSFERRED_TO",
                    valid_from=ev_ts,
                    observed_at=ev_ts,
                    confidence=1.0 if ev.fact_type == "on_chain_fact" else 0.6,
                    provenance=ev.source,
                    revision_id=ev_rev_id,
                )
            )

    # Defensive actions attached at latest revision
    for act in incident.defensive_plan.actions:
        a_id = f"act:{incident.incident_id}:{act.action_id}"
        kg.add_node(
            GraphNode(
                node_id=a_id,
                node_type="defensive_action",
                label=act.title,
                created_at=latest_ts,
                provenance="observatory.defense_engine",
                attributes={
                    "action_id": act.action_id,
                    "priority": act.priority,
                    "category": act.category,
                },
            )
        )
        kg.add_edge(
            GraphEdge(
                edge_id=_edge_id("mitigated_by", inc_node_id, a_id, latest_rev_id),
                source=inc_node_id,
                target=a_id,
                edge_type="MITIGATED_BY",
                valid_from=latest_ts,
                observed_at=latest_ts,
                confidence=1.0,
                provenance="observatory.defense_engine",
                revision_id=latest_rev_id,
            )
        )

    # Track revision-level accounting updates as superseding RECONCILED_BY edges
    prev_acct_edge_id: str | None = None
    for rev in incident.revisions:
        if "financial_impact" in rev.changes:
            r_node_id = f"acct:{incident.incident_id}:{rev.revision_id}"
            kg.add_node(
                GraphNode(
                    node_id=r_node_id,
                    node_type="accounting_report",
                    label=f"Revision {rev.revision_id}: {rev.reason[:60]}",
                    created_at=rev.timestamp_ts,
                    provenance=rev.actor,
                    attributes={"revision_id": rev.revision_id, "changes": dict(rev.changes)},
                )
            )
            e_id = _edge_id("rev_reconcile", inc_node_id, r_node_id, rev.revision_id)
            kg.add_edge(
                GraphEdge(
                    edge_id=e_id,
                    source=inc_node_id,
                    target=r_node_id,
                    edge_type="RECONCILED_BY",
                    valid_from=rev.timestamp_ts,
                    observed_at=rev.timestamp_ts,
                    confidence=1.0,
                    provenance=rev.actor,
                    revision_id=rev.revision_id,
                    supersedes=prev_acct_edge_id,
                )
            )
            prev_acct_edge_id = e_id

    return kg


def build_corpus_graph(
    incidents: Iterable[IncidentRecord],
    *,
    add_similarity_edges: bool = True,
    as_of_ts: int | None = None,
) -> TemporalKnowledgeGraph:
    """Assemble a unified temporal knowledge graph across multiple incidents.

    When ``as_of_ts`` is provided, future incidents are excluded and retained
    incidents are reconstructed strictly as of ``as_of_ts``. Similarity edges
    always point backward in time using reconstructed candidate states as of
    ``newer.first_observed_ts`` so earlier snapshots never leak future facts.
    """
    kg = TemporalKnowledgeGraph()
    ordered_raw = sorted(incidents, key=lambda i: (i.first_observed_ts, i.incident_id))
    ordered: list[IncidentRecord] = []
    for inc in ordered_raw:
        if as_of_ts is not None:
            if inc.first_observed_ts > int(as_of_ts):
                continue
            inc = reconstruct_incident_as_of(inc, int(as_of_ts))
        ordered.append(inc)
        kg.merge(build_incident_graph(inc))

    if add_similarity_edges:
        for idx, inc in enumerate(ordered):
            if idx == 0:
                continue
            matches = kg.find_similar_incidents(
                inc,
                as_of_ts=inc.first_observed_ts,
                top_k=3,
                min_similarity=0.35,
                incidents=ordered[:idx],
            )
            rev_id = inc.revisions[0].revision_id if inc.revisions else "rev-001"
            for m in matches:
                src = f"inc:{inc.incident_id}"
                tgt = f"inc:{m.incident_id}"
                kg.add_edge(
                    GraphEdge(
                        edge_id=_edge_id("similar", src, tgt, rev_id),
                        source=src,
                        target=tgt,
                        edge_type="SIMILAR_TO",
                        valid_from=inc.first_observed_ts,
                        observed_at=inc.first_observed_ts,
                        confidence=m.similarity,
                        provenance="observatory.similarity",
                        revision_id=rev_id,
                        attributes={"shared_vectors": list(m.shared_vectors), "shared_signals": list(m.shared_signals)},
                    )
                )
    return kg
