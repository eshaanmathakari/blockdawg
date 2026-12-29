"""Deterministic, hash-seeded, disjoint protocol-family partitions for Phase 4.

Partitions the 100 real documented historical incidents from ``corpus/`` into:
  - ``dev`` (~50 incidents)
  - ``val`` (~20 incidents)
  - ``sealed`` (~30 incidents, hash-locked evaluation set)
  - ``prospective`` (0 incidents currently; explicit future post-cutoff schema
    with ``status="awaiting_prospective_incidents"``)

Hard invariant: zero ``protocol_family``, ``protocol``, ``incident_id``, or
shared on-chain entity overlap between ``dev``, ``val``, ``sealed``, and
``prospective``.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from decimal import Decimal
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from corpus.loader import load_corpus, load_manifest
from corpus.schema import canonical_json_bytes, sha256_bytes

PARTITION_SCHEMA_VERSION = "benchmark-partitions/1"
MANIFEST_SCHEMA_VERSION = "blind-benchmark-manifest/1"
DEFAULT_SEED = "blockdawg-v0.4-phase4-blind-benchmark"
BENCHMARK_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST_PATH = BENCHMARK_DIR / "manifest.json"

PARTITION_NAMES: tuple[str, ...] = ("dev", "val", "sealed", "prospective")
HISTORICAL_PARTITIONS: tuple[str, ...] = ("dev", "val", "sealed")
PARTITION_TARGETS: dict[str, int] = {
    "dev": 50,
    "val": 20,
    "sealed": 30,
}

PROSPECTIVE_CUTOFF_DATE = "2026-01-01"

CONTAMINATION_AND_PRETRAINING_LIMITATIONS: dict[str, Any] = {
    "historical_pretraining_exposure": True,
    "applies_to_partitions": ["dev", "val", "sealed"],
    "zero_contamination_partitions": ["prospective"],
    "summary": (
        "All 100 incidents in dev, val, and sealed are publicly disclosed historical "
        "incidents (2016-2025) that appear in public web sources and pretrained LLM "
        "training corpora. Therefore, dev, val, and sealed strictly evaluate "
        "evidence-grounding, citation discipline, exact financial reconciliation, "
        "abstention on documented evidence gaps, and temporal anti-leakage under "
        "chronological cutoffs — they do NOT provide zero-contamination generalization "
        "for pretrained language models. Only the prospective partition (post-2026-01-01 "
        "incidents observed contemporaneously) provides true zero-contamination evaluation."
    ),
    "mitigations_applied": [
        "Disjoint protocol_family, protocol, and shared-entity assignment across dev/val/sealed.",
        "Retrospective articles (is_retrospective=True or publication_time=None) strictly stripped from BenchmarkCaseInput.",
        "Future revisions and future evidence timestamps strictly withheld into GroundTruthBundle.",
        "Sealed partition hash-locked and gated behind acknowledge_sealed_eval=True.",
        "Explicit prospective partition schema reserved for post-2026-01-01 live incidents.",
    ],
}

PROSPECTIVE_PARTITION_TEMPLATE: dict[str, Any] = {
    "partition": "prospective",
    "status": "awaiting_prospective_incidents",
    "cutoff_date": PROSPECTIVE_CUTOFF_DATE,
    "count": 0,
    "incident_ids": [],
    "protocol_families": [],
    "sealed_after_observation": True,
    "eligibility_rules": [
        f"event_date >= {PROSPECTIVE_CUTOFF_DATE}",
        "Must record verified contemporaneous observation_time from DurableObserver or timestamped monitor.",
        "External disclosures must carry verified publication_time <= evaluation cutoff.",
        "Zero overlap with dev/val/sealed incident_ids, protocols, protocol_families, or on-chain addresses.",
        "Independent on-chain reconciliation required before entering financial_reconciliation_error denominator.",
    ],
    "required_record_fields": [
        "incident_id",
        "protocol",
        "protocol_family",
        "chain",
        "chain_id",
        "event_chronology.event_time",
        "event_chronology.observation_time",
        "event_chronology.earliest_verifiable_disclosure_time",
        "confirmed_blockchain_evidence",
        "independently_reconciled_amounts",
        "evidence_gaps",
        "revisions",
        "content_sha256",
    ],
}


def _normalize_token(value: str) -> str:
    return " ".join(value.strip().lower().split())


def _hash_rank(seed: str, key: str) -> str:
    return hashlib.sha256(f"{seed}:{key}".encode("utf-8")).hexdigest()


class _UnionFind:
    def __init__(self, items: Sequence[str]) -> None:
        self.parent: dict[str, str] = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if ra < rb:
            self.parent[rb] = ra
        else:
            self.parent[ra] = rb


def build_related_groups(records: Sequence[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group incidents that must stay in the same partition.

    Links incidents sharing any of:
      1. identical ``protocol_family``
      2. identical normalized ``protocol`` name
      3. shared on-chain evidence value (tx hash, contract, bridge, wallet, attacker)
      4. explicit ``related_incident_ids`` / ``metadata.related_incidents`` links
    """
    sorted_records = sorted(records, key=lambda r: str(r["incident_id"]))
    by_id: dict[str, dict[str, Any]] = {str(r["incident_id"]): dict(r) for r in sorted_records}
    uf = _UnionFind(list(by_id.keys()))

    family_owner: dict[str, str] = {}
    protocol_owner: dict[str, str] = {}
    onchain_owner: dict[str, str] = {}

    for iid, rec in by_id.items():
        pf = _normalize_token(str(rec["protocol_family"]))
        if pf in family_owner:
            uf.union(iid, family_owner[pf])
        else:
            family_owner[pf] = iid

        proto = _normalize_token(str(rec["protocol"]))
        if proto in protocol_owner:
            uf.union(iid, protocol_owner[proto])
        else:
            protocol_owner[proto] = iid

        for ev in rec.get("confirmed_blockchain_evidence") or ():
            val = _normalize_token(str(ev.get("value") or ""))
            if not val:
                continue
            key = f"{rec.get('chain_id')}:{val}"
            if key in onchain_owner:
                uf.union(iid, onchain_owner[key])
            else:
                onchain_owner[key] = iid

        explicit_links = list(rec.get("related_incident_ids") or ())
        meta = rec.get("metadata")
        if isinstance(meta, Mapping):
            explicit_links.extend(meta.get("related_incidents") or ())
        for other in explicit_links:
            other_id = str(other)
            if other_id in by_id:
                uf.union(iid, other_id)

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for iid, rec in by_id.items():
        root = uf.find(iid)
        groups[root].append(rec)

    ordered_groups: dict[str, list[dict[str, Any]]] = {}
    for root in sorted(groups.keys()):
        members = sorted(groups[root], key=lambda r: str(r["incident_id"]))
        group_key = "|".join(sorted({_normalize_token(str(m["protocol_family"])) for m in members}))
        # Guarantee uniqueness even if two unrelated groups could theoretically share text
        final_key = group_key if group_key not in ordered_groups else f"{group_key}#{root}"
        ordered_groups[final_key] = members
    return ordered_groups


def _assign_group_stratum(
    group_items: Sequence[tuple[str, list[dict[str, Any]]]],
    assignment: dict[str, str],
    counts: dict[str, int],
    target_caps: Mapping[str, int],
    seed: str,
) -> None:
    """Deterministically place groups into partitions honoring capacity targets."""
    ranked = sorted(
        group_items,
        key=lambda item: (-len(item[1]), _hash_rank(seed, item[0]), item[0]),
    )
    for gkey, members in ranked:
        size = len(members)
        # Prefer partitions with remaining capacity; break ties by largest deficit ratio then hash
        eligible = [p for p in HISTORICAL_PARTITIONS if counts[p] + size <= target_caps[p]]
        if not eligible:
            eligible = list(HISTORICAL_PARTITIONS)

        def _score(part: str) -> tuple[float, str]:
            cap = max(target_caps[part], 1)
            remaining_ratio = (cap - counts[part]) / cap
            # Higher remaining ratio first (negate for min()), tie-break deterministically
            return (-remaining_ratio, _hash_rank(f"{seed}:pick:{part}", gkey))

        chosen = min(eligible, key=_score)
        for rec in members:
            assignment[str(rec["incident_id"])] = chosen
        counts[chosen] += size


def assign_partitions(
    records: Sequence[Mapping[str, Any]],
    *,
    seed: str = DEFAULT_SEED,
    targets: Mapping[str, int] | None = None,
) -> dict[str, list[str]]:
    """Assign records deterministically to disjoint ``dev``/``val``/``sealed`` partitions.

    Stratifies multi-revision ``tier_10`` flagship groups and multi-incident
    protocol families before filling remaining singletons so each partition
    receives proportional coverage while hitting exact targets when group sizes
    permit (50 / 20 / 30 on the 100-incident corpus).
    """
    if not records:
        return {"dev": [], "val": [], "sealed": [], "prospective": []}

    total = len(records)
    if targets is None:
        if total == 100:
            caps = dict(PARTITION_TARGETS)
        else:
            dev_t = round(total * 0.50)
            val_t = round(total * 0.20)
            sealed_t = total - dev_t - val_t
            caps = {"dev": dev_t, "val": val_t, "sealed": sealed_t}
    else:
        caps = {p: int(targets[p]) for p in HISTORICAL_PARTITIONS}

    groups = build_related_groups(records)
    assignment: dict[str, str] = {}
    counts: dict[str, int] = {p: 0 for p in HISTORICAL_PARTITIONS}

    # Stratum 1: tier_10 / multi-revision groups (gives correction_latency coverage across all splits)
    tier10_groups = [
        (k, m)
        for k, m in groups.items()
        if any(r.get("tier") == "tier_10" or len(r.get("revisions") or ()) >= 2 for r in m)
    ]
    t10_ids = {k for k, _ in tier10_groups}

    # Stratum 2: multi-incident related groups (must remain whole)
    multi_groups = [(k, m) for k, m in groups.items() if k not in t10_ids and len(m) > 1]
    multi_ids = {k for k, _ in multi_groups}

    # Stratum 3: rare vectors (vector count <= 3 across corpus)
    vec_counts: Counter[str] = Counter()
    for r in records:
        for v in r.get("attack_vectors") or ():
            vec_counts[str(v)] += 1
    rare_vecs = {v for v, c in vec_counts.items() if c <= 3}
    rare_groups = [
        (k, m)
        for k, m in groups.items()
        if k not in t10_ids
        and k not in multi_ids
        and any(str(v) in rare_vecs for r in m for v in (r.get("attack_vectors") or ()))
    ]
    rare_ids = {k for k, _ in rare_groups}

    # Stratum 4: remaining groups
    rest_groups = [
        (k, m) for k, m in groups.items() if k not in t10_ids and k not in multi_ids and k not in rare_ids
    ]

    for stratum in (tier10_groups, multi_groups, rare_groups, rest_groups):
        if stratum:
            _assign_group_stratum(stratum, assignment, counts, caps, seed)

    result: dict[str, list[str]] = {p: [] for p in PARTITION_NAMES}
    for iid, part in sorted(assignment.items()):
        result[part].append(iid)
    for p in HISTORICAL_PARTITIONS:
        result[p].sort()
    return result


def compute_partition_sha256(
    incident_ids: Sequence[str],
    records_by_id: Mapping[str, Mapping[str, Any]],
) -> str:
    """Compute canonical SHA-256 lock over sorted ``(incident_id, content_sha256)`` pairs."""
    pairs = [
        {
            "incident_id": str(iid),
            "content_sha256": str(records_by_id[str(iid)]["content_sha256"]),
        }
        for iid in sorted(incident_ids)
    ]
    return sha256_bytes(canonical_json_bytes(pairs))


def verify_disjoint_partitions(
    partitions: Mapping[str, Sequence[str]],
    records: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Prove zero overlap across ``dev``, ``val``, ``sealed``, and ``prospective``."""
    by_id = {str(r["incident_id"]): r for r in records}
    errors: list[str] = []

    part_incidents: dict[str, set[str]] = {}
    part_families: dict[str, set[str]] = {}
    part_protocols: dict[str, set[str]] = {}
    part_onchain: dict[str, set[str]] = {}

    for pname in PARTITION_NAMES:
        iids = [str(x) for x in (partitions.get(pname) or ())]
        if len(iids) != len(set(iids)):
            errors.append(f"duplicate incident_id inside partition {pname!r}")
        part_incidents[pname] = set(iids)
        part_families[pname] = set()
        part_protocols[pname] = set()
        part_onchain[pname] = set()
        for iid in iids:
            if iid not in by_id:
                if pname == "prospective":
                    continue
                errors.append(f"partition {pname!r} references unknown incident_id {iid!r}")
                continue
            rec = by_id[iid]
            part_families[pname].add(_normalize_token(str(rec["protocol_family"])))
            part_protocols[pname].add(_normalize_token(str(rec["protocol"])))
            for ev in rec.get("confirmed_blockchain_evidence") or ():
                val = _normalize_token(str(ev.get("value") or ""))
                if val:
                    part_onchain[pname].add(f"{rec.get('chain_id')}:{val}")

    pairwise_incident_overlaps: dict[str, list[str]] = {}
    pairwise_family_overlaps: dict[str, list[str]] = {}
    pairwise_protocol_overlaps: dict[str, list[str]] = {}
    pairwise_onchain_overlaps: dict[str, list[str]] = {}

    names = list(PARTITION_NAMES)
    for i, a in enumerate(names):
        for b in names[i + 1 :]:
            pair_key = f"{a}__{b}"
            inc_ov = sorted(part_incidents[a] & part_incidents[b])
            fam_ov = sorted(part_families[a] & part_families[b])
            pro_ov = sorted(part_protocols[a] & part_protocols[b])
            onc_ov = sorted(part_onchain[a] & part_onchain[b])

            pairwise_incident_overlaps[pair_key] = inc_ov
            pairwise_family_overlaps[pair_key] = fam_ov
            pairwise_protocol_overlaps[pair_key] = pro_ov
            pairwise_onchain_overlaps[pair_key] = onc_ov

            if inc_ov:
                errors.append(f"incident overlap between {a} and {b}: {inc_ov}")
            if fam_ov:
                errors.append(f"protocol_family overlap between {a} and {b}: {fam_ov}")
            if pro_ov:
                errors.append(f"protocol overlap between {a} and {b}: {pro_ov}")
            if onc_ov:
                errors.append(f"on-chain evidence overlap between {a} and {b}: {onc_ov}")

    assigned_historical = set().union(*(part_incidents[p] for p in HISTORICAL_PARTITIONS))
    missing = sorted(set(by_id.keys()) - assigned_historical)
    if missing:
        errors.append(f"unassigned corpus incidents: {missing}")

    return {
        "ok": not errors,
        "errors": errors,
        "family_counts_by_partition": {p: len(part_families[p]) for p in PARTITION_NAMES},
        "incident_counts_by_partition": {p: len(part_incidents[p]) for p in PARTITION_NAMES},
        "pairwise_incident_overlaps": pairwise_incident_overlaps,
        "pairwise_family_overlaps": pairwise_family_overlaps,
        "pairwise_protocol_overlaps": pairwise_protocol_overlaps,
        "pairwise_onchain_overlaps": pairwise_onchain_overlaps,
    }


def _partition_summary(
    incident_ids: Sequence[str],
    records_by_id: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    families = sorted({_normalize_token(str(records_by_id[i]["protocol_family"])) for i in incident_ids})
    vec_counts: Counter[str] = Counter()
    chain_counts: Counter[str] = Counter()
    tier_counts: Counter[str] = Counter()
    multi_rev = 0
    onchain_pinned = 0
    reconciled_amounts = 0
    for iid in incident_ids:
        rec = records_by_id[iid]
        for v in rec.get("attack_vectors") or ():
            vec_counts[str(v)] += 1
        chain_counts[str(rec["chain"])] += 1
        tier_counts[str(rec["tier"])] += 1
        if len(rec.get("revisions") or ()) >= 2:
            multi_rev += 1
        if rec.get("confirmed_blockchain_evidence"):
            onchain_pinned += 1
        if rec.get("independently_reconciled_amounts", {}).get("confirmed_loss_usd_exact") is not None:
            reconciled_amounts += 1

    return {
        "count": len(incident_ids),
        "protocol_family_count": len(families),
        "protocol_families": families,
        "multi_revision_count": multi_rev,
        "onchain_evidence_incident_count": onchain_pinned,
        "reconciled_amount_incident_count": reconciled_amounts,
        "tier_counts": dict(sorted(tier_counts.items())),
        "chain_counts": dict(sorted(chain_counts.items())),
        "vector_counts": dict(sorted(vec_counts.items())),
        "partition_sha256": compute_partition_sha256(incident_ids, records_by_id),
        "incident_ids": list(sorted(incident_ids)),
    }


def build_benchmark_manifest(
    *,
    data_dir: Path | None = None,
    corpus_manifest_path: Path | None = None,
    seed: str = DEFAULT_SEED,
) -> dict[str, Any]:
    """Build the deterministic, SHA-256 pinned ``benchmark/manifest.json`` dict."""
    records = load_corpus(data_dir=data_dir)
    corpus_manifest = load_manifest(corpus_manifest_path)
    records_by_id = {str(r["incident_id"]): r for r in records}

    partitions = assign_partitions(records, seed=seed)
    disjoint_proof = verify_disjoint_partitions(partitions, records)
    if not disjoint_proof["ok"]:
        raise ValueError(f"Disjoint partition invariant violated: {disjoint_proof['errors']}")

    related_groups = build_related_groups(records)
    multi_member_groups = {
        k: [str(r["incident_id"]) for r in members]
        for k, members in related_groups.items()
        if len(members) > 1
    }

    part_block: dict[str, Any] = {}
    for pname in HISTORICAL_PARTITIONS:
        summary = _partition_summary(partitions[pname], records_by_id)
        summary["access_guard"] = (
            "acknowledge_sealed_eval=True required" if pname == "sealed" else "open"
        )
        part_block[pname] = summary

    prospective = dict(PROSPECTIVE_PARTITION_TEMPLATE)
    prospective["partition_sha256"] = sha256_bytes(canonical_json_bytes([]))
    part_block["prospective"] = prospective

    sealed_lock_sha256 = part_block["sealed"]["partition_sha256"]

    body: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "partition_schema_version": PARTITION_SCHEMA_VERSION,
        "seed": seed,
        "corpus_version": corpus_manifest.get("corpus_version"),
        "corpus_manifest_sha256": corpus_manifest.get("manifest_sha256"),
        "total_historical_incidents": len(records),
        "total_protocol_families": len(
            {_normalize_token(str(r["protocol_family"])) for r in records}
        ),
        "targets": dict(PARTITION_TARGETS),
        "related_multi_incident_groups": dict(sorted(multi_member_groups.items())),
        "partitions": part_block,
        "sealed_partition_lock_sha256": sealed_lock_sha256,
        "disjoint_protocol_family_proof": disjoint_proof,
        "contamination_and_pretraining_limitations": dict(CONTAMINATION_AND_PRETRAINING_LIMITATIONS),
    }
    body["manifest_sha256"] = sha256_bytes(canonical_json_bytes(body))
    return body


def compute_manifest_sha256(manifest: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 of a benchmark manifest excluding ``manifest_sha256``."""
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return sha256_bytes(canonical_json_bytes(body))


def write_benchmark_manifest(
    *,
    manifest_path: Path | None = None,
    data_dir: Path | None = None,
    corpus_manifest_path: Path | None = None,
    seed: str = DEFAULT_SEED,
) -> dict[str, Any]:
    """Generate and persist ``benchmark/manifest.json`` deterministically."""
    path = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
    manifest = build_benchmark_manifest(
        data_dir=data_dir,
        corpus_manifest_path=corpus_manifest_path,
        seed=seed,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def load_benchmark_manifest(manifest_path: Path | None = None) -> dict[str, Any]:
    """Load the persisted benchmark manifest JSON."""
    path = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Benchmark manifest at {path} must be a JSON object")
    return data


def verify_benchmark_manifest(
    *,
    manifest_path: Path | None = None,
    data_dir: Path | None = None,
    corpus_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Verify manifest hash pin, disjointness proof, sealed lock, and reproducibility."""
    errors: list[str] = []
    manifest = load_benchmark_manifest(manifest_path)
    stored_pin = manifest.get("manifest_sha256")
    computed_pin = compute_manifest_sha256(manifest)
    if stored_pin != computed_pin:
        errors.append(
            f"manifest_sha256 mismatch: stored={stored_pin!r}, computed={computed_pin!r}"
        )

    records = load_corpus(data_dir=data_dir)
    records_by_id = {str(r["incident_id"]): r for r in records}
    corpus_manifest = load_manifest(corpus_manifest_path)

    if manifest.get("corpus_manifest_sha256") != corpus_manifest.get("manifest_sha256"):
        errors.append(
            "corpus_manifest_sha256 mismatch between benchmark manifest and corpus manifest"
        )

    parts_obj = manifest.get("partitions") or {}
    part_ids = {p: list((parts_obj.get(p) or {}).get("incident_ids") or ()) for p in PARTITION_NAMES}
    disjoint = verify_disjoint_partitions(part_ids, records)
    if not disjoint["ok"]:
        errors.extend(disjoint["errors"])

    # Verify per-partition SHA-256 locks and sealed lock
    for pname in HISTORICAL_PARTITIONS:
        p_info = parts_obj.get(pname) or {}
        if any(iid not in records_by_id for iid in part_ids[pname]):
            errors.append(f"partition {pname!r} contains unknown incident IDs")
            continue
        recomputed_p_sha = compute_partition_sha256(part_ids[pname], records_by_id)
        if p_info.get("partition_sha256") != recomputed_p_sha:
            errors.append(f"partition {pname!r} SHA-256 mismatch")
        if pname == "sealed" and manifest.get("sealed_partition_lock_sha256") != recomputed_p_sha:
            errors.append("sealed_partition_lock_sha256 mismatch")

    # Verify prospective schema state
    prosp = parts_obj.get("prospective") or {}
    if prosp.get("status") not in {"awaiting_prospective_incidents", "active"}:
        errors.append(f"invalid prospective status: {prosp.get('status')!r}")

    # Verify deterministic reproducibility from seed
    seed = str(manifest.get("seed") or DEFAULT_SEED)
    expected_assign = assign_partitions(records, seed=seed)
    repro_ok = all(part_ids[p] == expected_assign[p] for p in HISTORICAL_PARTITIONS)
    if not repro_ok:
        errors.append("partition assignment does not reproduce from manifest seed")

    return {
        "ok": not errors,
        "errors": errors,
        "manifest_sha256": stored_pin,
        "computed_manifest_sha256": computed_pin,
        "sealed_partition_lock_sha256": manifest.get("sealed_partition_lock_sha256"),
        "reproducibility_ok": repro_ok,
        "disjoint_ok": disjoint["ok"],
        "counts": {p: len(part_ids[p]) for p in PARTITION_NAMES},
        "family_counts": disjoint["family_counts_by_partition"],
    }


def _decimal_ratio_str(num: int, den: int) -> str | None:
    if den == 0:
        return None
    return f"{(Decimal(num) / Decimal(den)):.6f}"
