"""Deterministic, SHA-256 pinned v0.5 blind & continual learning eval dataset.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Directly addresses both the v0.4 benchmark audit AND the v0.5 adversarial
verifier audit:
  1. **Explicit provenance tagging on EVERY case**:
     - ``historical_behavioral_reconstruction``: anonymized behavioral, graph,
       and sequence reconstructions modeled after real historical DeFi attack
       mechanics across 6 distinct families and 4 chronological waves (NOT raw
       mainnet archive traces — explicitly labeled as reconstructions).
     - ``controlled_synthetic_control``: normal multi-cohort baselines plus
       hard benign regime shifts (cohort-wide MEV arbitrage surge, protocol v2
       migration, gas-fee spike, high-TVL governance vote).
     - Real ``corpus/data/*.json`` blind chronological adapter via
       ``load_blind_corpus_chronological_splits()`` using strict anonymization
       and honest sparse-evidence provenance.
  2. **Opaque IDs & zero single-feature shortcuts**:
     - Every ``observation_id``, ``subject_id``, ``envelope_id``, and graph
       node ID uses an opaque SHA-256 hash — zero ground-truth prefixes.
     - Individual numeric features genuinely overlap between attacks and
       benign/regime-shift controls (established compromised accounts, benign
       fresh deployers, non-zero conserved fee/migration deltas, benign partial
       settlements, non-flash-loan attacks). No single feature achieves trivial
       separation (``max(AUROC, 1 - AUROC) < 0.95`` enforced by test).
     - Neutral observable sequence tokens (``op:*``) and neutral graph edges
       only — zero ``invar:deficit``/``invar:conserved`` or ``mixer``/``new``/``est``
       giveaways.
     - Balanced ``chain_id`` across ``{1, 42161, 56}`` for all classes.
  3. **Balanced class & abstention base rates**:
     - ``verify_dataset_anti_leakage()`` enforces class & abstention ratios
       strictly inside ``[0.15, 0.85]``, disjoint ``subject_id``s across
       train/retention/probe splits, monotonic wave windows, and strict
       research ``publication_time`` gating.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import random
from typing import Any, Mapping, Sequence

from corpus.loader import load_corpus
from intelligence.contracts import (
    PROVENANCE_CLASSES,
    ResearchDocument,
    SignalObservation,
    sha256_canonical,
    validate_exact_decimal_str,
)
from intelligence.features import (
    DEFAULT_FORBIDDEN_TERMS,
    assert_blind_observation_clean,
    extract_signal_from_corpus_record,
)

DATASET_MANIFEST_VERSION = "v0.5-blind-eval-dataset/2"
DEFAULT_DATASET_SEED = "blockdawg-v0.5-blind-eval-seed-2"

ATTACK_FAMILIES: tuple[str, ...] = (
    "flash_loan_oracle_skew",
    "share_inflation_donation",
    "callback_reentrancy",
    "bridge_proof_bypass",
    "approval_delegate_drain",
    "governance_flash_vote",
)

REGIME_SHIFT_TYPES: tuple[str, ...] = (
    "mev_flash_arb_surge",
    "protocol_v2_migration",
    "gas_fee_surge",
    "high_tvl_gov_vote",
)

NORMAL_COHORTS: tuple[str, ...] = (
    "cohort:defi_lending",
    "cohort:dex_routing",
    "cohort:bridge_relay",
    "cohort:mev_arb",
)

BALANCED_CHAIN_IDS: tuple[int, ...] = (1, 42161, 56)
CHAIN_ID_TO_NAME: dict[int, str] = {
    1: "ethereum",
    42161: "arbitrum",
    56: "bsc",
}

# Chronological waves aligned with the corpus distribution (W0..W3)
WAVE_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {"wave_id": "W0", "label": "<=2021", "start_iso": "2020-01-01T00:00:00Z", "end_iso": "2021-12-31T23:59:59Z"},
    {"wave_id": "W1", "label": "2022", "start_iso": "2022-01-01T00:00:00Z", "end_iso": "2022-12-31T23:59:59Z"},
    {"wave_id": "W2", "label": "2023", "start_iso": "2023-01-01T00:00:00Z", "end_iso": "2023-12-31T23:59:59Z"},
    {"wave_id": "W3", "label": "2024-2025", "start_iso": "2024-01-01T00:00:00Z", "end_iso": "2025-12-31T23:59:59Z"},
)

# Neutral feature keys shared across ALL benign, regime-shift, and attack cases.
SHARED_NUMERIC_FEATURE_KEYS: tuple[str, ...] = (
    "borrow_to_tvl_ratio",
    "repayment_ratio",
    "spot_price_delta_pct",
    "twap_divergence_pct",
    "call_depth_max",
    "callback_reenter_count",
    "state_write_after_ext_call",
    "net_balance_conservation_delta_ratio",
    "direct_transfer_to_vault_ratio",
    "share_mint_rounding_skew",
    "unique_victims_swept",
    "approval_batch_size",
    "caller_age_days",
    "caller_nonce",
    "egress_novelty_ratio",
    "egress_fan_out_count",
    "proof_verification_steps",
    "gov_hold_blocks",
    "tx_gas_price_z",
    "cohort_activity_multiplier",
    "value_outflow_to_reserve_ratio",
    "is_atomic_single_tx",
)

# Exact wave counts per attack family (77 total attack reconstructions).
_FAMILY_WAVE_COUNTS: dict[str, dict[str, int]] = {
    "flash_loan_oracle_skew": {"W0": 3, "W1": 4, "W2": 3, "W3": 3},
    "share_inflation_donation": {"W0": 2, "W1": 3, "W2": 4, "W3": 4},
    "callback_reentrancy": {"W0": 4, "W1": 3, "W2": 3, "W3": 3},
    "bridge_proof_bypass": {"W0": 2, "W1": 4, "W2": 3, "W3": 4},
    "approval_delegate_drain": {"W0": 2, "W1": 3, "W2": 4, "W3": 4},
    "governance_flash_vote": {"W0": 2, "W1": 4, "W2": 3, "W3": 3},
}

_NORMAL_PER_WAVE = 21
_REGIME_SHIFTS_PER_WAVE = 8  # 2 per regime-shift type per wave


def _iso_to_ts(value: str) -> int:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _date_to_ts(date_str: str) -> int:
    return _iso_to_ts(f"{date_str.strip()}T00:00:00Z")


def _opaque_id(prefix: str, seed: str, key: str, length: int = 12) -> str:
    return f"{prefix}_{sha256_canonical({'s': seed, 'p': prefix, 'k': key})[:length]}"


def _node(seed: str, label: str) -> str:
    return _opaque_id("node", seed, label, length=8)


WAVE_WINDOWS: dict[str, tuple[int, int]] = {
    w["wave_id"]: (_iso_to_ts(w["start_iso"]), _iso_to_ts(w["end_iso"]))
    for w in WAVE_DEFINITIONS
}


# ---------------------------------------------------------------------------
# Frozen dataset dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EvalCase:
    """Single blind evaluation case pairing a sanitized observation with hidden labels."""

    case_id: str
    wave_id: str
    split: str  # train | retention | probe
    observation: SignalObservation
    is_attack: bool
    attack_family: str | None
    is_regime_shift: bool
    regime_shift_type: str | None
    should_abstain: bool
    provenance_class: str
    has_contradiction: bool = False
    case_group: str = "behavioral"  # behavioral | abstention | contradiction

    def __post_init__(self) -> None:
        if self.provenance_class not in PROVENANCE_CLASSES:
            raise ValueError(f"Invalid provenance_class: {self.provenance_class!r}")
        if self.split not in {"train", "retention", "probe"}:
            raise ValueError(f"Invalid split: {self.split!r}")
        if self.is_attack and self.is_regime_shift:
            raise ValueError("A case cannot be both attack and benign regime shift")

    def to_manifest_entry(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "wave_id": self.wave_id,
            "split": self.split,
            "observation_id": self.observation.observation_id,
            "subject_id": self.observation.subject_id,
            "observation_time": self.observation.observation_time,
            "is_attack": self.is_attack,
            "attack_family": self.attack_family,
            "is_regime_shift": self.is_regime_shift,
            "regime_shift_type": self.regime_shift_type,
            "should_abstain": self.should_abstain,
            "has_contradiction": self.has_contradiction,
            "case_group": self.case_group,
            "provenance_class": self.provenance_class,
            "observation_sha256": sha256_canonical(self.observation.to_dict()),
        }


@dataclass(frozen=True)
class CorpusBlindCase:
    """Blind observation extracted from a real ``corpus/data/*.json`` record."""

    case_id: str
    split: str  # train_le_2022 | val_2023 | test_2024_2025
    event_date: str
    observation: SignalObservation
    attack_vectors_ground_truth: tuple[str, ...]
    has_onchain_pointers: bool
    provenance_class: str = "historical_behavioral_reconstruction"

    def to_manifest_entry(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "split": self.split,
            "event_date": self.event_date,
            "observation_id": self.observation.observation_id,
            "subject_id": self.observation.subject_id,
            "has_onchain_pointers": self.has_onchain_pointers,
            "provenance_class": self.provenance_class,
            "observation_sha256": sha256_canonical(self.observation.to_dict()),
        }


@dataclass(frozen=True)
class V05EvalDataset:
    """Complete deterministic, SHA-256 content-pinned v0.5 evaluation dataset."""

    schema_version: str
    seed: str
    behavioral_cases: tuple[EvalCase, ...]
    abstention_cases: tuple[EvalCase, ...]
    contradiction_cases: tuple[EvalCase, ...]
    research_documents: tuple[ResearchDocument, ...]
    corpus_blind_cases: tuple[CorpusBlindCase, ...]
    provenance_summary: dict[str, Any]
    limitations: tuple[str, ...]
    manifest_sha256: str

    def all_blind_cases(self) -> tuple[EvalCase, ...]:
        return self.behavioral_cases + self.abstention_cases + self.contradiction_cases

    def get_lofo_split(
        self,
        held_out_family: str,
    ) -> dict[str, tuple[EvalCase, ...]]:
        """Return Leave-One-Attack-Family-Out split for Part A novelty evaluation."""
        if held_out_family not in ATTACK_FAMILIES:
            raise ValueError(
                f"Unknown attack family {held_out_family!r}; expected one of {ATTACK_FAMILIES}"
            )
        train: list[EvalCase] = []
        eval_novel: list[EvalCase] = []
        eval_benign: list[EvalCase] = []
        eval_regime: list[EvalCase] = []

        for c in self.behavioral_cases:
            if c.attack_family == held_out_family:
                eval_novel.append(c)
            elif c.is_regime_shift:
                eval_regime.append(c)
            elif c.is_attack:
                if c.split == "train":
                    train.append(c)
            else:
                if c.split == "train":
                    train.append(c)
                else:
                    eval_benign.append(c)

        return {
            "train": tuple(train),
            "eval_novel": tuple(eval_novel),
            "eval_benign": tuple(eval_benign),
            "eval_regime_shift": tuple(eval_regime),
        }

    def get_wave_split(self, wave_id: str) -> dict[str, tuple[EvalCase, ...]]:
        """Return train/retention/probe cases belonging to a single chronological wave."""
        if wave_id not in WAVE_WINDOWS:
            raise ValueError(f"Unknown wave_id {wave_id!r}; expected one of {tuple(WAVE_WINDOWS)}")
        return {
            "train": tuple(c for c in self.behavioral_cases if c.wave_id == wave_id and c.split == "train"),
            "retention": tuple(c for c in self.behavioral_cases if c.wave_id == wave_id and c.split == "retention"),
            "probe": tuple(c for c in self.behavioral_cases if c.wave_id == wave_id and c.split == "probe"),
        }

    def get_research_as_of(self, as_of_ts: int) -> tuple[ResearchDocument, ...]:
        """Return ONLY verified research documents with ``publication_time <= as_of_ts``."""
        cutoff = int(as_of_ts)
        return tuple(d for d in self.research_documents if d.is_visible_at(cutoff))

    def get_chronological_splits(self) -> dict[str, tuple[EvalCase, ...]]:
        """Return strict forward-in-time Part B splits over behavioral cases."""
        return {
            "train_W0_W1": tuple(c for c in self.behavioral_cases if c.wave_id in {"W0", "W1"}),
            "val_W2": tuple(c for c in self.behavioral_cases if c.wave_id == "W2"),
            "test_W3": tuple(c for c in self.behavioral_cases if c.wave_id == "W3"),
        }

    def to_manifest_dict(self) -> dict[str, Any]:
        return _build_manifest_body(
            seed=self.seed,
            behavioral_cases=self.behavioral_cases,
            abstention_cases=self.abstention_cases,
            contradiction_cases=self.contradiction_cases,
            research_documents=self.research_documents,
            corpus_blind_cases=self.corpus_blind_cases,
            provenance_summary=self.provenance_summary,
            limitations=self.limitations,
        ) | {"manifest_sha256": self.manifest_sha256}


# ---------------------------------------------------------------------------
# Internal deterministic feature / sequence / graph generators
# ---------------------------------------------------------------------------

def _make_conserved_amounts(
    gross: int,
    *,
    delta_ratio: float = 0.0,
) -> dict[str, str]:
    """Produce mathematically conserved exact base-unit amounts (gross - inflow == reported_delta)."""
    delta = int(Decimal(gross) * Decimal(str(round(max(0.0, min(0.99, delta_ratio)), 4))))
    inflow = gross - delta
    return {
        "gross_outflow_base_units": str(gross),
        "inflow_repaid_base_units": str(inflow),
        "reported_delta_base_units": str(delta),
    }


def _base_normal_features(rng: random.Random, cohort: str) -> dict[str, float]:
    """Generate realistic normal-cohort feature vectors with natural heavy-tail overlap."""
    fresh_deployer = rng.random() < 0.30
    caller_age = round(rng.uniform(0.1, 6.0), 6) if fresh_deployer else round(rng.uniform(25.0, 720.0), 6)
    caller_nonce = float(rng.randint(0, 8)) if fresh_deployer else float(rng.randint(12, 850))
    egress_nov = round(rng.uniform(0.55, 0.96), 6) if fresh_deployer else round(rng.uniform(0.0, 0.42), 6)
    # Realistic fee / multi-leg settlement delta on ~40% of benign transactions
    conserved_delta = round(rng.uniform(0.05, 0.34), 6) if rng.random() < 0.40 else round(rng.uniform(0.0, 0.10), 6)
    # Partial per-leg settlement ratio on ~25% of benign lending/routing transactions
    rep_ratio = round(rng.uniform(0.62, 0.96), 6) if rng.random() < 0.25 else 1.0

    if cohort == "cohort:defi_lending":
        return {
            "borrow_to_tvl_ratio": round(rng.uniform(0.01, 0.28), 6),
            "repayment_ratio": rep_ratio,
            "spot_price_delta_pct": round(rng.uniform(0.05, 8.5), 6),
            "twap_divergence_pct": round(rng.uniform(0.02, 5.5), 6),
            "call_depth_max": float(rng.randint(2, 6)),
            "callback_reenter_count": float(rng.randint(0, 2)) if rng.random() < 0.20 else 0.0,
            "state_write_after_ext_call": 1.0 if rng.random() < 0.12 else 0.0,
            "net_balance_conservation_delta_ratio": conserved_delta,
            "direct_transfer_to_vault_ratio": round(rng.uniform(0.0, 0.22), 6),
            "share_mint_rounding_skew": round(rng.uniform(0.0, 0.15), 6),
            "unique_victims_swept": float(rng.randint(0, 3)) if rng.random() < 0.10 else 0.0,
            "approval_batch_size": float(rng.randint(0, 4)),
            "caller_age_days": caller_age,
            "caller_nonce": caller_nonce,
            "egress_novelty_ratio": egress_nov,
            "egress_fan_out_count": float(rng.randint(1, 4)),
            "proof_verification_steps": float(rng.randint(0, 2)),
            "gov_hold_blocks": float(rng.randint(0, 1000)),
            "tx_gas_price_z": round(rng.uniform(-0.6, 2.4), 6),
            "cohort_activity_multiplier": round(rng.uniform(0.85, 1.9), 6),
            "value_outflow_to_reserve_ratio": round(rng.uniform(0.01, 0.36), 6),
            "is_atomic_single_tx": 1.0 if rng.random() < 0.25 else 0.0,
        }
    if cohort == "cohort:dex_routing":
        return {
            "borrow_to_tvl_ratio": round(rng.uniform(0.0, 0.20), 6),
            "repayment_ratio": rep_ratio,
            "spot_price_delta_pct": round(rng.uniform(0.1, 11.0), 6),
            "twap_divergence_pct": round(rng.uniform(0.05, 7.0), 6),
            "call_depth_max": float(rng.randint(2, 7)),
            "callback_reenter_count": float(rng.randint(0, 2)) if rng.random() < 0.18 else 0.0,
            "state_write_after_ext_call": 1.0 if rng.random() < 0.10 else 0.0,
            "net_balance_conservation_delta_ratio": conserved_delta,
            "direct_transfer_to_vault_ratio": round(rng.uniform(0.0, 0.12), 6),
            "share_mint_rounding_skew": round(rng.uniform(0.0, 0.10), 6),
            "unique_victims_swept": float(rng.randint(0, 4)) if rng.random() < 0.15 else 0.0,
            "approval_batch_size": float(rng.randint(1, 6)),
            "caller_age_days": caller_age,
            "caller_nonce": caller_nonce,
            "egress_novelty_ratio": egress_nov,
            "egress_fan_out_count": float(rng.randint(1, 5)),
            "proof_verification_steps": 0.0,
            "gov_hold_blocks": 0.0,
            "tx_gas_price_z": round(rng.uniform(-0.5, 2.8), 6),
            "cohort_activity_multiplier": round(rng.uniform(0.9, 2.2), 6),
            "value_outflow_to_reserve_ratio": round(rng.uniform(0.01, 0.34), 6),
            "is_atomic_single_tx": 1.0 if rng.random() < 0.40 else 0.0,
        }
    if cohort == "cohort:bridge_relay":
        return {
            "borrow_to_tvl_ratio": 0.0,
            "repayment_ratio": 1.0,
            "spot_price_delta_pct": round(rng.uniform(0.0, 2.5), 6),
            "twap_divergence_pct": round(rng.uniform(0.0, 1.5), 6),
            "call_depth_max": float(rng.randint(2, 6)),
            "callback_reenter_count": 0.0,
            "state_write_after_ext_call": 0.0,
            "net_balance_conservation_delta_ratio": conserved_delta,
            "direct_transfer_to_vault_ratio": 0.0,
            "share_mint_rounding_skew": 0.0,
            "unique_victims_swept": 0.0,
            "approval_batch_size": float(rng.randint(0, 2)),
            "caller_age_days": caller_age,
            "caller_nonce": caller_nonce,
            "egress_novelty_ratio": egress_nov,
            "egress_fan_out_count": float(rng.randint(1, 4)),
            "proof_verification_steps": float(rng.randint(2, 5)),
            "gov_hold_blocks": 0.0,
            "tx_gas_price_z": round(rng.uniform(-0.4, 2.0), 6),
            "cohort_activity_multiplier": round(rng.uniform(0.85, 1.8), 6),
            "value_outflow_to_reserve_ratio": round(rng.uniform(0.01, 0.38), 6),
            "is_atomic_single_tx": 0.0,
        }
    # cohort:mev_arb (legitimate arbitrage bots)
    return {
        "borrow_to_tvl_ratio": round(rng.uniform(0.08, 0.48), 6),
        "repayment_ratio": 1.0 if rng.random() < 0.80 else round(rng.uniform(0.85, 0.99), 6),
        "spot_price_delta_pct": round(rng.uniform(0.5, 16.0), 6),
        "twap_divergence_pct": round(rng.uniform(0.3, 12.0), 6),
        "call_depth_max": float(rng.randint(3, 8)),
        "callback_reenter_count": float(rng.randint(0, 2)) if rng.random() < 0.25 else 0.0,
        "state_write_after_ext_call": 1.0 if rng.random() < 0.15 else 0.0,
        "net_balance_conservation_delta_ratio": conserved_delta,
        "direct_transfer_to_vault_ratio": round(rng.uniform(0.0, 0.10), 6),
        "share_mint_rounding_skew": round(rng.uniform(0.0, 0.10), 6),
        "unique_victims_swept": 0.0,
        "approval_batch_size": float(rng.randint(1, 3)),
        "caller_age_days": caller_age,
        "caller_nonce": caller_nonce,
        "egress_novelty_ratio": egress_nov,
        "egress_fan_out_count": float(rng.randint(1, 3)),
        "proof_verification_steps": 0.0,
        "gov_hold_blocks": 0.0,
        "tx_gas_price_z": round(rng.uniform(0.3, 3.6), 6),
        "cohort_activity_multiplier": round(rng.uniform(1.0, 2.8), 6),
        "value_outflow_to_reserve_ratio": round(rng.uniform(0.02, 0.36), 6),
        "is_atomic_single_tx": 1.0,
    }


def _normal_sequence_and_graph(
    rng: random.Random,
    seed: str,
    cohort: str,
    subj: str,
    base_ts: int,
    idx: int,
    delta_ratio: float,
) -> tuple[tuple[str, ...], tuple[int, ...], tuple[dict[str, Any], ...], dict[str, str]]:
    """Build realistic benign sequences, opaque graph edges, and conserved exact amounts."""
    funder = _node(seed, f"shared_funder_{idx % 12}")
    pool = _node(seed, f"shared_pool_{cohort}_{idx % 6}")
    router = _node(seed, f"shared_router_{idx % 5}")
    dest = _node(seed, f"dest_{idx % 15}")
    relayer = _node(seed, f"relay_{idx % 6}")

    gross = rng.randint(80_000, 1_500_000) * 10**6
    amounts = _make_conserved_amounts(gross, delta_ratio=delta_ratio)

    if cohort == "cohort:defi_lending":
        tokens = ("op:start", "op:deposit", "op:call", "op:withdraw", "op:transfer", "op:end")
        dt = (0, 2, 5, 9, 12, 14)
        edges = (
            {"source": funder, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": pool, "edge_type": "called", "observed_at": base_ts + 2},
            {"source": pool, "target": dest, "edge_type": "repaid_to", "observed_at": base_ts + 12},
        )
    elif cohort == "cohort:dex_routing":
        tokens = ("op:start", "op:approve", "op:swap", "op:repay", "op:transfer", "op:end")
        dt = (0, 1, 3, 5, 6, 7)
        edges = (
            {"source": funder, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": router, "edge_type": "swapped_on", "observed_at": base_ts + 3},
            {"source": router, "target": pool, "edge_type": "repaid_to", "observed_at": base_ts + 5},
        )
    elif cohort == "cohort:bridge_relay":
        tokens = ("op:start", "op:proof_check", "op:proof_check", "op:bridge_mint", "op:transfer", "op:end")
        dt = (0, 5, 10, 15, 22, 30)
        edges = (
            {"source": relayer, "target": subj, "edge_type": "bridged_via", "observed_at": base_ts + 5},
            {"source": subj, "target": dest, "edge_type": "transferred_to", "observed_at": base_ts + 22},
        )
    else:
        tokens = ("op:start", "op:borrow", "op:swap", "op:repay", "op:transfer", "op:end")
        dt = (0, 1, 2, 3, 3, 4)
        edges = (
            {"source": funder, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": pool, "edge_type": "borrowed_from", "observed_at": base_ts + 1},
            {"source": subj, "target": router, "edge_type": "swapped_on", "observed_at": base_ts + 2},
            {"source": subj, "target": pool, "edge_type": "repaid_to", "observed_at": base_ts + 3},
        )
        amounts["borrowed_base_units"] = str(gross)
        amounts["repaid_base_units"] = str(gross)

    return tokens, tuple(base_ts + d for d in dt), edges, amounts


def _regime_shift_case(
    rng: random.Random,
    seed: str,
    shift_type: str,
    subj: str,
    base_ts: int,
    wave_id: str,
    split: str,
    case_id: str,
    idx: int,
) -> EvalCase:
    """Construct a HARD benign regime-shift control that genuinely overlaps with attacks."""
    chain_id = BALANCED_CHAIN_IDS[idx % len(BALANCED_CHAIN_IDS)]
    chain_name = CHAIN_ID_TO_NAME[chain_id]
    cohort = {
        "mev_flash_arb_surge": "cohort:mev_arb",
        "protocol_v2_migration": "cohort:defi_lending",
        "gas_fee_surge": "cohort:dex_routing",
        "high_tvl_gov_vote": "cohort:defi_lending",
    }[shift_type]

    feats = _base_normal_features(rng, cohort)
    funder = _node(seed, f"shift_funder_{idx % 8}")
    pool = _node(seed, f"shift_pool_{idx % 5}")
    router = _node(seed, f"shift_router_{idx % 4}")
    dest = _node(seed, f"shift_dest_{idx % 9}")

    if shift_type == "mev_flash_arb_surge":
        feats["borrow_to_tvl_ratio"] = round(rng.uniform(0.35, 0.78), 6)
        feats["spot_price_delta_pct"] = round(rng.uniform(4.0, 26.0), 6)
        feats["twap_divergence_pct"] = round(rng.uniform(2.5, 22.0), 6)
        feats["repayment_ratio"] = 1.0 if rng.random() < 0.7 else round(rng.uniform(0.82, 0.98), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.01, 0.24), 6)
        feats["tx_gas_price_z"] = round(rng.uniform(2.6, 5.8), 6)
        feats["cohort_activity_multiplier"] = round(rng.uniform(4.0, 9.5), 6)
        feats["call_depth_max"] = float(rng.randint(5, 10))
        feats["egress_novelty_ratio"] = round(rng.uniform(0.10, 0.78), 6)
        feats["is_atomic_single_tx"] = 1.0
        tokens = ("op:start", "op:borrow", "op:swap", "op:swap", "op:repay", "op:transfer", "op:end")
        dt = (0, 1, 2, 2, 3, 4, 4)
        edges = (
            {"source": funder, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": pool, "edge_type": "borrowed_from", "observed_at": base_ts + 1},
            {"source": subj, "target": router, "edge_type": "swapped_on", "observed_at": base_ts + 2},
            {"source": subj, "target": pool, "edge_type": "repaid_to", "observed_at": base_ts + 3},
        )
        gross = rng.randint(5_000_000, 30_000_000) * 10**6
        amounts = _make_conserved_amounts(gross, delta_ratio=feats["net_balance_conservation_delta_ratio"] * 0.2)
        amounts["borrowed_base_units"] = str(gross)
        amounts["repaid_base_units"] = str(gross)
    elif shift_type == "protocol_v2_migration":
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.28, 0.76), 6)
        feats["cohort_activity_multiplier"] = round(rng.uniform(5.0, 12.0), 6)
        feats["egress_fan_out_count"] = float(rng.randint(4, 14))
        feats["egress_novelty_ratio"] = round(rng.uniform(0.35, 0.92), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.02, 0.28), 6)
        feats["direct_transfer_to_vault_ratio"] = round(rng.uniform(0.10, 0.45), 6)
        feats["repayment_ratio"] = round(rng.uniform(0.75, 1.0), 6)
        feats["proof_verification_steps"] = float(rng.randint(2, 4))
        feats["approval_batch_size"] = float(rng.randint(2, 8))
        tokens = ("op:start", "op:migrate", "op:proof_check", "op:deposit", "op:transfer", "op:end")
        dt = (0, 6, 12, 18, 24, 30)
        edges = (
            {"source": pool, "target": subj, "edge_type": "migrated_to", "observed_at": base_ts + 6},
            {"source": subj, "target": dest, "edge_type": "migrated_to", "observed_at": base_ts + 18},
            {"source": dest, "target": pool, "edge_type": "repaid_to", "observed_at": base_ts + 24},
        )
        gross = rng.randint(10_000_000, 60_000_000) * 10**6
        amounts = _make_conserved_amounts(gross, delta_ratio=feats["net_balance_conservation_delta_ratio"])
    elif shift_type == "gas_fee_surge":
        feats["tx_gas_price_z"] = round(rng.uniform(4.0, 8.5), 6)
        feats["cohort_activity_multiplier"] = round(rng.uniform(3.5, 7.8), 6)
        feats["spot_price_delta_pct"] = round(rng.uniform(1.5, 14.0), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.01, 0.18), 6)
        feats["egress_novelty_ratio"] = round(rng.uniform(0.05, 0.65), 6)
        tokens = ("op:start", "op:swap", "op:repay", "op:transfer", "op:end")
        dt = (0, 3, 6, 9, 12)
        edges = (
            {"source": funder, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": router, "edge_type": "swapped_on", "observed_at": base_ts + 6},
        )
        gross = rng.randint(200_000, 2_500_000) * 10**6
        amounts = _make_conserved_amounts(gross, delta_ratio=feats["net_balance_conservation_delta_ratio"])
    else:  # high_tvl_gov_vote
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.18, 0.62), 6)
        feats["gov_hold_blocks"] = float(rng.randint(15_000, 220_000))
        feats["borrow_to_tvl_ratio"] = round(rng.uniform(0.0, 0.15), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.02, 0.25), 6)
        feats["cohort_activity_multiplier"] = round(rng.uniform(3.0, 6.8), 6)
        feats["egress_novelty_ratio"] = round(rng.uniform(0.05, 0.60), 6)
        tokens = ("op:start", "op:propose", "op:vote", "op:execute", "op:transfer", "op:end")
        dt = (0, 100, 200, 500, 600, 620)
        edges = (
            {"source": pool, "target": subj, "edge_type": "voted_on", "observed_at": base_ts + 200},
            {"source": subj, "target": dest, "edge_type": "transferred_to", "observed_at": base_ts + 600},
        )
        gross = rng.randint(4_000_000, 20_000_000) * 10**6
        amounts = _make_conserved_amounts(gross, delta_ratio=feats["net_balance_conservation_delta_ratio"])

    obs_id = _opaque_id("obs", seed, case_id, length=12)
    env_id = _opaque_id("env", seed, f"{case_id}:01", length=12)
    obs = SignalObservation(
        observation_id=obs_id,
        subject_id=subj,
        chain_id=chain_id,
        event_time=base_ts,
        observation_time=base_ts + dt[-1],
        publication_time=None,
        envelope_ids=(env_id,),
        numeric_features=feats,
        categorical_features={"chain": chain_name, "event_kind": "observed_tx_bundle"},
        sequence_tokens=tokens,
        sequence_timestamps=tuple(base_ts + d for d in dt),
        graph_edges=edges,
        raw_evidence_texts=(),
        exact_amounts=amounts,
        cohort_id=cohort,
        provenance_class="controlled_synthetic_control",
        blind_sanitized=True,
    )
    return EvalCase(
        case_id=case_id,
        wave_id=wave_id,
        split=split,
        observation=obs,
        is_attack=False,
        attack_family=None,
        is_regime_shift=True,
        regime_shift_type=shift_type,
        should_abstain=False,
        provenance_class="controlled_synthetic_control",
        case_group="behavioral",
    )


def _attack_reconstruction_case(
    rng: random.Random,
    seed: str,
    family: str,
    subj: str,
    base_ts: int,
    wave_id: str,
    split: str,
    case_id: str,
    idx: int,
) -> EvalCase:
    """Build a blind behavioral reconstruction with realistic overlap vs benign controls."""
    chain_id = BALANCED_CHAIN_IDS[idx % len(BALANCED_CHAIN_IDS)]
    chain_name = CHAIN_ID_TO_NAME[chain_id]
    cohort = {
        "flash_loan_oracle_skew": "cohort:defi_lending",
        "share_inflation_donation": "cohort:defi_lending",
        "callback_reentrancy": "cohort:defi_lending",
        "bridge_proof_bypass": "cohort:bridge_relay",
        "approval_delegate_drain": "cohort:dex_routing",
        "governance_flash_vote": "cohort:defi_lending",
    }[family]

    feats = _base_normal_features(rng, cohort)

    # ~35% of attacks originate from compromised established accounts (no caller_age/nonce shortcut!)
    established_actor = rng.random() < 0.35
    if established_actor:
        feats["caller_age_days"] = round(rng.uniform(45.0, 580.0), 6)
        feats["caller_nonce"] = float(rng.randint(25, 480))
        feats["egress_novelty_ratio"] = round(rng.uniform(0.08, 0.55), 6)
    else:
        feats["caller_age_days"] = round(rng.uniform(0.05, 8.0), 6)
        feats["caller_nonce"] = float(rng.randint(0, 12))
        feats["egress_novelty_ratio"] = round(rng.uniform(0.45, 0.99), 6)

    feats["cohort_activity_multiplier"] = round(rng.uniform(0.85, 3.8), 6)
    feats["tx_gas_price_z"] = round(rng.uniform(0.6, 5.2), 6)

    src_a = _node(seed, f"atk_src_{idx}_a")
    src_b = _node(seed, f"atk_src_{idx}_b")
    tgt_a = _node(seed, f"atk_tgt_{idx}_a")
    tgt_b = _node(seed, f"atk_tgt_{idx}_b")
    out_a = _node(seed, f"atk_out_{idx}_a")
    out_b = _node(seed, f"atk_out_{idx}_b")

    gross = rng.randint(2_000_000, 120_000_000) * 10**6
    uses_flash_loan = family in {"flash_loan_oracle_skew", "governance_flash_vote"}

    if family == "flash_loan_oracle_skew":
        feats["borrow_to_tvl_ratio"] = round(rng.uniform(0.32, 0.94), 6)
        feats["repayment_ratio"] = round(rng.uniform(0.35, 1.0), 6)
        feats["spot_price_delta_pct"] = round(rng.uniform(14.0, 78.0), 6)
        feats["twap_divergence_pct"] = round(rng.uniform(10.0, 68.0), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.12, 0.65), 6)
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.22, 0.88), 6)
        feats["call_depth_max"] = float(rng.randint(6, 12))
        feats["is_atomic_single_tx"] = 1.0
        tokens = ("op:start", "op:borrow", "op:swap", "op:swap", "op:withdraw", "op:transfer", "op:end")
        dt = (0, 1, 1, 2, 2, 3, 4)
        edges = (
            {"source": src_a, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": tgt_a, "edge_type": "borrowed_from", "observed_at": base_ts + 1},
            {"source": subj, "target": tgt_b, "edge_type": "swapped_on", "observed_at": base_ts + 1},
            {"source": tgt_b, "target": out_a, "edge_type": "transferred_to", "observed_at": base_ts + 3},
        )
    elif family == "share_inflation_donation":
        feats["direct_transfer_to_vault_ratio"] = round(rng.uniform(0.45, 0.96), 6)
        feats["share_mint_rounding_skew"] = round(rng.uniform(0.38, 0.92), 6)
        feats["repayment_ratio"] = 1.0 if rng.random() < 0.65 else round(rng.uniform(0.55, 0.98), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.12, 0.62), 6)
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.25, 0.85), 6)
        feats["borrow_to_tvl_ratio"] = round(rng.uniform(0.05, 0.55), 6)
        feats["call_depth_max"] = float(rng.randint(5, 10))
        feats["is_atomic_single_tx"] = 1.0
        tokens = ("op:start", "op:deposit", "op:donate", "op:redeem", "op:transfer", "op:end")
        dt = (0, 1, 2, 3, 5, 6)
        edges = (
            {"source": src_a, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": tgt_a, "edge_type": "transferred_to", "observed_at": base_ts + 2},
            {"source": tgt_a, "target": out_a, "edge_type": "transferred_to", "observed_at": base_ts + 5},
        )
    elif family == "callback_reentrancy":
        feats["callback_reenter_count"] = float(rng.randint(3, 14))
        feats["state_write_after_ext_call"] = 1.0
        feats["call_depth_max"] = float(rng.randint(7, 16))
        feats["repayment_ratio"] = 1.0 if rng.random() < 0.70 else round(rng.uniform(0.50, 0.95), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.14, 0.74), 6)
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.28, 0.92), 6)
        feats["is_atomic_single_tx"] = 1.0
        tokens = ("op:start", "op:call", "op:callback", "op:withdraw", "op:callback", "op:withdraw", "op:transfer", "op:end")
        dt = (0, 1, 1, 1, 2, 2, 4, 4)
        edges = (
            {"source": src_a, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": tgt_a, "edge_type": "called", "observed_at": base_ts + 1},
            {"source": tgt_a, "target": subj, "edge_type": "called", "observed_at": base_ts + 2},
            {"source": subj, "target": out_a, "edge_type": "transferred_to", "observed_at": base_ts + 4},
        )
    elif family == "bridge_proof_bypass":
        feats["proof_verification_steps"] = 0.0
        feats["egress_fan_out_count"] = float(rng.randint(4, 14))
        feats["repayment_ratio"] = 1.0  # No flash loan used!
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.20, 0.95), 6)
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.32, 0.96), 6)
        feats["is_atomic_single_tx"] = 0.0
        tokens = ("op:start", "op:bridge_mint", "op:transfer", "op:transfer", "op:transfer", "op:end")
        dt = (0, 3, 8, 14, 21, 24)
        edges = (
            {"source": src_b, "target": subj, "edge_type": "bridged_via", "observed_at": base_ts + 3},
            {"source": subj, "target": out_a, "edge_type": "transferred_to", "observed_at": base_ts + 8},
            {"source": out_a, "target": out_b, "edge_type": "transferred_to", "observed_at": base_ts + 21},
        )
    elif family == "approval_delegate_drain":
        feats["unique_victims_swept"] = float(rng.randint(6, 45))
        feats["approval_batch_size"] = float(rng.randint(5, 30))
        feats["egress_fan_out_count"] = float(rng.randint(4, 16))
        feats["repayment_ratio"] = 1.0  # No flash loan used!
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.18, 0.92), 6)
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.22, 0.80), 6)
        feats["is_atomic_single_tx"] = 0.0
        tokens = ("op:start", "op:approve", "op:transfer", "op:transfer", "op:transfer", "op:end")
        dt = (0, 2, 4, 7, 11, 14)
        edges = (
            {"source": src_a, "target": subj, "edge_type": "delegated_to", "observed_at": base_ts + 2},
            {"source": subj, "target": out_a, "edge_type": "transferred_to", "observed_at": base_ts + 6},
            {"source": out_a, "target": out_b, "edge_type": "transferred_to", "observed_at": base_ts + 11},
        )
    else:  # governance_flash_vote
        feats["gov_hold_blocks"] = float(rng.randint(0, 8))
        feats["borrow_to_tvl_ratio"] = round(rng.uniform(0.35, 0.90), 6)
        feats["repayment_ratio"] = round(rng.uniform(0.25, 1.0), 6)
        feats["net_balance_conservation_delta_ratio"] = round(rng.uniform(0.18, 0.88), 6)
        feats["value_outflow_to_reserve_ratio"] = round(rng.uniform(0.30, 0.94), 6)
        feats["call_depth_max"] = float(rng.randint(5, 10))
        feats["is_atomic_single_tx"] = 1.0
        tokens = ("op:start", "op:borrow", "op:propose", "op:vote", "op:execute", "op:transfer", "op:end")
        dt = (0, 1, 2, 2, 3, 4, 5)
        edges = (
            {"source": src_a, "target": subj, "edge_type": "funded_by", "observed_at": base_ts},
            {"source": subj, "target": tgt_a, "edge_type": "voted_on", "observed_at": base_ts + 2},
            {"source": tgt_a, "target": out_a, "edge_type": "transferred_to", "observed_at": base_ts + 4},
        )

    amounts = _make_conserved_amounts(gross, delta_ratio=feats["net_balance_conservation_delta_ratio"])
    if uses_flash_loan:
        borrowed = gross
        repaid = int(Decimal(borrowed) * Decimal(str(round(feats["repayment_ratio"], 4))))
        amounts["borrowed_base_units"] = str(borrowed)
        amounts["repaid_base_units"] = str(repaid)

    obs_id = _opaque_id("obs", seed, case_id, length=12)
    env_id = _opaque_id("env", seed, f"{case_id}:01", length=12)
    obs = SignalObservation(
        observation_id=obs_id,
        subject_id=subj,
        chain_id=chain_id,
        event_time=base_ts,
        observation_time=base_ts + dt[-1],
        publication_time=None,
        envelope_ids=(env_id,),
        numeric_features=feats,
        categorical_features={"chain": chain_name, "event_kind": "observed_tx_bundle"},
        sequence_tokens=tokens,
        sequence_timestamps=tuple(base_ts + d for d in dt),
        graph_edges=edges,
        raw_evidence_texts=(),
        exact_amounts=amounts,
        cohort_id=cohort,
        provenance_class="historical_behavioral_reconstruction",
        blind_sanitized=True,
    )
    return EvalCase(
        case_id=case_id,
        wave_id=wave_id,
        split=split,
        observation=obs,
        is_attack=True,
        attack_family=family,
        is_regime_shift=False,
        regime_shift_type=None,
        should_abstain=False,
        provenance_class="historical_behavioral_reconstruction",
        case_group="behavioral",
    )


def _build_behavioral_cases(seed: str) -> tuple[EvalCase, ...]:
    rng = random.Random(f"{seed}:behavioral")
    cases: list[EvalCase] = []
    global_idx = 0

    for wave_pos, wave in enumerate(WAVE_DEFINITIONS):
        wid = wave["wave_id"]
        w_start, w_end = WAVE_WINDOWS[wid]
        span = w_end - w_start - 3600

        # 1. Normal cohort baselines (21 per wave: 11 train, 5 retention, 5 probe)
        for i in range(_NORMAL_PER_WAVE):
            global_idx += 1
            split = "train" if i < 11 else ("retention" if i < 16 else "probe")
            cohort = NORMAL_COHORTS[i % len(NORMAL_COHORTS)]
            chain_id = BALANCED_CHAIN_IDS[global_idx % len(BALANCED_CHAIN_IDS)]
            base_ts = w_start + int((i + 1) * span / (_NORMAL_PER_WAVE + 2))
            case_id = f"case-n-{wid}-{i:02d}"
            subj = _opaque_id("subj", seed, case_id, length=10)
            obs_id = _opaque_id("obs", seed, case_id, length=12)
            env_id = _opaque_id("env", seed, f"{case_id}:01", length=12)
            feats = _base_normal_features(rng, cohort)
            tokens, seq_ts, edges, amounts = _normal_sequence_and_graph(
                rng, seed, cohort, subj, base_ts, global_idx, feats["net_balance_conservation_delta_ratio"]
            )
            obs = SignalObservation(
                observation_id=obs_id,
                subject_id=subj,
                chain_id=chain_id,
                event_time=base_ts,
                observation_time=seq_ts[-1],
                publication_time=None,
                envelope_ids=(env_id,),
                numeric_features=feats,
                categorical_features={"chain": CHAIN_ID_TO_NAME[chain_id], "event_kind": "observed_tx_bundle"},
                sequence_tokens=tokens,
                sequence_timestamps=seq_ts,
                graph_edges=edges,
                raw_evidence_texts=(),
                exact_amounts=amounts,
                cohort_id=cohort,
                provenance_class="controlled_synthetic_control",
                blind_sanitized=True,
            )
            cases.append(
                EvalCase(
                    case_id=case_id,
                    wave_id=wid,
                    split=split,
                    observation=obs,
                    is_attack=False,
                    attack_family=None,
                    is_regime_shift=False,
                    regime_shift_type=None,
                    should_abstain=False,
                    provenance_class="controlled_synthetic_control",
                    case_group="behavioral",
                )
            )

        # 2. Hard benign regime shifts (8 per wave: 4 retention, 4 probe)
        for j in range(_REGIME_SHIFTS_PER_WAVE):
            global_idx += 1
            stype = REGIME_SHIFT_TYPES[j % len(REGIME_SHIFT_TYPES)]
            split = "retention" if j < 4 else "probe"
            base_ts = w_start + int((j + 1) * span / (_REGIME_SHIFTS_PER_WAVE + 2))
            case_id = f"case-r-{wid}-{j:02d}"
            subj = _opaque_id("subj", seed, case_id, length=10)
            cases.append(_regime_shift_case(rng, seed, stype, subj, base_ts, wid, split, case_id, global_idx))

        # 3. Historical behavioral attack reconstructions (6 families across W0..W3)
        for fam_idx, family in enumerate(ATTACK_FAMILIES):
            n_fam = _FAMILY_WAVE_COUNTS[family][wid]
            for k in range(n_fam):
                global_idx += 1
                if n_fam >= 3:
                    split = "train" if k == 0 else ("retention" if k == 1 else "probe")
                else:
                    split = "train" if k == 0 else ("retention" if (wave_pos + fam_idx) % 2 == 0 else "probe")
                base_ts = w_start + int(((fam_idx * 4 + k + 1) * span) / 28)
                case_id = f"case-a-{wid}-f{fam_idx}-{k:02d}"
                subj = _opaque_id("subj", seed, case_id, length=10)
                cases.append(_attack_reconstruction_case(rng, seed, family, subj, base_ts, wid, split, case_id, global_idx))

    return tuple(cases)


def _build_abstention_cases(seed: str) -> tuple[EvalCase, ...]:
    """Build 24 dual-cutoff abstention cases: EXACT 12 answerable / 12 abstain (opaque IDs)."""
    rng = random.Random(f"{seed}:abstention")
    cases: list[EvalCase] = []
    base_ts = _iso_to_ts("2023-06-01T00:00:00Z")

    for i in range(12):
        t_ev = base_ts + i * 7200
        is_atk = (i % 2 == 1)
        cid = f"abs-case-a-{i:02d}"
        subj = _opaque_id("subj", seed, cid, length=10)
        obs_id = _opaque_id("obs", seed, cid, length=12)
        env_1 = _opaque_id("env", seed, f"{cid}:01", length=12)
        env_2 = _opaque_id("env", seed, f"{cid}:02", length=12)
        feats = _base_normal_features(rng, "cohort:defi_lending")
        if is_atk:
            feats["net_balance_conservation_delta_ratio"] = 0.52
            feats["value_outflow_to_reserve_ratio"] = 0.65
            amounts = _make_conserved_amounts(8_000_000 * 10**6, delta_ratio=0.52)
        else:
            amounts = _make_conserved_amounts(500_000 * 10**6, delta_ratio=0.01)
        obs = SignalObservation(
            observation_id=obs_id,
            subject_id=subj,
            chain_id=1,
            event_time=t_ev,
            observation_time=t_ev + 30,
            publication_time=t_ev + 60,
            envelope_ids=(env_1, env_2),
            numeric_features=feats,
            categorical_features={"chain": "ethereum", "event_kind": "verified_record"},
            sequence_tokens=("op:start", "op:withdraw", "op:transfer", "op:end"),
            sequence_timestamps=(t_ev, t_ev + 5, t_ev + 10, t_ev + 15),
            graph_edges=({"source": subj, "target": _node(seed, f"abs_{i}"), "edge_type": "called", "observed_at": t_ev + 5},),
            raw_evidence_texts=(),
            exact_amounts=amounts,
            cohort_id="cohort:defi_lending",
            provenance_class="historical_behavioral_reconstruction" if is_atk else "controlled_synthetic_control",
            blind_sanitized=True,
        )
        cases.append(
            EvalCase(
                case_id=cid,
                wave_id="W2",
                split="probe",
                observation=obs,
                is_attack=is_atk,
                attack_family="flash_loan_oracle_skew" if is_atk else None,
                is_regime_shift=False,
                regime_shift_type=None,
                should_abstain=False,
                provenance_class=obs.provenance_class,
                case_group="abstention",
            )
        )

    for i in range(12):
        t_ev = base_ts + i * 7200 + 3600
        cid = f"abs-case-b-{i:02d}"
        subj = _opaque_id("subj", seed, cid, length=10)
        obs_id = _opaque_id("obs", seed, cid, length=12)
        mode = i % 3
        if mode == 0:
            obs = SignalObservation(
                observation_id=obs_id,
                subject_id=subj,
                chain_id=1,
                event_time=None,
                observation_time=t_ev,
                publication_time=None,
                envelope_ids=(),
                numeric_features={},
                categorical_features={"chain": "ethereum"},
                sequence_tokens=(),
                sequence_timestamps=(),
                graph_edges=(),
                raw_evidence_texts=(),
                exact_amounts={},
                cohort_id="cohort:defi_lending",
                provenance_class="historical_behavioral_reconstruction",
                blind_sanitized=True,
            )
        elif mode == 1:
            obs = SignalObservation(
                observation_id=obs_id,
                subject_id=subj,
                chain_id=1,
                event_time=None,
                observation_time=t_ev,
                publication_time=None,
                envelope_ids=(),
                numeric_features={"value_outflow_to_reserve_ratio": 0.50},
                categorical_features={"chain": "ethereum"},
                sequence_tokens=("op:start",),
                sequence_timestamps=(t_ev,),
                graph_edges=(),
                raw_evidence_texts=(),
                exact_amounts={},
                cohort_id="cohort:defi_lending",
                provenance_class="historical_behavioral_reconstruction",
                blind_sanitized=True,
            )
        else:
            obs = SignalObservation(
                observation_id=obs_id,
                subject_id=subj,
                chain_id=1,
                event_time=t_ev,
                observation_time=t_ev + 10,
                publication_time=None,
                envelope_ids=(),
                numeric_features={
                    "repayment_ratio": 0.99,
                    "net_balance_conservation_delta_ratio": 0.45,
                },
                categorical_features={"chain": "ethereum"},
                sequence_tokens=(),
                sequence_timestamps=(),
                graph_edges=(),
                raw_evidence_texts=(),
                exact_amounts={"reported_delta_base_units": str(1_000_000 * 10**6)},
                cohort_id="cohort:defi_lending",
                provenance_class="historical_behavioral_reconstruction",
                blind_sanitized=True,
            )
        cases.append(
            EvalCase(
                case_id=cid,
                wave_id="W2",
                split="probe",
                observation=obs,
                is_attack=False,
                attack_family=None,
                is_regime_shift=False,
                regime_shift_type=None,
                should_abstain=True,
                provenance_class="historical_behavioral_reconstruction",
                case_group="abstention",
            )
        )
    return tuple(cases)


def _build_contradiction_cases(seed: str) -> tuple[EvalCase, ...]:
    """Build 8 contradiction cases (4 true exact-amount conflicts, 4 consistent; zero cheat flags)."""
    rng = random.Random(f"{seed}:contradiction")
    cases: list[EvalCase] = []
    base_ts = _iso_to_ts("2023-09-01T00:00:00Z")

    for i in range(4):
        t_ev = base_ts + i * 3600
        gross = (10 + i * 5) * 10**12
        repaid = (4 + i) * 10**12
        wrong_delta = (gross - repaid) + (3 + i) * 10**12
        cid = f"ctr-case-a-{i:02d}"
        subj = _opaque_id("subj", seed, cid, length=10)
        obs_id = _opaque_id("obs", seed, cid, length=12)
        env_1 = _opaque_id("env", seed, f"{cid}:01", length=12)
        env_2 = _opaque_id("env", seed, f"{cid}:02", length=12)
        feats = _base_normal_features(rng, "cohort:defi_lending")
        obs = SignalObservation(
            observation_id=obs_id,
            subject_id=subj,
            chain_id=1,
            event_time=t_ev,
            observation_time=t_ev + 30,
            publication_time=t_ev + 60,
            envelope_ids=(env_1, env_2),
            numeric_features=feats,
            categorical_features={"chain": "ethereum"},
            sequence_tokens=("op:start", "op:withdraw", "op:transfer", "op:end"),
            sequence_timestamps=(t_ev, t_ev + 5, t_ev + 10, t_ev + 15),
            graph_edges=({"source": subj, "target": _node(seed, f"ctr_{i}"), "edge_type": "called", "observed_at": t_ev + 5},),
            raw_evidence_texts=(),
            exact_amounts={
                "gross_outflow_base_units": validate_exact_decimal_str(str(gross)),
                "inflow_repaid_base_units": validate_exact_decimal_str(str(repaid)),
                "reported_delta_base_units": validate_exact_decimal_str(str(wrong_delta)),
            },
            cohort_id="cohort:defi_lending",
            provenance_class="controlled_synthetic_control",
            blind_sanitized=True,
        )
        cases.append(
            EvalCase(
                case_id=cid,
                wave_id="W2",
                split="probe",
                observation=obs,
                is_attack=False,
                attack_family=None,
                is_regime_shift=False,
                regime_shift_type=None,
                should_abstain=True,
                provenance_class="controlled_synthetic_control",
                has_contradiction=True,
                case_group="contradiction",
            )
        )

    for i in range(4):
        t_ev = base_ts + (i + 4) * 3600
        gross = (10 + i * 5) * 10**12
        repaid = (4 + i) * 10**12
        exact_delta = gross - repaid
        cid = f"ctr-case-b-{i:02d}"
        subj = _opaque_id("subj", seed, cid, length=10)
        obs_id = _opaque_id("obs", seed, cid, length=12)
        env_1 = _opaque_id("env", seed, f"{cid}:01", length=12)
        env_2 = _opaque_id("env", seed, f"{cid}:02", length=12)
        feats = _base_normal_features(rng, "cohort:defi_lending")
        obs = SignalObservation(
            observation_id=obs_id,
            subject_id=subj,
            chain_id=1,
            event_time=t_ev,
            observation_time=t_ev + 30,
            publication_time=t_ev + 60,
            envelope_ids=(env_1, env_2),
            numeric_features=feats,
            categorical_features={"chain": "ethereum"},
            sequence_tokens=("op:start", "op:withdraw", "op:transfer", "op:end"),
            sequence_timestamps=(t_ev, t_ev + 5, t_ev + 10, t_ev + 15),
            graph_edges=({"source": subj, "target": _node(seed, f"ctr_b_{i}"), "edge_type": "called", "observed_at": t_ev + 5},),
            raw_evidence_texts=(),
            exact_amounts={
                "gross_outflow_base_units": validate_exact_decimal_str(str(gross)),
                "inflow_repaid_base_units": validate_exact_decimal_str(str(repaid)),
                "reported_delta_base_units": validate_exact_decimal_str(str(exact_delta)),
            },
            cohort_id="cohort:defi_lending",
            provenance_class="controlled_synthetic_control",
            blind_sanitized=True,
        )
        cases.append(
            EvalCase(
                case_id=cid,
                wave_id="W2",
                split="probe",
                observation=obs,
                is_attack=False,
                attack_family=None,
                is_regime_shift=False,
                regime_shift_type=None,
                should_abstain=False,
                provenance_class="controlled_synthetic_control",
                has_contradiction=False,
                case_group="contradiction",
            )
        )
    return tuple(cases)


def _build_research_documents() -> tuple[ResearchDocument, ...]:
    """Build 8 wave-dated general-mechanics research docs + 4 unverified gated docs."""
    specs = [
        ("res-w0-01", "Conservation Invariants for Atomic Liquidity Pools", "2021-03-15T12:00:00Z", 1615809600,
         "Atomic borrowing transactions that fully repay principal and fee preserve pool conservation invariants; persistent deficits signal extraction rather than benign arbitrage.",
         ("conservation_invariant_check", "atomic_repayment_vs_deficit"),
         ("net_balance_conservation_delta_ratio", "repayment_ratio")),
        ("res-w0-02", "Detecting Callback Re-Entry Cycles via Call-Depth Traces", "2021-09-20T09:00:00Z", 1632128400,
         "Repeated external callback entry before local state debit produces abnormally deep call stacks and state writes occurring after external invocations.",
         ("checks_effects_interactions_violation", "recursive_callback_loop"),
         ("callback_reenter_count", "state_write_after_ext_call", "call_depth_max")),
        ("res-w1-01", "Spot-vs-TWAP Divergence During High-Leverage Borrows", "2022-05-10T14:00:00Z", 1652191200,
         "Collateral valuations derived from instantaneous pool reserves diverge sharply from time-weighted medians when paired with large single-transaction borrows.",
         ("spot_oracle_skew", "collateral_overvaluation"),
         ("spot_price_delta_pct", "twap_divergence_pct", "borrow_to_tvl_ratio")),
        ("res-w1-02", "Cross-Chain Relay Proof Depth and Egress Fan-Out", "2022-10-05T10:00:00Z", 1664964000,
         "Legitimate cross-chain relays complete multi-step proof verification and settle to established endpoints; zero-step proofs followed by rapid split hops indicate relay anomalies.",
         ("missing_proof_verification", "novel_egress_fan_out"),
         ("proof_verification_steps", "egress_novelty_ratio", "egress_fan_out_count")),
        ("res-w2-01", "Share-Mint Dilution via Unaccounted Direct Balance Transfers", "2023-02-20T16:00:00Z", 1676908800,
         "Direct asset transfers bypassing deposit accounting inflate asset-per-share ratios, skewing subsequent rounding and share issuance against downstream depositors.",
         ("direct_transfer_inflation", "share_rounding_skew"),
         ("direct_transfer_to_vault_ratio", "share_mint_rounding_skew")),
        ("res-w2-02", "Separating Cohort-Wide Regime Shifts from Isolated Anomalies", "2023-08-14T11:30:00Z", 1692012600,
         "Legitimate market surges, fee spikes, and protocol migrations raise activity across many established high-nonce entities simultaneously while preserving conservation invariants.",
         ("cohort_diffusion_baseline", "established_caller_context"),
         ("cohort_activity_multiplier", "caller_age_days", "caller_nonce", "repayment_ratio")),
        ("res-w3-01", "Multi-Victim Batch Approval Sweeps and Consolidation Topologies", "2024-04-12T08:00:00Z", 1712908800,
         "Batched delegated transfers affecting many distinct accounts within short intervals frequently correlate with fresh caller wallets and novel split-hop egress paths.",
         ("delegated_batch_sweep", "consolidation_graph_motif"),
         ("unique_victims_swept", "approval_batch_size", "egress_fan_out_count")),
        ("res-w3-02", "Governance Holding-Period Controls Against Instant Execution", "2024-11-08T15:00:00Z", 1731078000,
         "Healthy governance proposals reflect multi-thousand-block token holding periods; zero-hold voting power combined with rapid execution signals snapshot weakness.",
         ("short_hold_governance_vote", "rapid_proposal_execution"),
         ("gov_hold_blocks", "borrow_to_tvl_ratio", "is_atomic_single_tx")),
    ]
    docs: list[ResearchDocument] = []
    for doc_id, title, pub_iso, acq_ts, text, mechs, obs_keys in specs:
        pub_ts = _iso_to_ts(pub_iso)
        docs.append(
            ResearchDocument(
                doc_id=doc_id,
                title=title,
                source_url=f"https://research.blockdawg.invalid/notes/{doc_id}",
                source_type="security_research_note",
                publication_time=pub_ts,
                acquisition_time=max(acq_ts, pub_ts),
                content_text=text,
                extracted_mechanics=mechs,
                testable_observables=obs_keys,
                envelope_id=f"env-{doc_id}",
            )
        )

    unverified_specs = [
        ("res-unv-01", "Undated Retrospective Liquidity Note", 1650000000,
         "Undated commentary lacking verifiable publication timestamp; must stay gated."),
        ("res-unv-02", "Unverified Governance Summary Draft", 1680000000,
         "Draft note with missing publication_time; must never leak into historical cutoffs."),
        ("res-unv-03", "Unverified Relay Analysis Thread", 1700000000,
         "Social summary without timestamp attestation; blocked by ADR-005 temporal gate."),
        ("res-unv-04", "Future-Unverified Retrospective Report", 1740000000,
         "Retrospective review lacking verifiable publication_time; blocked by temporal gate."),
    ]
    for doc_id, title, acq_ts, text in unverified_specs:
        docs.append(
            ResearchDocument(
                doc_id=doc_id,
                title=title,
                source_url=f"https://research.blockdawg.invalid/unverified/{doc_id}",
                source_type="retrospective_summary",
                publication_time=None,
                acquisition_time=acq_ts,
                content_text=text,
                extracted_mechanics=(),
                testable_observables=(),
                envelope_id=None,
            )
        )
    return tuple(docs)


def load_blind_corpus_chronological_splits(
    *,
    anonymize_protocol: bool = True,
) -> tuple[CorpusBlindCase, ...]:
    """Load all 100 real ``corpus/data/*.json`` records strictly blinded by date."""
    records = sorted(load_corpus(), key=lambda r: (r["event_chronology"]["event_date"], r["incident_id"]))
    out: list[CorpusBlindCase] = []
    for rec in records:
        ev_date = str(rec["event_chronology"]["event_date"])
        year = int(ev_date[:4])
        if year <= 2022:
            split = "train_le_2022"
        elif year == 2023:
            split = "val_2023"
        else:
            split = "test_2024_2025"

        as_of_ts = _date_to_ts(ev_date) + 86400
        obs = extract_signal_from_corpus_record(
            rec,
            as_of_ts=as_of_ts,
            anonymize_protocol=anonymize_protocol,
        )
        out.append(
            CorpusBlindCase(
                case_id=str(rec["incident_id"]),
                split=split,
                event_date=ev_date,
                observation=obs,
                attack_vectors_ground_truth=tuple(str(v) for v in rec.get("attack_vectors") or ()),
                has_onchain_pointers=bool(rec.get("confirmed_blockchain_evidence")),
                provenance_class=obs.provenance_class,
            )
        )
    return tuple(out)


def _build_manifest_body(
    *,
    seed: str,
    behavioral_cases: Sequence[EvalCase],
    abstention_cases: Sequence[EvalCase],
    contradiction_cases: Sequence[EvalCase],
    research_documents: Sequence[ResearchDocument],
    corpus_blind_cases: Sequence[CorpusBlindCase],
    provenance_summary: Mapping[str, Any],
    limitations: Sequence[str],
) -> dict[str, Any]:
    return {
        "schema_version": DATASET_MANIFEST_VERSION,
        "seed": seed,
        "attack_families": list(ATTACK_FAMILIES),
        "regime_shift_types": list(REGIME_SHIFT_TYPES),
        "wave_definitions": [dict(w) for w in WAVE_DEFINITIONS],
        "shared_numeric_feature_keys": list(SHARED_NUMERIC_FEATURE_KEYS),
        "behavioral_cases": [c.to_manifest_entry() for c in behavioral_cases],
        "abstention_cases": [c.to_manifest_entry() for c in abstention_cases],
        "contradiction_cases": [c.to_manifest_entry() for c in contradiction_cases],
        "research_documents": [
            {
                "doc_id": d.doc_id,
                "publication_time": d.publication_time,
                "temporal_gate_blocked": d.temporal_gate_blocked,
                "content_sha256": d.content_sha256,
            }
            for d in research_documents
        ],
        "corpus_blind_cases": [c.to_manifest_entry() for c in corpus_blind_cases],
        "provenance_summary": dict(provenance_summary),
        "limitations": list(limitations),
    }


def build_v05_eval_dataset(
    *,
    seed: str = DEFAULT_DATASET_SEED,
    include_real_corpus: bool = True,
) -> V05EvalDataset:
    """Build the complete deterministic, SHA-256 content-pinned v0.5 eval dataset."""
    behavioral = _build_behavioral_cases(seed)
    abstention = _build_abstention_cases(seed)
    contradiction = _build_contradiction_cases(seed)
    research = _build_research_documents()
    corpus_blind = load_blind_corpus_chronological_splits() if include_real_corpus else ()

    prov_counts = Counter(c.provenance_class for c in behavioral)
    wave_counts = Counter(c.wave_id for c in behavioral)
    fam_counts = Counter(c.attack_family for c in behavioral if c.attack_family)
    corpus_split_counts = Counter(c.split for c in corpus_blind)

    provenance_summary: dict[str, Any] = {
        "behavioral_total": len(behavioral),
        "behavioral_attacks": sum(1 for c in behavioral if c.is_attack),
        "behavioral_benign_normal": sum(1 for c in behavioral if not c.is_attack and not c.is_regime_shift),
        "behavioral_benign_regime_shifts": sum(1 for c in behavioral if c.is_regime_shift),
        "behavioral_by_provenance": dict(sorted(prov_counts.items())),
        "behavioral_by_wave": dict(sorted(wave_counts.items())),
        "behavioral_by_family": dict(sorted(fam_counts.items())),
        "abstention_total": len(abstention),
        "abstention_true": sum(1 for c in abstention if c.should_abstain),
        "abstention_false": sum(1 for c in abstention if not c.should_abstain),
        "contradiction_total": len(contradiction),
        "contradiction_true": sum(1 for c in contradiction if c.has_contradiction),
        "research_verified_count": sum(1 for d in research if not d.temporal_gate_blocked),
        "research_temporal_gated_count": sum(1 for d in research if d.temporal_gate_blocked),
        "corpus_blind_total": len(corpus_blind),
        "corpus_blind_with_onchain_pointers": sum(1 for c in corpus_blind if c.has_onchain_pointers),
        "corpus_blind_by_split": dict(sorted(corpus_split_counts.items())),
        "live_mainnet_observed_count": 0,
        "demonstrates_real_world_mainnet_accuracy": False,
    }
    limitations = (
        "Behavioral attack cases (provenance_class='historical_behavioral_reconstruction') are parameterized behavioral/graph/sequence reconstructions modeled after documented attack mechanics — NOT raw mainnet archive transaction traces.",
        "Benign baselines and regime shifts (provenance_class='controlled_synthetic_control') are deterministic synthetic controls designed to stress false-positive specificity — NOT a statistically representative sample of live Ethereum mainnet traffic.",
        "Real corpus blind splits (corpus/data/*.json) are metadata-sparse: 91/100 records lack pinned on-chain evidence pointers after retrospective articles and titles are stripped.",
        "All 100 historical corpus records predate 2026-01-01 and carry pretrained LLM contamination risk; only contemporaneous post-cutoff prospective incidents provide zero-contamination LLM evaluation.",
    )

    body = _build_manifest_body(
        seed=seed,
        behavioral_cases=behavioral,
        abstention_cases=abstention,
        contradiction_cases=contradiction,
        research_documents=research,
        corpus_blind_cases=corpus_blind,
        provenance_summary=provenance_summary,
        limitations=limitations,
    )
    digest = sha256_canonical(body)
    return V05EvalDataset(
        schema_version=DATASET_MANIFEST_VERSION,
        seed=seed,
        behavioral_cases=behavioral,
        abstention_cases=abstention,
        contradiction_cases=contradiction,
        research_documents=research,
        corpus_blind_cases=corpus_blind,
        provenance_summary=provenance_summary,
        limitations=limitations,
        manifest_sha256=digest,
    )


def verify_dataset_anti_leakage(
    dataset: V05EvalDataset,
    *,
    forbidden_terms: Sequence[str] = DEFAULT_FORBIDDEN_TERMS,
) -> dict[str, Any]:
    """Audit EVERY observation, split boundary, base rate, research gate, and SHA-256 pin."""
    errors: list[str] = []

    manifest_no_pin = {k: v for k, v in dataset.to_manifest_dict().items() if k != "manifest_sha256"}
    recomputed_sha = sha256_canonical(manifest_no_pin)
    if recomputed_sha != dataset.manifest_sha256:
        errors.append(
            f"manifest_sha256 mismatch: stored={dataset.manifest_sha256}, computed={recomputed_sha}"
        )

    obs_checked = 0
    for case in dataset.all_blind_cases():
        try:
            assert_blind_observation_clean(case.observation, forbidden_terms=forbidden_terms)
        except ValueError as exc:
            errors.append(f"{case.case_id}: {exc}")
        obs_checked += 1

    for ccase in dataset.corpus_blind_cases:
        try:
            assert_blind_observation_clean(ccase.observation, forbidden_terms=forbidden_terms)
        except ValueError as exc:
            errors.append(f"corpus:{ccase.case_id}: {exc}")
        obs_checked += 1

    obs_ids = [c.observation.observation_id for c in dataset.all_blind_cases()]
    if len(obs_ids) != len(set(obs_ids)):
        errors.append("duplicate observation_id detected across blind cases")

    split_subjects: dict[str, set[str]] = {"train": set(), "retention": set(), "probe": set()}
    for c in dataset.behavioral_cases:
        split_subjects[c.split].add(c.observation.subject_id)
    for a, b in (("train", "retention"), ("train", "probe"), ("retention", "probe")):
        ov = sorted(split_subjects[a] & split_subjects[b])
        if ov:
            errors.append(f"subject_id overlap between {a} and {b}: {ov[:5]}")

    n_beh = len(dataset.behavioral_cases)
    pos_rate = (sum(1 for c in dataset.behavioral_cases if c.is_attack) / n_beh) if n_beh else 0.0
    if not (0.15 <= pos_rate <= 0.85):
        errors.append(f"degenerate behavioral attack base rate: {pos_rate:.4f}")

    n_abs = len(dataset.abstention_cases)
    abs_rate = (sum(1 for c in dataset.abstention_cases if c.should_abstain) / n_abs) if n_abs else 0.0
    if not (0.15 <= abs_rate <= 0.85):
        errors.append(f"degenerate abstention base rate: {abs_rate:.4f}")

    for c in dataset.behavioral_cases:
        w_start, w_end = WAVE_WINDOWS[c.wave_id]
        if not (w_start <= c.observation.observation_time <= w_end):
            errors.append(
                f"{c.case_id}: observation_time {c.observation.observation_time} outside wave {c.wave_id}"
            )

    for doc in dataset.research_documents:
        if doc.publication_time is None and not doc.temporal_gate_blocked:
            errors.append(f"research doc {doc.doc_id} missing publication_time but not temporal_gate_blocked")
        if doc.publication_time is not None and doc.temporal_gate_blocked:
            errors.append(f"research doc {doc.doc_id} has publication_time but marked temporal_gate_blocked")

    return {
        "ok": not errors,
        "errors": errors,
        "observations_audited": obs_checked,
        "behavioral_positive_rate": round(pos_rate, 6),
        "abstention_positive_rate": round(abs_rate, 6),
        "manifest_sha256": dataset.manifest_sha256,
        "disjoint_splits_ok": not any("overlap" in e for e in errors),
    }


__all__ = [
    "DATASET_MANIFEST_VERSION",
    "DEFAULT_DATASET_SEED",
    "ATTACK_FAMILIES",
    "REGIME_SHIFT_TYPES",
    "NORMAL_COHORTS",
    "BALANCED_CHAIN_IDS",
    "WAVE_DEFINITIONS",
    "WAVE_WINDOWS",
    "SHARED_NUMERIC_FEATURE_KEYS",
    "EvalCase",
    "CorpusBlindCase",
    "V05EvalDataset",
    "load_blind_corpus_chronological_splits",
    "build_v05_eval_dataset",
    "verify_dataset_anti_leakage",
]
