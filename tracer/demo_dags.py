"""Three clearly synthetic, deterministic DAG demonstration scenarios."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .dag_engine import build_dag
from .open_labels import load_labels

_BASE = datetime(2025, 1, 1, tzinfo=timezone.utc)
_PRESETS = [
    {
        "preset_id": "bridge",
        "title": "Bridge, peel and cashout",
        "description": "Synthetic bridge peel chain with a THORChain transfer that remains unresolved.",
    },
    {
        "preset_id": "divergence",
        "title": "Commingling divergence",
        "description": "Synthetic commingled inputs show FIFO and haircut allocating differently.",
    },
    {
        "preset_id": "loop",
        "title": "Fan out, wash loop and mixer split",
        "description": "Synthetic fan out, cyclic routing and split mixer/CEX destinations.",
    },
]


def presets():
    return [dict(p) for p in _PRESETS]


def _addr(n):
    return "0x" + f"{n:040x}"


def _hash(n):
    return "0x" + f"{n:064x}"


def _fixture(preset_id):
    labels = load_labels()
    # Explicitly synthetic fixture destinations; no real CEX identity is claimed.
    for chain, n, name, cls in (
        (1, 900, "Synthetic CEX deposit (fixture)", "cex_deposit"),
        (42161, 900, "Synthetic CEX deposit (fixture)", "cex_deposit"),
        (1, 901, "Synthetic exchange hot wallet (fixture)", "cex_hot_wallet"),
        (1, 902, "Synthetic DEX router (fixture)", "dex_router"),
    ):
        labels[(chain, _addr(n))] = {
            "entity_class": cls,
            "label": name,
            "label_source": "synthetic_fixture",
            "label_tier": "synthetic",
        }
    seeds = [
        {
            "seed_id": "seed-1",
            "chain_id": 1,
            "tx_hash": _hash(1),
            "block_number": 100,
            "timestamp_utc": _BASE.isoformat().replace("+00:00", "Z"),
            "from_address": _addr(10),
            "to_address": _addr(11),
            "asset": "native:1:ETH",
            "asset_symbol": "ETH",
            "decimals": 18,
            "raw_amount": "10000000000000000000",
        }
    ]
    transfers = []
    gaps = []

    def add(
        i,
        src,
        dst,
        amount,
        leg="native",
        chain=1,
        protocol="",
        correlation="",
        **extras,
    ):
        ts = (_BASE + timedelta(minutes=i)).isoformat().replace("+00:00", "Z")
        transfers.append(
            {
                "chain_id": chain,
                "tx_hash": _hash(i + 1),
                "log_index": i,
                "block_number": 100 + i,
                "timestamp_utc": ts,
                "from_address": _addr(src),
                "to_address": _addr(dst),
                "asset": "native:1:ETH",
                "asset_symbol": "ETH",
                "decimals": 18,
                "raw_amount": str(amount),
                "leg_type": leg,
                **({"bridge_protocol": protocol} if protocol else {}),
                **({"bridge_correlation_id": correlation} if correlation else {}),
                **extras,
            }
        )

    if preset_id == "bridge":
        bridge_contract = _addr(800)
        add(
            1,
            11,
            20,
            8_000_000_000_000_000_000,
            "bridge_out",
            protocol="across-v3",
            correlation="bridge-demo-1",
            bridge_recipient=_addr(30),
            bridge_contract=bridge_contract,
            source_chain_id=1,
            dest_chain_id=42161,
            dest_asset="native:1:ETH",
        )
        add(
            2,
            20,
            30,
            8_000_000_000_000_000_000,
            "bridge_in",
            chain=42161,
            protocol="across-v3",
            correlation="bridge-demo-1",
            bridge_recipient=_addr(30),
            bridge_contract=bridge_contract,
            source_chain_id=1,
            dest_chain_id=42161,
            dest_asset="native:1:ETH",
        )
        add(3, 30, 31, 7_500_000_000_000_000_000, chain=42161)
        add(4, 31, 900, 7_000_000_000_000_000_000, chain=42161)
        thor = int("d37bbe5744d730a1d98d8dc97c42f0ca46ad7146", 16)
        add(5, 11, thor, 1_000_000_000_000_000_000, "bridge_out", protocol="THORChain")
        add(6, 11, 40, 500_000_000_000_000_000)
    elif preset_id == "divergence":
        add(1, 50, 11, 90_000_000_000_000_000_000)
        add(2, 11, 20, 6_000_000_000_000_000_000)
        add(3, 11, 21, 4_000_000_000_000_000_000)
        add(4, 20, 900, 5_000_000_000_000_000_000)
        add(5, 21, 900, 4_000_000_000_000_000_000)
        add(6, 11, 40, 1_000_000_000_000_000_000)
    elif preset_id == "loop":
        add(1, 11, 20, 5_000_000_000_000_000_000)
        add(2, 11, 21, 5_000_000_000_000_000_000)
        add(3, 20, 902, 4_800_000_000_000_000_000, "dex_swap")
        add(4, 902, 22, 4_600_000_000_000_000_000, "dex_swap")
        add(5, 22, 20, 4_400_000_000_000_000_000)
        add(6, 21, 901, 3_000_000_000_000_000_000)
        tornado = int("12d66f87a04a9e220743712ce6d9bb1b5616b8fc", 16)
        # Use the actual publicly documented protocol address from protocol_labels.
        add(7, 21, tornado, 1_500_000_000_000_000_000, "mixer_in")
        add(8, 11, 40, 500_000_000_000_000_000)
    else:
        raise ValueError("unknown demo preset: " + str(preset_id))
    return seeds, transfers, labels, gaps


def build_demo(preset_id, max_hops=12):
    seeds, transfers, labels, gaps = _fixture(preset_id)
    return build_dag(
        seeds,
        transfers,
        labels=labels,
        gaps=gaps,
        mode="demo_scenario",
        max_hops=max_hops,
    )
