"""Pinned public observations and separate synthetic regression cases. No measured historical recovery claim."""

from .dag_engine import build_dag, replay_dag
from .dag_schema import FIELD_VERSION, canonical, digest, pin
from .demo_dags import _fixture
from .freeze_packet import build_packet
from .historical_tapes import historical_verified_tapes
from .verify_freeze_packet import verify

_CASES = {
    "dex_loop": "Split, router and round trip",
    "cctp": "CCTP burn and mint with consolidation",
    "across": "Across fill followed by exchange deposit",
    "oft": "OFT transfer and destination fan-out",
    "thor": "Unresolved THORChain exit",
}


def scenario(key):
    if key not in _CASES:
        raise ValueError("unknown scenario")
    seeds, rows, labels, gaps = _fixture("loop" if key == "dex_loop" else "bridge")
    if key == "thor":
        rows = rows[4:]
    elif key != "dex_loop":
        rows = rows[:4]
        if key in ("cctp", "oft"):
            symbol, decimals = ("USDC", 6) if key == "cctp" else ("OFT", 18)
            for row in seeds + rows:
                row.update(
                    asset="fixture:" + symbol,
                    asset_symbol=symbol,
                    decimals=decimals,
                    raw_amount=str(int(row["raw_amount"]) // 10 ** (18 - decimals)),
                )
                if "leg_type" in row and row["leg_type"] == "native":
                    row["leg_type"] = "erc20"
            for row in rows[:2]:
                row.update(
                    bridge_protocol="cctp-v1" if key == "cctp" else "layerzero-oft-v2",
                    bridge_correlation_id=key + "-fixture",
                    dest_asset="fixture:" + symbol,
                )
            if key == "oft":
                rows[2]["raw_amount"] = "4000000000000000000"
                rows[3].update(
                    from_address=rows[2]["from_address"],
                    raw_amount="3000000000000000000",
                )
            else:
                rows.append(
                    dict(
                        rows[3],
                        block_number=105,
                        log_index=5,
                        tx_hash="0x" + f"{6:064x}",
                        timestamp_utc="2025-01-01T00:05:00Z",
                        from_address=rows[2]["from_address"],
                        raw_amount="500000",
                    )
                )
    return build_dag(
        seeds, rows, labels=labels, gaps=gaps, mode="demo_scenario", max_hops=12
    )


def scorecard():
    cases = []
    for ident, title in _CASES.items():
        dag = scenario(ident)
        replay = replay_dag(dag["tape"])
        packet = build_packet(dag)
        verify(packet, dag)
        cons = dag["summary"]["conservation_check"]
        cases.append(
            {
                "id": ident,
                "provenance_class": "synthetic_fixture",
                "title": title,
                "tape_sha256": dag["tape_sha256"],
                "dag_sha256": dag["content_sha256"],
                "packet_sha256": packet["packet_sha256"],
                "fifo_conserved": cons["fifo_balanced"],
                "haircut_conserved": cons["haircut_balanced"],
                "reproducible": canonical(dag) == canonical(replay)
                and canonical(packet) == canonical(build_packet(replay)),
                "coverage_gaps": dag["summary"]["coverage_gaps"],
            }
        )
    historical = historical_verified_tapes()
    return pin(
        {
            "schema_version": FIELD_VERSION,
            "cases": cases,
            "provenance_class": "mixed",
            "historical_verified_tapes": historical,
            "historical_verified_tapes_sha256": digest(historical),
            "synthetic_scenarios": cases,
            "synthetic_scenarios_sha256": digest(cases),
            "coverage_gaps": [
                "Selected public receipts and separate synthetic transfers. No recovery rate, complete wallet history or live provider accuracy measured."
            ],
        }
    )
