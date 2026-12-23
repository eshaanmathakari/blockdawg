"""Independent, non-circular Ethereum mainnet public protocol label registry.

Pure Python 3.12 stdlib. Contains ONLY widely documented public smart-contract
protocols and infrastructure verified on-chain via ``eth_getCode`` on
``https://eth.drpc.org`` — NEVER any FBI, OFAC, Elliptic, or law-enforcement
attacker/intermediate wallet lists.

Roles:
- ``"terminal"`` (default): true terminal sinks (mixers, cross-chain bridges).
- ``"swap_hop"`` (opt-in via ``include_defi_hops=True``): DEX routers,
  aggregators, WETH9, and lending pools that funds commonly swap *through*.
- ``"protocol_return"`` (opt-in via ``include_protocol_returns=True``):
  protocol treasury/deployer addresses used to detect post-exploit fund returns.

Every emitted entry carries ``label``, ``category``, ``source`` (valid
``https://`` protocol doc / public reference URL), ``date`` (ISO date), and
``labelSetId = "blockdawg-independent-protocols-v1"``, directly consumable by
``tracer/dual_accounting.py``.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

LABEL_SET_ID = "blockdawg-independent-protocols-v1"
_TORNADO_DOC = "https://coincenter.org/education/advanced-topics/how-does-tornado-cash-work/"

# Tuple fields: (address, label, category, role, source_url, date_iso)
# All contract addresses verified with non-empty deployed bytecode on Ethereum
# mainnet (eth_getCode via https://eth.drpc.org); Euler Deployer is an EOA.
PROTOCOL_ENTRIES: tuple[tuple[str, str, str, str, str, str], ...] = (
    # --- Mixers (terminal) ---
    ("0xd90e2f925da726b50c4ed8d0fb90ad053324f31b", "Tornado Cash: Router", "mixer", "terminal", _TORNADO_DOC, "2022-08-25"),
    ("0x722122df12d4e14e13ac3b6895a86e84145b6967", "Tornado Cash: Proxy", "mixer", "terminal", _TORNADO_DOC, "2022-08-25"),
    ("0x905b63fff465b9ffbf41dea908ceb12478ec7601", "Tornado Cash: Old Proxy", "mixer", "terminal", _TORNADO_DOC, "2022-08-25"),
    ("0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc", "Tornado Cash: 0.1 ETH Pool", "mixer", "terminal", _TORNADO_DOC, "2022-08-25"),
    ("0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936", "Tornado Cash: 1 ETH Pool", "mixer", "terminal", _TORNADO_DOC, "2022-08-25"),
    ("0x910cbd523d972eb0a6f4cae4618ad62622b39dbf", "Tornado Cash: 10 ETH Pool", "mixer", "terminal", _TORNADO_DOC, "2022-08-25"),
    ("0xa160cdab225685da1d56aa342ad8841c3b53f291", "Tornado Cash: 100 ETH Pool", "mixer", "terminal", _TORNADO_DOC, "2022-08-25"),

    # --- Cross-chain bridges / routers (terminal) ---
    ("0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146", "THORChain: Router v4.1.1", "bridge", "terminal", "https://dev.thorchain.org/concepts/fees.html", "2024-01-01"),
    ("0xc145990e84155416144c532e31f89b840ca8c2ce", "THORChain: Router v3", "bridge", "terminal", "https://docs.thorchain.org/thorchain-finance/vaults-and-routers", "2022-01-01"),
    ("0xf5e10380213880111522dd0efd3dbb45b9f62bcc", "Chainflip: Vault", "bridge", "terminal", "https://docs.chainflip.io/protocol/supported-chains-assets/mainnet-addresses", "2024-01-01"),
    ("0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5", "Across V3: SpokePool (Ethereum)", "bridge", "terminal", "https://docs.across.to/reference/contract-addresses/mainnet-chain-id-1", "2024-03-01"),
    ("0xbd3fa81b58ba92a82136038b25adec7066af3155", "Circle CCTP: TokenMessenger V1", "bridge", "terminal", "https://developers.circle.com/stablecoins/evm-smart-contracts", "2023-04-26"),
    ("0x3ee18b2214aff97000d974cf647e7c347e8fa585", "Wormhole: Token Bridge", "bridge", "terminal", "https://wormhole.com/docs/build/reference/contract-addresses/", "2021-09-01"),
    ("0x8731d54e9d02c286767d56ac03e8037c07e01e98", "Stargate: Router", "bridge", "terminal", "https://stargateprotocol.gitbook.io/stargate/developers/contract-addresses/mainnet", "2022-03-01"),

    ("0x28b5a0e9c621a5badaa536219b3a228c8168cf5d", "Circle CCTP: TokenMessenger V2", "bridge", "terminal", "https://developers.circle.com/cctp/references/contract-addresses", "2026-12-23"),

    # Infrastructure only. A message relay or exchange router cannot establish a deposit.
    ("0x81d40f21f12a8f0e3252bccb954d722d4c464b64", "Circle CCTP: MessageTransmitter V2", "bridge", "swap_hop", "https://developers.circle.com/cctp/references/contract-addresses", "2026-12-23"),
    ("0x2e1dee213ba8d7af0934c49a23187babeaca8764", "OKX Web3: Ethereum DEX router", "defi_pool", "swap_hop", "https://web3.okx.com/fr/onchainos/dev-docs-v5/dex-api/dex-smart-contract", "2026-12-23"),
    ("0xa875fb2204ce71679be054d97f7faffeb6536d67", "OKX Web3: Ethereum exactOut router", "defi_pool", "swap_hop", "https://web3.okx.com/fr/onchainos/dev-docs-v5/dex-api/dex-smart-contract", "2026-12-23"),

    ("0xf3de3c0d654fda23dad170f0f320a92172509127", "OKX Web3: Legacy Ethereum DEX router", "defi_pool", "swap_hop", "https://web3.okx.com/es-la/onchainos/dev-docs-v5/dex-api/dex-change-log", "2026-12-23"),

    # --- DeFi swap routers, wrappers & lending pools (opt-in swap_hop) ---
    ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "WETH9", "defi_pool", "swap_hop", "https://github.com/dapphub/ds-weth", "2017-12-12"),
    ("0x7a250d5630b4cf539739df2c5dacb4c659f2488d", "Uniswap V2: Router 02", "defi_pool", "swap_hop", "https://docs.uniswap.org/contracts/v2/reference/smart-contracts/router-02", "2020-06-05"),
    ("0xe592427a0aece92de3edee1f18e0157c05861564", "Uniswap V3: SwapRouter", "defi_pool", "swap_hop", "https://docs.uniswap.org/contracts/v3/reference/deployments/ethereum-deployments", "2021-05-05"),
    ("0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", "Uniswap V3: SwapRouter02", "defi_pool", "swap_hop", "https://docs.uniswap.org/contracts/v3/reference/deployments/ethereum-deployments", "2021-11-18"),
    ("0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", "Uniswap: Universal Router 1.2", "defi_pool", "swap_hop", "https://docs.uniswap.org/contracts/universal-router/overview", "2023-03-01"),
    ("0x1111111254eeb25477b68fb85ed929f73a960582", "1inch: Aggregation Router v5", "defi_pool", "swap_hop", "https://docs.1inch.io/docs/aggregation-protocol/smart-contract/AggregationRouterV5/", "2022-11-01"),
    ("0x111111125421ca6dc452d289314280a0f8842a65", "1inch: Aggregation Router v6", "defi_pool", "swap_hop", "https://docs.1inch.io/docs/aggregation-protocol/smart-contract/AggregationRouterV6/", "2024-02-01"),
    ("0xdef171fe48cf0115b1d80b88dc8eab59176fee57", "ParaSwap: Augustus v5", "defi_pool", "swap_hop", "https://developers.paraswap.network/smart-contracts", "2021-08-01"),
    ("0x6a000f20005980200259b80c5102003040001068", "ParaSwap: Augustus v6.2", "defi_pool", "swap_hop", "https://developers.paraswap.network/smart-contracts", "2024-06-01"),
    ("0xdef1c0ded9bec7f1a1670819833240f027b25eff", "0x: Exchange Proxy", "defi_pool", "swap_hop", "https://0x.org/docs/developer-resources/core-concepts/contracts", "2020-07-01"),
    ("0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2", "Aave V3: Pool", "defi_pool", "swap_hop", "https://aave.com/docs/resources/addresses", "2023-01-27"),

    # --- Protocol return destinations (opt-in protocol_return) ---
    ("0x3520d5a913427e6f0d6a83e07ccfd41240a7c7a0", "Euler: Deployer", "defi_pool", "protocol_return", "https://docs.euler.finance/getting-started/white-paper", "2023-03-25"),
    ("0xcad001c30e96765ac90307669d578219d4fb1dce", "Euler: Treasury Multisig", "defi_pool", "protocol_return", "https://docs.euler.finance/getting-started/white-paper", "2023-03-25"),
)


def build_independent_protocol_labels(
    *,
    include_defi_hops: bool = False,
    include_protocol_returns: bool = False,
    include_role: bool = False,
) -> dict[str, dict[str, str]]:
    """Build a lowercase-keyed Ethereum protocol label map for ``dual_accounting.py``.

    By default returns ONLY true terminal sinks (mixers & cross-chain bridges),
    so swap/lending routers (``role="swap_hop"``) and protocol return addresses
    (``role="protocol_return"``) never prematurely halt multi-hop tracing.
    """
    allowed_roles = {"terminal"}
    if include_defi_hops:
        allowed_roles.add("swap_hop")
    if include_protocol_returns:
        allowed_roles.add("protocol_return")

    out: dict[str, dict[str, str]] = {}
    for address, label, category, role, source, date_iso in PROTOCOL_ENTRIES:
        if role not in allowed_roles:
            continue
        addr = address.lower()
        entry: dict[str, str] = {
            "label": label,
            "category": category,
            "source": source,
            "date": date_iso,
            "labelSetId": LABEL_SET_ID,
        }
        if include_role or role == "swap_hop":
            entry["role"] = role
        out[addr] = entry
    return out


def list_roles() -> dict[str, list[str]]:
    """Return address lists grouped by role (terminal / swap_hop / protocol_return)."""
    grouped: dict[str, list[str]] = {"terminal": [], "swap_hop": [], "protocol_return": []}
    for address, _, _, role, _, _ in PROTOCOL_ENTRIES:
        grouped[role].append(address.lower())
    return grouped


def write_protocol_labels(
    out_path: str | Path,
    *,
    include_defi_hops: bool = False,
    include_protocol_returns: bool = False,
) -> dict[str, Any]:
    """Write the independent protocol label map as deterministic sorted JSON."""
    labels = build_independent_protocol_labels(
        include_defi_hops=include_defi_hops,
        include_protocol_returns=include_protocol_returns,
        include_role=True,
    )
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(labels, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return labels


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m tracer.protocol_labels",
        description="Write independent public Ethereum protocol terminal labels (zero law-enforcement lists).",
    )
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--include-defi-hops", action="store_true",
                        help="Include WETH9/DEX/lending swap_hop contracts")
    parser.add_argument("--include-protocol-returns", action="store_true",
                        help="Include protocol treasury/deployer return addresses")
    args = parser.parse_args(argv)
    labels = write_protocol_labels(
        args.out,
        include_defi_hops=args.include_defi_hops,
        include_protocol_returns=args.include_protocol_returns,
    )
    print(f"Wrote {len(labels)} independent protocol labels ({LABEL_SET_ID}) to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
