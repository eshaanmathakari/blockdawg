"""Verified public Ethereum protocol, funder, and benign factory registry.

Pure Python 3.12 stdlib only. Reuses BlockDawg's existing cited protocol
registry in ``tracer/protocol_labels.py`` and adds high-TVL DeFi targets and
benign proxy/DEX factories — ALL with ``https://`` public documentation URLs.
No unsourced attacker EOAs or law-enforcement lists.

Supports strict ``as_of`` temporal filtering so historical replay benchmarks
never leak protocol/funder labels added after the deployment timestamp.
"""

from __future__ import annotations

from datetime import datetime, timezone

from tracer.protocol_labels import PROTOCOL_ENTRIES

# Map lowercase address -> (name, category, source_url)
# Seeded from tracer/protocol_labels.py and extended with core mainnet DeFi targets.
HIGH_TVL_PROTOCOLS: dict[str, tuple[str, str, str]] = {}
PROTOCOL_DATES: dict[str, str] = {}

for _addr, _label, _category, _role, _source, _date in PROTOCOL_ENTRIES:
    if _role in ("swap_hop", "terminal"):
        _lower = _addr.lower()
        HIGH_TVL_PROTOCOLS[_lower] = (_label, _category, _source)
        PROTOCOL_DATES[_lower] = _date

_EXTRA_PROTOCOLS: dict[str, tuple[str, str, str, str]] = {
    # address -> (name, category, source_url, deployment_or_doc_date_iso)
    # Lending & Credit
    "0x7d2768de32b0b80b7a3454c06bdac94a69ddc7a9": (
        "Aave V2: LendingPool",
        "lending",
        "https://docs.aave.com/developers/v/2.0/deployed-contracts/deployed-contracts",
        "2020-12-03",
    ),
    "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2": (
        "Aave V3: Pool",
        "lending",
        "https://aave.com/docs/resources/addresses",
        "2023-01-27",
    ),
    "0xba12222222228d8ba445958a75a0704d566bf2c8": (
        "Balancer V2: Vault",
        "dex_lending",
        "https://docs.balancer.fi/reference/contracts/deployment-addresses/mainnet.html",
        "2021-04-21",
    ),
    "0x27182842e098f60e3d576794a5bffb0777e025d3": (
        "Euler V1: Diamond",
        "lending",
        "https://docs.euler.finance/getting-started/white-paper",
        "2021-12-12",
    ),
    "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb": (
        "Morpho Blue",
        "lending",
        "https://docs.morpho.org/morpho/contracts/addresses",
        "2024-01-03",
    ),
    "0x3d9819210a31b4961b30ef54be2aed79b9c9cd3b": (
        "Compound V2: Comptroller",
        "lending",
        "https://docs.compound.finance/v2/",
        "2019-05-07",
    ),
    "0xc3d688b66703497daa19211eedff47f25384cdc3": (
        "Compound V3: cUSDCv3",
        "lending",
        "https://docs.compound.finance/#networks",
        "2022-08-26",
    ),
    # DEX Factories & Pools
    "0x5c69bee701ef814a2b6a3edd4b1652cb9cc5aa6f": (
        "Uniswap V2: Factory",
        "dex_factory",
        "https://docs.uniswap.org/contracts/v2/reference/smart-contracts/factory",
        "2020-05-04",
    ),
    "0x1f98431c8ad98523631ae4a59f267346ea31f984": (
        "Uniswap V3: Factory",
        "dex_factory",
        "https://docs.uniswap.org/contracts/v3/reference/deployments/ethereum-deployments",
        "2021-05-04",
    ),
    "0xbebc44782c7db0a1a60cb6fe97d0b483032ff1c7": (
        "Curve: 3pool",
        "dex_pool",
        "https://docs.curve.fi/references/deployed-contracts/",
        "2020-09-29",
    ),
    "0xdc24316b9ae028f1497c275eb9192a3ea0f67022": (
        "Curve: stETH Pool",
        "dex_pool",
        "https://docs.curve.fi/references/deployed-contracts/",
        "2021-01-05",
    ),
    "0xd51a44d3fae010294c616388b506acda1bfaae46": (
        "Curve: Tricrypto2",
        "dex_pool",
        "https://docs.curve.fi/references/deployed-contracts/",
        "2021-07-12",
    ),
    # Liquid Staking, Stablecoins & Yield
    "0xae7ab96520de3a18e5e111b5eaab095312d7fe84": (
        "Lido: stETH",
        "liquid_staking",
        "https://docs.lido.fi/deployed-contracts/",
        "2020-12-18",
    ),
    "0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0": (
        "Lido: wstETH",
        "liquid_staking",
        "https://docs.lido.fi/deployed-contracts/",
        "2021-02-19",
    ),
    "0x6b175474e89094c44da98b954eedeac495271d0f": (
        "Maker/Sky: DAI",
        "token",
        "https://docs.makerdao.com/",
        "2019-11-13",
    ),
    "0x89b78cfa322f6c5de0abceecab66aee45393cc5a": (
        "Maker/Sky: PSM-USDC-A",
        "stablecoin_psm",
        "https://docs.makerdao.com/",
        "2020-12-18",
    ),
    "0x888888888889758f76e7103c6cbf23abbf58f946": (
        "Pendle: Router v4",
        "yield",
        "https://docs.pendle.finance/Developers/Contracts/PendleRouter",
        "2024-03-01",
    ),
    # Core Canonical Tokens
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": (
        "Circle: USDC",
        "token",
        "https://developers.circle.com/stablecoins/evm-smart-contracts",
        "2018-09-10",
    ),
    "0xdac17f958d2ee523a2206206994597c13d831ec7": (
        "Tether: USDT",
        "token",
        "https://tether.to/en/transparency/",
        "2017-11-28",
    ),
    "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599": (
        "Wrapped BTC: WBTC",
        "token",
        "https://wbtc.network/",
        "2018-11-24",
    ),
    # Oracles & Aggregators / Bridges
    "0x5f4ec3df9cbd43714fe2740f5e3616155c5b8419": (
        "Chainlink: ETH/USD Feed",
        "oracle",
        "https://docs.chain.link/data-feeds/price-feeds/addresses",
        "2020-08-12",
    ),
    "0xf4030086522a5beea4988f8ca5b36dbc97bee88c": (
        "Chainlink: BTC/USD Feed",
        "oracle",
        "https://docs.chain.link/data-feeds/price-feeds/addresses",
        "2020-08-12",
    ),
    "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae": (
        "LI.FI: Diamond",
        "bridge_aggregator",
        "https://docs.li.fi/smart-contracts/deployments",
        "2023-01-12",
    ),
}

for _addr, (_name, _cat, _src, _date) in _EXTRA_PROTOCOLS.items():
    _lower = _addr.lower()
    HIGH_TVL_PROTOCOLS[_lower] = (_name, _cat, _src)
    PROTOCOL_DATES[_lower] = _date

# Public privacy pools, mixers, and cross-chain bridges commonly used to fund
# freshly staged deployer EOAs. All entries are documented public contracts.
RISKY_FUNDERS: dict[str, tuple[str, str, str]] = {}
FUNDER_DATES: dict[str, str] = {}

for _addr, _label, _category, _role, _source, _date in PROTOCOL_ENTRIES:
    if _role == "terminal":
        _lower = _addr.lower()
        RISKY_FUNDERS[_lower] = (_label, _category, _source)
        FUNDER_DATES[_lower] = _date

RISKY_FUNDERS["0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9"] = (
    "Railgun: SmartWallet",
    "privacy_pool",
    "https://docs.railgun.org/wiki/learn/contract-addresses",
)
FUNDER_DATES["0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9"] = "2022-05-01"

# Widely used benign contract factories whose child deployments are routine.
BENIGN_FACTORIES: dict[str, tuple[str, str, str]] = {
    "0xa6b71e26c5e0845f74c812102ca7114b6a896ab2": (
        "Gnosis Safe: ProxyFactory v1.3.0",
        "multisig_factory",
        "https://github.com/safe-global/safe-deployments",
    ),
    "0x4e1dcf7ad4e460cfd30791ccc4f9c8a4f820ec67": (
        "Safe: ProxyFactory v1.4.1",
        "multisig_factory",
        "https://github.com/safe-global/safe-deployments",
    ),
    "0x5c69bee701ef814a2b6a3edd4b1652cb9cc5aa6f": (
        "Uniswap V2: Factory",
        "dex_factory",
        "https://docs.uniswap.org/contracts/v2/reference/smart-contracts/factory",
    ),
    "0x1f98431c8ad98523631ae4a59f267346ea31f984": (
        "Uniswap V3: Factory",
        "dex_factory",
        "https://docs.uniswap.org/contracts/v3/reference/deployments/ethereum-deployments",
    ),
}
FACTORY_DATES: dict[str, str] = {
    "0xa6b71e26c5e0845f74c812102ca7114b6a896ab2": "2021-05-24",
    "0x4e1dcf7ad4e460cfd30791ccc4f9c8a4f820ec67": "2023-07-04",
    "0x5c69bee701ef814a2b6a3edd4b1652cb9cc5aa6f": "2020-05-04",
    "0x1f98431c8ad98523631ae4a59f267346ea31f984": "2021-05-04",
}

# Known benign deployed bytecode SHA-256 digests (lowercase hex).
KNOWN_BENIGN_CODE_HASHES: frozenset[str] = frozenset()


def normalize_as_of(as_of: int | str | None) -> str | None:
    """Convert a unix timestamp or ISO date string into a YYYY-MM-DD cutoff."""
    if as_of is None:
        return None
    if isinstance(as_of, int):
        if as_of <= 0:
            return None
        return datetime.fromtimestamp(as_of, tz=timezone.utc).strftime("%Y-%m-%d")
    text = str(as_of).strip()
    if len(text) >= 10:
        return text[:10]
    return None


def _entry_allowed(entry_date: str | None, cutoff_date: str | None) -> bool:
    if cutoff_date is None:
        return True
    if not entry_date:
        # Unknown provenance date is excluded under strict temporal cutoffs.
        return False
    return entry_date <= cutoff_date


def count_registry_excluded_as_of(as_of: int | str | None) -> dict[str, int]:
    """Report how many registry entries are visible vs excluded at ``as_of``."""
    cutoff = normalize_as_of(as_of)
    proto_total = len(HIGH_TVL_PROTOCOLS)
    proto_excluded = sum(
        1 for addr in HIGH_TVL_PROTOCOLS if not _entry_allowed(PROTOCOL_DATES.get(addr), cutoff)
    )
    funder_total = len(RISKY_FUNDERS)
    funder_excluded = sum(
        1 for addr in RISKY_FUNDERS if not _entry_allowed(FUNDER_DATES.get(addr), cutoff)
    )
    factory_total = len(BENIGN_FACTORIES)
    factory_excluded = sum(
        1 for addr in BENIGN_FACTORIES if not _entry_allowed(FACTORY_DATES.get(addr), cutoff)
    )
    return {
        "cutoff_date": cutoff or "unbounded",
        "protocols_total": proto_total,
        "protocols_excluded": proto_excluded,
        "funders_total": funder_total,
        "funders_excluded": funder_excluded,
        "factories_total": factory_total,
        "factories_excluded": factory_excluded,
    }


def lookup_protocol(address: str | None, *, as_of: int | str | None = None) -> dict[str, str] | None:
    """Look up a verified public Ethereum protocol by address with optional as_of cutoff."""
    if not address:
        return None
    addr = address.lower()
    entry = HIGH_TVL_PROTOCOLS.get(addr)
    if entry is None:
        return None
    entry_date = PROTOCOL_DATES.get(addr)
    if not _entry_allowed(entry_date, normalize_as_of(as_of)):
        return None
    name, category, source = entry
    out = {
        "address": addr,
        "name": name,
        "category": category,
        "source": source,
    }
    if entry_date:
        out["added_date"] = entry_date
    return out


def lookup_funder(address: str | None, *, as_of: int | str | None = None) -> dict[str, str] | None:
    """Look up a public mixer/privacy/bridge funder contract by address with optional as_of cutoff."""
    if not address:
        return None
    addr = address.lower()
    entry = RISKY_FUNDERS.get(addr)
    if entry is None:
        return None
    entry_date = FUNDER_DATES.get(addr)
    if not _entry_allowed(entry_date, normalize_as_of(as_of)):
        return None
    name, category, source = entry
    out = {
        "address": addr,
        "name": name,
        "category": category,
        "source": source,
    }
    if entry_date:
        out["added_date"] = entry_date
    return out


def is_benign_factory(address: str | None, *, as_of: int | str | None = None) -> bool:
    """Return True if address is a known benign proxy/DEX factory visible at as_of."""
    if not address:
        return False
    addr = address.lower()
    if addr not in BENIGN_FACTORIES:
        return False
    return _entry_allowed(FACTORY_DATES.get(addr), normalize_as_of(as_of))


def is_known_benign_code_hash(code_sha256: str | None) -> bool:
    """Return True if code_sha256 matches a known benign bytecode digest."""
    if not code_sha256:
        return False
    return code_sha256.lower() in KNOWN_BENIGN_CODE_HASHES
