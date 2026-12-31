"""Small offline label map assembled only from pinned, public sources."""

from __future__ import annotations

from .protocol_labels import PROTOCOL_ENTRIES
from pathlib import Path
from .build_labels import compile_labels


# Published package @across-protocol/contracts 6.1.2, dist/broadcast/deployed-addresses.json
SPOKES = {
    1: "0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5",
    56: "0x4e8e101924ede233c13e2d8622dc8aed2872d505",
    137: "0x9295ee1d8c5b022be115a2ad3c30c72e34e7f096",
    8453: "0x09aea4b2242abc8bb4bb78d537a67a245a7bec64",
    42161: "0xe35e9842fceaca96570b734083f4a58e8f7c5f2a",
}
TOKENS = {
    (1, "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"): "WETH",
    (1, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"): "USDC",
    (137, "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619"): "WETH",
    (137, "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"): "USDC",
    (42161, "0xaf88d065e77c8cc2239327c5edb3a432268e5831"): "USDC",
    (42161, "0x82af49447d8a07e3bd95bd0d56f35241523fbab1"): "WETH",
    (8453, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): "USDC",
    (8453, "0x4200000000000000000000000000000000000006"): "WETH",
    (56, "0x2170ed0880ac9a755fd29b2688956bd959f933f8"): "WETH",
}


def load_labels(csv_path=None):
    """Return the curated public protocol set in DAG engine label format.

    Pass the unmodified pinned eth-labels accounts.csv to add sourced tags.
    Synthetic fixture addresses are never assigned real service identities.
    """
    out = {}
    for address, label, category, role, source, _date in PROTOCOL_ENTRIES:
        if category == "defi_pool":
            entity_class = (
                "dex_router"
                if any(
                    x in label.lower()
                    for x in ("router", "aggregation", "exchange proxy", "augustus")
                )
                else "contract"
            )
        else:
            entity_class = {"bridge": "bridge", "mixer": "mixer"}.get(category)
        if not entity_class:
            continue
        out[(1, address.lower())] = {
            "entity_class": entity_class,
            "label": label,
            "label_source": source,
            "label_tier": "public_protocol",
        }
    # Etherscan public name tag; used as a label only, never as evidence of
    # ownership or activity. Source checked during v0.6 implementation.
    out[(1, "0x28c6c06298d514db089934071355e5743bf21d60")] = {
        "entity_class": "cex_hot_wallet",
        "label": "Binance 14",
        "label_source": "https://etherscan.io/address/0x28c6c06298d514db089934071355e5743bf21d60",
        "label_tier": "explorer_public_tag",
    }
    for chain, address in SPOKES.items():
        out[chain, address] = dict(
            entity_class="bridge",
            label="Across V3 SpokePool",
            label_tier="public_protocol",
            label_source="https://unpkg.com/@across-protocol/contracts@6.1.2/dist/broadcast/deployed-addresses.json",
        )
    for key, symbol in TOKENS.items():
        out.setdefault(
            key,
            dict(
                entity_class="contract",
                label=symbol,
                label_tier="published_route",
                label_source="https://app.across.to/api/available-routes",
            ),
        )
    if csv_path:
        import csv, io

        raw = Path(csv_path).read_bytes()
        verified = compile_labels(raw, None)
        for row in csv.DictReader(io.StringIO(raw.decode("utf-8"))):
            address = row["address"].lower()
            if row["chainId"] != "1" or address not in verified:
                continue
            record = verified.pop(address)
            cls = record["category"]
            if cls == "exchange":
                cls = "cex_deposit" if "Deposit" in row["nameTag"] else "cex_hot_wallet"
            out[1, address] = dict(
                entity_class=cls,
                label=row["nameTag"],
                label_source=record["source"],
                label_tier="eth_labels_pinned",
            )
    return out
