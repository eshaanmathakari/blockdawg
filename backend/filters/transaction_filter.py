"""Tier 1 deterministic transaction filter by value threshold and top-N."""

from typing import Any, Dict, List, Optional


def parse_value(tx: Dict[str, Any]) -> float:
    """Normalize transaction value to float. Handles 'X ETH' and numeric strings. Returns 0.0 on parse failure."""
    value_str = str(tx.get("value", "0"))
    try:
        if "ETH" in value_str.upper():
            return float(value_str.replace("ETH", "").replace(" ", "").strip())
        return float(value_str)
    except (ValueError, TypeError):
        return 0.0


def filter_transactions(
    transactions: List[Dict],
    min_value: Optional[float] = None,
    max_value: Optional[float] = None,
    top_n: Optional[int] = None,
) -> List[Dict]:
    """
    Filter transactions by value threshold and select top N by value (Tier 1 deterministic).
    """
    filtered = transactions.copy()

    if min_value is not None or max_value is not None:
        filtered = []
        for tx in transactions:
            value = parse_value(tx)
            if min_value is not None and value < min_value:
                continue
            if max_value is not None and value > max_value:
                continue
            filtered.append(tx)

    if top_n is not None and top_n > 0:
        filtered.sort(key=parse_value, reverse=True)
        filtered = filtered[:top_n]

    return filtered
