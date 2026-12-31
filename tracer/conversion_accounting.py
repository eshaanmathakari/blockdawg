"""Exact lot accounting for normalized tapes containing a conversion.

Each lot belongs to one seed or to the untracked remainder (None). Preserve
FIFO lot order through conversions. Haircut splits each debit in proportion
to all observed lots in the same account. No asset-wide price is inferred.
"""

import re
from collections import defaultdict, deque
from fractions import Fraction

from .dag_schema import exact


def _positive(raw):
    value = exact(raw)
    if value <= 0 or value.denominator != 1:
        raise ValueError("positive integer base units required")
    return value.numerator


def conversion_ratio(row):
    """Validate a normalized swap, including its redundant exact ratio."""
    meta = row.get("metadata")
    if not isinstance(meta, dict):
        raise ValueError("missing swap metadata")
    amount = _positive(meta.get("amount_in_raw"))
    result = _positive(meta.get("amount_out_raw"))
    ratio = Fraction(result, amount)
    if (
        row.get("raw_amount") != str(amount)
        or row.get("asset") != meta.get("token_in")
        or not isinstance(meta.get("token_out"), str)
        or not meta["token_out"]
        or meta["token_out"] == row["asset"]
        or not isinstance(meta.get("protocol"), str)
        or not meta["protocol"]
        or not isinstance(meta.get("asset_out_symbol"), str)
        or not meta["asset_out_symbol"]
        or type(meta.get("decimals_out")) is not int
        or not 0 <= meta["decimals_out"] <= 255
        or not isinstance(meta.get("pool_address"), str)
        or not re.fullmatch("0x[0-9a-fA-F]{40}", meta["pool_address"])
        or meta.get("exact_ratio_num") != str(ratio.numerator)
        or meta.get("exact_ratio_den") != str(ratio.denominator)
    ):
        raise ValueError("inconsistent conversion metadata")
    return ratio


def _fifo(queue, amount):
    while amount and queue:
        sid, hop, balance = queue.popleft()
        used = min(amount, balance)
        yield sid, hop, used
        amount -= used
        if used < balance:
            queue.appendleft((sid, hop, balance - used))
    if amount:
        yield None, 0, amount


def _haircut(account, amount):
    total = sum(account.values(), Fraction())
    share = min(Fraction(1), amount / total) if total else Fraction()
    for key, balance in list(account.items()):
        used = balance * share
        account[key] -= used
        if not account[key]:
            del account[key]
        yield *key, used
    if amount > total:
        yield None, 0, amount - total


def allocate(rows, endpoints, max_hops):
    """Return input-denominated allocations, keeping conversion dust exactly."""
    fifo = defaultdict(deque)
    haircut = defaultdict(lambda: defaultdict(Fraction))
    flows = defaultdict(lambda: defaultdict(lambda: [Fraction(), Fraction()]))
    for i, (row, (src, dst)) in enumerate(zip(rows, endpoints, strict=True)):
        if src == dst:
            continue
        amount = Fraction(_positive(row["raw_amount"]))
        ratio = (
            conversion_ratio(row) if row.get("leg_type") == "dex_swap" else Fraction(1)
        )
        for j in range(2):
            if "seed_id" in row:
                lots = [(row["seed_id"], -1, amount)]
            elif j == 0:
                lots = _fifo(fifo[src], amount)
            else:
                lots = _haircut(haircut[src], amount)
            credited = Fraction()
            for sid, hop, used in lots:
                output = used * ratio
                credited += output
                if sid is not None:
                    flows[i][sid][j] += used
                    hop += 1
                    if hop >= max_hops:
                        # Park tracked output at the hop boundary in the DAG.
                        continue
                if j == 0:
                    fifo[dst].append((sid, hop, output))
                else:
                    haircut[dst][sid, hop] += output
            if credited != (
                Fraction(row["metadata"]["amount_out_raw"])
                if row.get("leg_type") == "dex_swap"
                else amount
            ):
                raise ValueError("conversion did not balance")
    return flows


def unit(key):
    return key[0], key[2]


class AssetBook:
    """Cross-check per-seed balances using independent asset boundaries."""

    def __init__(self):
        self.entries = defaultdict(lambda: defaultdict(lambda: defaultdict(Fraction)))

    def record(self, sid, method, row, src, dst, debit, credit):
        accounts = self.entries[sid, method]
        if "seed_id" in row:
            accounts[unit(src)]["principal_raw"] += debit
        if row.get("leg_type") == "dex_swap":
            meta = row["metadata"]
            if credit * int(meta["amount_in_raw"]) != debit * int(
                meta["amount_out_raw"]
            ):
                raise ValueError("post-conversion imbalance")
            accounts[unit(src)]["swap_debit_raw"] += debit
            accounts[unit(dst)]["swap_credit_raw"] += credit
        elif unit(src) != unit(dst):
            if not row.get("bridge_correlated") or debit != credit:
                raise ValueError("unverified unit change")
            accounts[unit(src)]["bridge_debit_raw"] += debit
            accounts[unit(dst)]["bridge_credit_raw"] += credit

    def report(self, seed, method, buckets):
        entries = self.entries[seed["seed_id"], method]
        principal = (seed["chain_id"], seed["asset"])
        if entries[principal]["principal_raw"] != int(seed["raw_amount"]):
            raise ValueError("principal mismatch")
        result = []
        for (chain, asset), record in sorted(entries.items()):
            incoming = (
                record["principal_raw"]
                + record["swap_credit_raw"]
                + record["bridge_credit_raw"]
            )
            outgoing = (
                record["swap_debit_raw"]
                + record["bridge_debit_raw"]
                + sum(record[b] for b in buckets)
            )
            if incoming != outgoing:
                raise ValueError(f"unbalanced {method} {chain} {asset}")
            record.setdefault("cex_raw", Fraction())
            result.append(
                dict(
                    chain_id=chain,
                    asset=asset,
                    **{k: str(v) for k, v in record.items()},
                )
            )
        return result
