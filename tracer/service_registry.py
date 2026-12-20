"""Resolve a reviewed history against two separate clocks. No network access."""
from collections import defaultdict
from datetime import datetime, timedelta
import re

from check_graph import address
from handoff import exact
from networks import NETWORKS
from reconcile import require
from snapshot import utc


def interval_time(value):
    if value is None:
        return None
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value), "UTC seconds required")
    return datetime.fromisoformat(value)


def observation(s):
    if s is None:
        return None
    exact(s, "source archive pageSHA256 observedAt collectedAt", "archive observation")
    require(isinstance(s["source"], str) and len(s["source"]) <= 512 and re.fullmatch(
        r"https://(?:[a-z0-9][a-z0-9-]*[.])+[a-z]{2,63}/[A-Za-z0-9/_-]+", s["source"]),
        "invalid source URL")
    require(isinstance(s["pageSHA256"], str) and re.fullmatch("[0-9a-f]{64}", s["pageSHA256"]),
            "invalid capture digest")
    seen = utc(s["observedAt"])
    stamp = seen.strftime("%Y%m%d%H%M%S")
    require(s["archive"] == "https://web.archive.org/web/"+stamp+"/"+s["source"]
            and seen <= utc(s["collectedAt"]), "capture time or source mismatch")
    return seen


def key(row):
    chain = row["chainId"]
    require(type(chain) is int and chain in NETWORKS, "unsupported chain")
    dest = address(row["address"])
    require(int(dest, 16), "zero address")
    return chain, dest


def resolve(reg, obj):
    """A label must cover every possible allocated payment in the observation."""
    exact(reg, "version maxAgeDays entries revocations", "service registry fields")
    claims, withdrawals = reg["entries"], reg["revocations"]
    days = reg["maxAgeDays"]
    require(reg["version"] == "service-intervals/1" and type(days) is int and 1 <= days <= 365
            and type(claims) is type(withdrawals) is list and len(claims)+len(withdrawals) <= 5000,
            "registry version or bounds")
    a = obj["accounting"]
    chain = obj["chainId"]
    first = min(utc(c["blockTime"]) for c in a["credits"])
    last = utc(a["lastBlockTime"])
    knowledge = utc(obj["asOf"])
    require(first <= last <= knowledge, "unsupported clocks")
    stops = set(a["endings"])
    issues = defaultdict(set)
    candidates = defaultdict(list)
    categories = defaultdict(set)
    seen = set()
    for r in claims:
        exact(r, "chainId address category validFrom validUntil addressSource categorySource", "service claim")
        network, dest = key(r)
        require(r["category"] in ("mixer", "bridge", "exchange"), "unsupported category")
        start, end = map(interval_time, (r["validFrom"], r["validUntil"]))
        require(not (start and end) or start < end, "invalid service interval")
        dates = [observation(r[k]) for k in ("addressSource", "categorySource")]
        identity = (network, dest, r["category"], start, end,
                    *(s and s["archive"] for s in (r["addressSource"], r["categorySource"])))
        require(identity not in seen, "duplicate service entry")
        seen.add(identity)
        if network != chain or any(t and t > knowledge for t in dates):
            continue
        if (start and start > last) or (end and end <= first):
            issues[dest].add("outside validity interval")
            continue
        if None in dates or not start or not end:
            issues[dest].add("uncertain evidence or dates")
            continue
        latest = max(dates)
        # Known contrary evidence can only remove support. A later publication
        # cannot positively label an earlier payment, even in a retrospective run.
        categories[dest].add(r["category"])
        if latest > first:
            issues[dest].add("observation after first credit")
        elif start > first or end <= last:
            issues[dest].add("partial interval")
        elif last-latest >= timedelta(days=days):
            issues[dest].add("stale observation")
        else:
            candidates[dest].append((latest, r))

    withdrawn = set()
    for r in withdrawals:
        exact(r, "chainId address effectiveAt evidence", "revocation fields")
        network, dest = key(r)
        effective = interval_time(r["effectiveAt"])
        known = observation(r["evidence"])
        if network != chain or (known and known > knowledge):
            continue
        if effective is None or known is None:
            issues[dest].add("uncertain revocation")
        elif effective <= last:
            withdrawn.add(dest)
            issues[dest].add("revoked")

    labels = {}
    for dest, kinds in categories.items():
        if len(kinds) > 1:
            issues[dest].add("conflicting categories")
        if (len(kinds) != 1 or dest in withdrawn or not candidates[dest] or
                issues[dest] & {"uncertain evidence or dates", "uncertain revocation"}):
            continue
        def order(pair):
            date, row = pair
            return (date, row["addressSource"]["archive"], row["categorySource"]["archive"],
                    row["validFrom"], row["validUntil"])
        labels[dest] = max(candidates[dest], key=order)[1]
    # Do not disclose future observations or a directory of unrelated addresses.
    excluded = {d: sorted(issues[d]) for d in sorted(stops-labels.keys()) if issues[d]}
    return labels, excluded
