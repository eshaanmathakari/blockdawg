"""Resolve a reviewed history against two separate clocks. No network access."""
from collections import defaultdict
from datetime import datetime, timedelta
import re

from check_graph import address
from handoff import exact
from networks import NETWORKS
from reconcile import require
from snapshot import utc


TIERS = ("archived-pre-incident", "post-incident-corroborated", "heuristic-high-activity")
TIER_RANK = {
    "archived-pre-incident": 3,
    "post-incident-corroborated": 2,
    "heuristic-high-activity": 1,
}
CATEGORIES = ("mixer", "bridge", "exchange")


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


def tiered_observation(s):
    """Validate either a Wayback observation or a corroborated HTTPS disclosure.

    Unlike observation(), corroborated disclosures may omit archive and include
    simple URL query strings (still forbidding fragments and userinfo).
    """
    if s is None:
        return None
    require(isinstance(s, dict), "observation object required")
    if "archive" in s and s["archive"] is not None:
        return observation(s)
    allowed = {"source", "pageSHA256", "observedAt", "collectedAt", "archive"}
    require({"source", "pageSHA256", "observedAt", "collectedAt"} <= s.keys() <= allowed,
            "corroborated observation fields")
    require(isinstance(s["source"], str) and len(s["source"]) <= 512 and re.fullmatch(
        r"https://(?:[a-z0-9][a-z0-9-]*[.])+[a-z]{2,63}/[A-Za-z0-9/_-]+(?:\?[A-Za-z0-9_=&%-]+)?",
        s["source"]), "invalid source URL")
    require(isinstance(s["pageSHA256"], str) and re.fullmatch("[0-9a-f]{64}", s["pageSHA256"]),
            "invalid capture digest")
    seen = utc(s["observedAt"])
    require(seen <= utc(s["collectedAt"]), "capture time mismatch")
    return seen


def key(row):
    chain = row["chainId"]
    require(type(chain) is int and chain in NETWORKS, "unsupported chain")
    dest = address(row["address"])
    require(int(dest, 16), "zero address")
    return chain, dest


def _resolve_strict(reg, obj):
    """Original strict Wayback pre-incident resolution for service-intervals/1."""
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
        require(r["category"] in CATEGORIES, "unsupported category")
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


def resolve_tiered(reg, obj, *, allowed_tiers=TIERS):
    """Multi-chain tiered resolver supporting pre-incident, post-incident, and heuristic labels.

    Supports service-tiers/1 and transparently upgrades service-intervals/1 entries as
    tier="archived-pre-incident". Never conflates tiers: heuristic entries always carry
    verified=False and lower rank than corroborated or archived entries. Revocations and
    category conflicts suppress all tiers for that (chainId, address).
    """
    exact(reg, "version maxAgeDays entries revocations", "service registry fields")
    version = reg["version"]
    require(version in ("service-intervals/1", "service-tiers/1"), "registry version or bounds")
    claims, withdrawals = reg["entries"], reg["revocations"]
    days = reg["maxAgeDays"]
    require(type(days) is int and 1 <= days <= 365
            and type(claims) is type(withdrawals) is list and len(claims)+len(withdrawals) <= 5000,
            "registry version or bounds")
    allowed = tuple(allowed_tiers)
    require(allowed and all(t in TIERS for t in allowed), "invalid allowed tiers")
    allowed_set = set(allowed)

    a = obj["accounting"]
    chain = obj["chainId"]
    require(type(chain) is int and chain in NETWORKS, "unsupported chain")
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
        if version == "service-intervals/1":
            exact(r, "chainId address category validFrom validUntil addressSource categorySource", "service claim")
            tier = "archived-pre-incident"
            signal = None
        else:
            require(isinstance(r, dict), "service claim")
            base_fields = {"chainId", "address", "category", "tier",
                           "validFrom", "validUntil", "addressSource", "categorySource"}
            require(base_fields <= r.keys() <= (base_fields | {"signal"}), "service claim fields")
            tier = r["tier"]
            require(tier in TIERS, "unsupported evidence tier")
            signal = r.get("signal")
            if tier == "heuristic-high-activity":
                require(isinstance(signal, str) and bool(signal.strip()) and len(signal) <= 128,
                        "heuristic signal required")
        network, dest = key(r)
        require(r["category"] in CATEGORIES, "unsupported category")
        start, end = map(interval_time, (r["validFrom"], r["validUntil"]))
        require(not (start and end) or start < end, "invalid service interval")

        if tier == "archived-pre-incident":
            dates = [observation(r[k]) for k in ("addressSource", "categorySource")]
        else:
            dates = [tiered_observation(r[k]) for k in ("addressSource", "categorySource")]

        def _src_id(s):
            return None if s is None else (s.get("archive") or s["source"], s["pageSHA256"], s["observedAt"])

        identity = (network, dest, r["category"], tier, start, end,
                    _src_id(r["addressSource"]), _src_id(r["categorySource"]), signal)
        require(identity not in seen, "duplicate service entry")
        seen.add(identity)

        if network != chain or any(t and t > knowledge for t in dates):
            continue
        if (start and start > last) or (end and end <= first):
            issues[dest].add("outside validity interval")
            continue
        if tier not in allowed_set:
            issues[dest].add("tier disallowed")
            continue

        if tier == "archived-pre-incident":
            if None in dates or not start or not end:
                issues[dest].add("uncertain evidence or dates")
                continue
            latest = max(dates)
            categories[dest].add(r["category"])
            if latest > first:
                issues[dest].add("observation after first credit")
            elif start > first or end <= last:
                issues[dest].add("partial interval")
            elif last - latest >= timedelta(days=days):
                issues[dest].add("stale observation")
            else:
                candidates[dest].append((TIER_RANK[tier], latest, tier, r))
        elif tier == "post-incident-corroborated":
            if None in dates or not start or not end:
                issues[dest].add("uncertain evidence or dates")
                continue
            latest = max(dates)
            categories[dest].add(r["category"])
            if knowledge - latest >= timedelta(days=days):
                issues[dest].add("stale observation")
            else:
                candidates[dest].append((TIER_RANK[tier], latest, tier, r))
        else:  # heuristic-high-activity
            observed = max((d for d in dates if d is not None), default=knowledge)
            categories[dest].add(r["category"])
            candidates[dest].append((TIER_RANK[tier], observed, tier, r))

    withdrawn = set()
    for r in withdrawals:
        exact(r, "chainId address effectiveAt evidence", "revocation fields")
        network, dest = key(r)
        effective = interval_time(r["effectiveAt"])
        known = (observation(r["evidence"]) if version == "service-intervals/1"
                 else tiered_observation(r["evidence"]))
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

        def _rank(item):
            rank, obs_time, tier, row = item
            src_a = (row["addressSource"] or {}).get("archive") or (row["addressSource"] or {}).get("source") or ""
            src_c = (row["categorySource"] or {}).get("archive") or (row["categorySource"] or {}).get("source") or ""
            return (rank, obs_time, src_a, src_c, row["validFrom"] or "", row["validUntil"] or "", row.get("signal") or "")

        _, obs_time, tier, chosen = max(candidates[dest], key=_rank)
        labels[dest] = dict(
            chainId=chain,
            address=dest,
            category=chosen["category"],
            tier=tier,
            verified=tier in ("archived-pre-incident", "post-incident-corroborated"),
            observedAt=obs_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            entry=chosen,
        )
    excluded = {d: sorted(issues[d]) for d in sorted(stops - labels.keys()) if issues[d]}
    return labels, excluded


def resolve(reg, obj, *, mode="strict", allowed_tiers=None):
    """Resolve service labels against ledger & knowledge clocks.

    Defaults to mode="strict" (exact service-intervals/1 Wayback pre-incident behavior).
    Pass mode="tiered" to enable multi-chain tiered resolution across all 5 EVM networks.
    """
    if mode == "strict":
        require(allowed_tiers is None, "allowed_tiers requires mode='tiered'")
        return _resolve_strict(reg, obj)
    if mode == "tiered":
        return resolve_tiered(reg, obj, allowed_tiers=TIERS if allowed_tiers is None else allowed_tiers)
    raise ValueError("unsupported resolver mode")
