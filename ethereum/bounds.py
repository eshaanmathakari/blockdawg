"""First-exit intervals for a single asset, with no reuse of returned units."""
from evidence import qty, require


def interval(lower, upper):
    return dict(lowerWei=str(lower), upperWei=str(upper))


def first_exit(seed, opening, closing, flows, *, opening_seed_min=0,
               complete=False, closed_execution=False):
    """Conservative amount bounds. Exact provenance requires separate evidence.

    opening_seed_min may only be supplied by a verified contiguous history.
    Marginal upper bounds are alternatives, never additive across sends.
    """
    seed = qty(seed)
    floor = qty(opening_seed_min)
    require(floor <= seed, "invalid seed floor")
    last = None
    gross = 0
    for step in flows:
        require(step["asset"] == "ETH", "no asset substitution")
        require(step["kind"] in ("credit", "fee", "send"), "unknown operation")
        pos = tuple(qty(x) for x in step["order"])
        require(len(pos) == 3 and (last is None or pos > last), "ambiguous order")
        last = pos
        if step["kind"] == "send":
            gross += qty(step["raw"])
    observed = opening is not None and closing is not None
    if observed:
        opening, closing = qty(opening), qty(closing)
        require(floor <= opening, "inconsistent opening floor")
    balance = opening if observed else None
    initial = min(seed, opening) if observed else seed
    low, high = floor, initial
    feasible = observed
    edges = []
    for step in flows:
        value = qty(step["raw"])
        kind = step["kind"]
        if kind == "credit":
            if observed:
                balance += value  # New credits can never replenish exited seed units.
            continue
        if observed and balance < value:
            feasible = False
        if kind == "send":
            edges.append((step["id"], value, max(0, value - (balance - low)) if feasible else 0,
                          min(high, value)))
        if observed:
            balance -= value
            low = max(0, low - value)
            high = max(0, min(high, balance))
    reconciled = feasible and balance == closing
    # Identical endpoints do not rule out offsetting unseen credits and debits.
    forced = complete and closed_execution and reconciled
    cap = initial if complete and reconciled else seed
    marginal = []
    for mid, value, lower, upper in edges:
        marginal.append(dict(id=mid, **interval(lower if forced else 0,
                                                 upper if forced else min(value, cap))))
    # Summed lower bounds remain valid. Limit the joint upper bound by available seed.
    lo = sum(int(m["lowerWei"]) for m in marginal)
    hi = min(cap, sum(int(m["upperWei"]) for m in marginal))
    return dict(seedWei=str(seed), grossWei=str(gross), verifiedSendBounds=interval(lo, hi),
                transfers=marginal, openingSeedBounds=interval(floor if forced else 0, cap),
                arithmeticEndWei=str(balance) if observed else None, reconciled=bool(reconciled),
                completeExecution=bool(forced), scopedWindowIncomplete=not complete,
                unexplainedWei=str(closing - balance) if observed else None)


def ordered_eth(state, focus):
    """Use only verified ETH observations and sender costs. Tokens never enter ETH."""
    flows = []
    for fee in state["fees"]:
        if fee["payer"] == focus:
            flows.append(dict(asset="ETH", kind="fee", raw=fee["wei"], id=fee["tx"],
                              order=[fee["block"], fee["position"], 0]))
    for row in state["ledger"]:
        if row["asset"] != "ETH" or row["relation"] == "self":
            continue
        require(row["relation"] in ("send", "other credit"), "unexpected relation")
        flows.append(dict(asset="ETH", kind="send" if row["source"] == focus else "credit",
                          raw=row["raw"], id=row["id"], order=[row["block"], row["position"], 1]))
    return sorted(flows, key=lambda f: f["order"])
