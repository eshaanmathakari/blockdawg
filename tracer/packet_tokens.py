"""Presentation of checked event evidence. Never reallocate principal here."""
from collections import Counter

from reconcile import require


def summary(review):
    counts = review["counts"]
    return (f'Payment evidence · {review["status"]} · {counts["match"]} matched, '
            f'{counts["missing"]} missing, {counts["conflict"]} conflicting. '
            'Event agreement does not change allocation confidence.')


def identity(row):
    return row["chainId"], row["tx"], row["logIndex"]


def by_event(review):
    index = {identity(row): row for row in review["payments"]}
    require(len(index) == len(review["payments"]), "duplicate event identity")
    return index


def event_link(key):
    chain, tx, index = key
    require(chain == 137, "unsupported event chain")
    return f'[{tx}](https://polygonscan.com/tx/{tx}) log {index}'


def details(review, status):
    lines = ["", f'## Token review · {status}', "", summary(review),
             "The accounting check is separate. Amounts below are full observed transfers in raw units.", ""]
    for key, row in by_event(review).items():
        differences = sorted({field for obs in row["observations"] for field in obs["differences"]})
        reason = " · " + ", ".join(differences) if differences else ""
        lines.append(f'- {event_link(key)} · {row["raw"]} · {row["state"]}{reason}')
    return "\n".join(lines)+"\n"


def revision(before, after):
    first, last = by_event(before), by_event(after)
    require(first.keys() <= last.keys(), "prior token payment disappeared")
    rows = []
    for key, current in last.items():
        prior = first.get(key)
        if prior:
            require(all(prior[k] == current[k] for k in (
                "block", "blockHash", "transactionIndex", "token", "sender", "receiver", "raw")),
                "prior canonical payment changed")
        rows.append(dict(chainId=key[0], tx=key[1], logIndex=key[2],
                         before=prior["state"] if prior else None, after=current["state"]))
    counts = Counter(r["after"] for r in rows if r["before"] is None)
    return dict(early=before["counts"], update=after["counts"], newEvents=dict(counts),
                changed=sum(r["before"] is not None and r["before"] != r["after"] for r in rows),
                events=rows)


def comparison(change):
    lines = ["", f'## Token review · {change["status"]}', "",
             "New events and revisions to previous evidence are counted separately. "
             "The allocation confidence stays unchanged.", "",
             f'{change["changed"]} previously reported events changed evidence state.', ""]
    for phase in ("early", "update"):
        counts = change[phase]
        lines.append(f'- {phase.title()} · {change["observationStatus"][phase]} · '
                     f'{counts["match"]} matched, {counts["missing"]} missing, '
                     f'{counts["conflict"]} conflicting')
    lines.append("")
    for row in change["events"]:
        before = row["before"] or "new"
        lines.append(f'- {event_link(identity(row))} · {before} → {row["after"]}')
    return "\n".join(lines)+"\n"
