"""Audit published historical movement references and per-asset benchmark shortfalls offline."""
import argparse
from collections import defaultdict
from datetime import date
import hashlib
import json
from pathlib import Path
import re

from benchmark import NOTICE, linked, ratio, require, units, valid_asset
from event_benchmark import valid_tx
from normalize import address

VERSION = 'record-recovery/1'


def identity(x):
    require(type(x['chain']) is int and x['chain'] > 0 and valid_tx(x['tx']) and
            re.fullmatch(r'outer|log:(0|[1-9][0-9]*)', x['location']), 'invalid movement identity')
    return x['chain'], x['tx'], x['location']


def facts(x):
    require(type(x['block']) is int and x['block'] > 0 and valid_tx(x['blockHash']) and
            type(x['index']) is int and x['index'] >= 0 and
            address(x['sender']) and address(x['to']) and valid_asset(x['asset'])
            and isinstance(x['provider'], str) and x['provider'].strip(), 'missing movement fact')
    return (x['block'], x['blockHash'], x['index'], x['sender'], x['to'], x['asset'], units(x['raw']))


def breakdown(rows):
    """Decompose the observed deficit. Never convert or pool units across networks."""
    groups = defaultdict(list)
    seen = set()
    for x in rows:
        k = x['chainId'], x['tx'], x['location']
        require(k not in seen, 'duplicate movement')
        require(type(x['chainId']) is int and x['chainId'] > 0 and valid_asset(x['asset'])
                and valid_tx(x['tx']) and x['case'] and x['location'], 'missing scope')
        seen.add(k)
        n = units(x['raw'])
        a = 0 if x['credited'] == '0' else units(x['credited'])
        require(0 <= a <= n and (a == n) == (x['outcome'] == 'full') and
                (0 < a < n) == (x['outcome'] == 'partial'), 'inconsistent credited amount')
        groups[x['case'], x['chainId'], x['asset']].append((n, a, x['outcome']))
    totals = []
    for (name, chain, asset), group in sorted(groups.items()):
        missed = defaultdict(int)
        for amount, credited, reason in group:
            if amount > credited:
                missed[reason] += amount - credited
        gross = sum(n for n, _, _ in group)
        credit = sum(a for _, a, _ in group)
        totals.append(dict(case=name, chain=chain, asset=asset,
                           exactEvents=ratio(sum(a > 0 for _, a, _ in group), len(group)),
                           material=ratio(credit, gross), uncredited=str(gross-credit),
                           deficitByOutcome={k:str(v) for k,v in sorted(missed.items())}))
    return totals


def recover(manifest, observed):
    """A sender/block retrieval test only. Does not claim discovery from an incident seed."""
    require(manifest['version'] == VERSION, 'unknown movement benchmark')
    by_id = defaultdict(list)
    for x in observed:
        by_id[identity(x)].append(x)
    seen = set()
    rows = []
    require(manifest['references'], 'no eligible references')
    for r in manifest['references']:
        k = identity(r)
        require(k not in seen and r['case'] and r['tier'] == 'published-return' and
                linked(r['source']) and date.fromisoformat(r['date']) and r['success'] is True,
                'duplicate or unsupported reference')
        expected = facts(r)
        seen.add(k)
        matches = by_id.get(k, [])
        outcome = 'missing'
        if len(matches) > 1:
            outcome = 'ambiguous'
        elif matches:
            p = matches[0]
            if p.get('success') is not True:
                outcome = 'failed or unknown status'
            elif facts(p) != expected:
                outcome = 'facts disagree'
            elif p['provider'].casefold().strip() == r['provider'].casefold().strip():
                outcome = 'same provider'
            else:
                outcome = 'full'
        rows.append(dict(r, chainId=r['chain'], outcome=outcome,
                         credited=str(r['raw']) if outcome=='full' else '0'))
    return dict(notice=NOTICE, version=VERSION, rows=rows, perAsset=breakdown(rows),
                recovered=ratio(sum(x['outcome']=='full' for x in rows),len(rows)),
                outsidePanel=sum(len(v) for k,v in by_id.items() if k not in seen))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=Path)
    p.add_argument('--sha256',required=True)
    p.add_argument('--observed',type=Path,help='Successful projected movement rows. Omit for an event-score deficit audit.')
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    raw=a.input.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==a.sha256, 'input digest mismatch')
    obj=json.loads(raw)
    if a.observed:
        result=recover(obj,json.loads(a.observed.read_bytes()))
    else:
        require(obj['version']=='terminal-events/1' and obj['panelSHA256'], 'expected frozen event score')
        result=dict(notice=NOTICE, panel=obj['panelSHA256'], perAsset=breakdown(obj['rows']))
    result['inputSHA256']=a.sha256
    a.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(result.get('recovered', 'per-asset deficits'),len(result['perAsset']))


if __name__=='__main__':
    main()
