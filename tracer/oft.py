"""Source-only native OFT evidence. Never infer a destination or settlement."""
from collections import Counter, defaultdict
from fractions import Fraction
import re

from anchor import qty, validate, indexed
from oft_records import SENT, EventTape, Missing, read, registry, require, candidates, address


def decode(log, tx, header, rpc):
    require(log['transactionHash'] == tx['hash'] and log['address'] == tx['to'] and
            qty(log['transactionIndex']) == qty(tx['transactionIndex']), 'foreign event')
    if rpc or log.get('blockHash') is not None:
        require(log['blockHash'] == header['hash'], 'wrong log block')
    if rpc or log.get('blockNumber') is not None:
        require(qty(log['blockNumber']) == qty(header['number']), 'wrong log height')
    require(log.get('removed') is False or not rpc and log.get('removed') is None, 'removed log')
    sig, guid, sender = log['topics']
    require(sig == SENT and re.fullmatch('0x[0-9a-f]{64}', guid) and int(guid, 16)
            and sender == '0x' + '0'*24 + tx['from'][2:], 'unbound OFTSent')
    data = log['data']
    require(re.fullmatch('0x[0-9a-f]{192}', data), 'malformed OFTSent')
    eid, sent, quoted = (int(data[k:k+64], 16) for k in (2, 66, 130))
    require(0 < eid < 2**32 and 0 < sent <= qty(tx['value']) and quoted > 0, 'invalid OFT amounts')
    return qty(log['logIndex']), guid, data, sent, quoted


def payments(tx, traces, details):
    paths = {}
    for item in traces:
        path = item['traceAddress']
        require(type(path) is list and all(type(i) is int and i >= 0 for i in path)
                and tuple(path) not in paths, 'duplicate or malformed path')
        a = item['action']
        require(item['type'] == 'call' and item['error'] is None and
                a['type'] in ('call', 'delegatecall', 'staticcall') and
                address(a['from']) and address(a['to']), 'failed or unsupported execution')
        paths[tuple(path)] = a
    counts = Counter(k[:-1] for k in paths if k)
    require(() in paths and all(k[:-1] in paths and k[-1] < counts[k[:-1]] for k in paths if k),
            'incomplete execution tree')
    root = paths[()]
    require(root['type'] == 'call' and root['from'] == tx['from'] and root['to'] == tx['to']
            and qty(root['value']) == qty(tx['value']), 'foreign root')
    details.update(payerReturns=[], direct=[], nested=[])
    context = {}
    for k, a in sorted(paths.items()):
        require(not k or context[k[:-1]] == a['from'], 'unbound child call')
        context[k] = a['from'] if a['type'] == 'delegatecall' else a['to']
        if not k or a['type'] == 'delegatecall':
            continue
        if a['type'] == 'staticcall':
            require(a['value'] is None or qty(a['value']) == 0, 'static value')
            continue
        value = qty(a['value'])
        if not value:
            continue
        move = dict(location='trace:'+'.'.join(map(str, k)), sender=a['from'],
                    receiver=a['to'], raw=str(value))
        if a['to'] == tx['from']:
            details['payerReturns'].append(move)
        elif len(k) == 1:
            details['direct'].append(move)
        else:
            details['nested'].append(move)


def classify(lots, p, records, details):
    tx, rc, header, b = records
    n, i = validate(tx, rc, header)
    bh, tree = indexed(tx, [b])
    require(bh['hash'] == header['hash'] and qty(bh['number']) == n
            and qty(bh['timestamp']) == qty(header['timestamp']), 'provider block disagreement')
    it, = [x for x in b['transactions'] if qty(x['transactionIndex']) == i]
    require(all(qty(rc[k]) == qty(it[k]) for k in ('gasUsed', 'effectiveGasPrice')), 'gas disagreement')
    gross = qty(tx['value'])
    gas = qty(rc['gasUsed']) * qty(rc['effectiveGasPrice'])
    require(tx['to'] == p['address'] and p['fromBlock'] <= n <= p['throughBlock']
            and tx['from'] not in (p['address'], p['messaging']), 'outside deployment scope')
    traced = 0
    seen = set()
    for m in lots:
        lot = (m.get('hop'), str(m['amount']), Fraction(m['basis']))
        require(lot not in seen, 'indistinguishable lots')
        seen.add(lot)
        require((m['tx'],m['from'],m['to'],m['block'],m['index'],m['asset']) ==
                (tx['hash'],tx['from'],tx['to'],n,i,p['asset']) and
                m['confidence'] in ('Confirmed','Probable') and str(gross) == str(m['raw'])
                and qty(m['fee']) == gas and re.fullmatch('[1-9][0-9]*', str(m['amount']))
                and Fraction(m['basis']) > 0, 'unbound movement')
        traced += int(m['amount'])
    require(0 < traced <= gross, 'allocation exceeds payment')
    details.update(gross=str(gross), gas=str(gas), outerAllocated=str(traced))
    events = [x for x in b['logs'] if x['transactionHash'] == tx['hash'] or qty(x['transactionIndex']) == i]
    require(len(rc['events']) == len(events) == 1, 'missing or ambiguous OFTSent')
    fact = decode(rc['events'][0], tx, header, True)
    require(fact == decode(events[0], tx, header, False), 'event disagreement')
    index, guid, _, sent, quoted = fact
    payments(tx, tree, details)
    residual = gross - sent
    details.update(eventRaw=str(sent), excess=str(residual), amountReceivedLD=str(quoted))
    require(not details['payerReturns'], 'possible refund or change')
    require(all(x['sender'] not in (tx['from'],tx['to']) and x['receiver'] != tx['to']
                for x in details['nested']), 'competing payment')
    direct = details['direct']
    require(len(direct) == int(residual > 0) and all(x['receiver'] == p['messaging']
            and x['sender'] == p['address'] and int(x['raw']) == residual for x in direct),
            'unreconciled fee or competing payment')
    credited = min(sent, traced)
    details.update(messagingForwarded=str(residual), messagingAllocated=str(traced-credited),
                   depositFirst=str(credited), feeFirst=str(max(0, traced-residual)))
    return dict(tx=tx['hash'], chainId=p['chainId'], block=n, blockHash=header['hash'],
                index=i, location='log:'+str(index), asset=p['asset'], terminal=p['address'],
                raw=str(sent), allocated=str(credited), guid=guid, topic=SENT, category='bridge',
                confidence='Confirmed', providers=['dRPC','SQD'], source=p['source'])


def review(report, policy, tape):
    p = registry(policy)
    t = EventTape(tape, chain=p['chainId'])
    require(not report.get('terminalEvents') and 'nativeBridgeReview' not in report, 'overlapping review')
    groups = defaultdict(list)
    for m in candidates(report, p):
        groups[m['tx']].append(m)
    rows, claims = [], {}
    for h, lots in groups.items():
        d = dict(tx=h)
        rows.append(d)
        try:
            require(not any(x['from'] == p['address'] for x in report['movements']), 'path continued beyond pool')
            claims[h] = classify(lots, p, read(t, lots[0]), d)
        except (Missing, KeyError, IndexError, TypeError, ValueError, ZeroDivisionError) as err:
            d['reason'] = str(err) or 'missing or inconsistent evidence'
    counts = Counter(e['guid'] for e in claims.values())
    accepted = []
    for d in rows:
        e = claims.get(d['tx'])
        if e and counts[e['guid']] == 1:
            accepted.append(e)
            d['location'] = e['location']
        elif e:
            d['reason'] = 'repeated event GUID'
    report['terminalEvents'] = accepted
    report['nativeBridgeReview'] = dict(manifest=p, supplementalAttempts=t.calls, transactions=rows,
                                       exact=len(accepted), abstained=len(rows)-len(accepted))
