"""Bounded direct Base token debits. Never normalize a conversion here."""
import json
from collections import Counter

import fetch
from anchor import require, qty
from credit_records import canonical
from live import stream, TRANSFER
from normalize import token, order


def preflight(chain, credits, end):
    require(chain == 8453 and len(credits) == 1 and credits[0]['kind'] == 'log'
            and 'pairedDebit' not in credits[0] and 0 <= end - credits[0]['block'] < 5000,
            'select one direct Base token credit over at most 5000 blocks')


def project(provider, payload, body):
    if provider == 'dRPC':
        batch = isinstance(payload, list)
        response = json.loads(body)
        rows = response if batch else [response]
        expected = [q['id'] for q in payload] if batch else [payload['id']]
        if (not isinstance(rows, list) or len(rows) != len(expected)
                or any(not isinstance(r, dict) or type(r.get('id')) is not int
                       or 'error' in r or 'result' not in r for r in rows)
                or sorted(r['id'] for r in rows) != sorted(expected)):
            return {'error': 'missing or ambiguous RPC response'}
    return fetch.project(provider, payload, body)


def put(table, block_hash, event):
    # logIndex is unique inside a canonical block, even across different transactions.
    key = event['block'], event['sequence']
    require(key not in table and key[1] >= 0, 'duplicate or invalid block log position')
    table[key] = (block_hash, event)


def sender_logs(tape, seed, end):
    found = {}
    topic = '0x' + seed['to'][2:].zfill(64)
    for start in range(seed['block'], end + 1, 100):
        stop = min(start + 99, end)
        query = dict(address=seed['asset'], topics=[TRANSFER, topic],
                     fromBlock=hex(start), toBlock=hex(stop))
        logs = tape.ask('dRPC', '', dict(id=1, jsonrpc='2.0', method='eth_getLogs', params=[query]))
        require(isinstance(logs, list) and len(logs) < 10000, 'missing or capped sender page')
        for log in logs:
            n = qty(log['blockNumber'])
            require(start <= n <= stop and log['removed'] is False, 'misplaced or removed log')
            event, = token(log, log['transactionHash'], n, qty(log['transactionIndex']), True)
            require(event['from'] == seed['to'] and event['asset'] == seed['asset'], 'wrong filter')
            put(found, log['blockHash'], event)
    return found


def indexed(blocks, seed, end, header):
    found, incoming = {}, {}
    last = seed['block'] - 1
    for block in blocks:
        b = block['header']
        n = b['number']
        require(last < n <= end, 'unordered historical index')
        last = n
        if n == end:
            require(b['hash'] == header['hash'], 'cutoff disagreement')
        for log in block.get('logs', []):
            if log['address'] != seed['asset']:
                continue
            h, i = log['transactionHash'], log['transactionIndex']
            tx, = [x for x in block['transactions'] if x['transactionIndex'] == i]
            require(h == tx['hash'] and qty(tx['status']) == 1, 'unverified indexed transaction')
            event, = token(log, h, n, i, True)
            if event['from'] == seed['to']:
                put(found, b['hash'], event)
            elif event['to'] == seed['to']:
                put(incoming, b['hash'], event)
    require(last == end, 'missing index boundary')
    require(found.keys().isdisjoint(incoming), "reused index position")
    key = seed['block'], seed['sequence']
    require(incoming.pop(key, None) == (seed['creditProof']['blockHash'],
                                      {k:v for k,v in seed.items() if k != 'creditProof'}),
            'seed absent from window')
    return found, [dict(m, confidence='Probable') for _, m in incoming.values() if m['raw']]


def verify(tape, seed, end):
    header = tape.rpc('eth_getBlockByNumber', hex(end), False)
    require(qty(header['number']) == end, 'wrong cutoff header')
    blocks = stream(tape, [seed['to']], seed['block'], end)
    history, other = indexed(blocks, seed, end, header)
    require(history == sender_logs(tape, seed, end), 'sender histories disagree')
    receipts = {}
    positions = {}
    by_tx = {}
    last = (0, 0)
    for _, (_, event) in sorted(history.items()):
        slot = event['block'], event['index']
        require(slot >= last, 'transaction order contradicts log positions')
        last = slot
        require(positions.setdefault(slot, event['tx']) == event['tx'], 'inconsistent transaction slot')
        by_tx[event['tx']] = event
    for event in by_tx.values():
        tx, receipt, block, _ = canonical(tape, event)
        for log in receipt['logs']:
            if log['address'] != seed['asset'] or log['topics'][0] != TRANSFER:
                continue
            require(log['removed'] is False, 'removed or uncertain receipt log')
            m, = token(log, tx['hash'], qty(tx['blockNumber']), qty(tx['transactionIndex']), True)
            if m['from'] == seed['to']:
                put(receipts, block['hash'], m)
    require(receipts == history, 'receipt and sender histories disagree')
    payments = []
    for _, m in history.values():
        if m['raw'] and m['from'] != m['to']:
            require(m['tx'] != seed['tx'], 'seed transaction includes an outbound debit')
            require((m['block'], m['index']) != (seed['block'], seed['index']), 'seed slot conflict')
            if order(m) > order(seed):
                payments.append(dict(m, confidence='Confirmed',
                                     sources={'SQD':m['location'], 'dRPC':m['location']}))
    # Legacy grouped edges use occurrence to distinguish equal-valued logs.
    payments.sort(key=order)
    occurrences = Counter()
    for m in payments:
        key = m['tx'], m['to'], m['raw']
        occurrences[key] += 1
        m['occurrence'] = occurrences[key]
    return payments, dict(
        start=seed['block'], end=end, endHash=header['hash'], timestamp=qty(header['timestamp']),
        senderLogs=len(history), observedDebits=len(payments),
        grossDebits=sum(m['raw'] for m in payments), additionalIndexCredits=sorted(other, key=order),
        terminalShare=None, nativeFees=None, openingBalance=None, closingBalance=None)


def describe(report, review):
    seed = report['credits'][0]['credit']
    allocated = sum(m['amount'] for m in report['movements'])
    remaining = seed['raw'] - allocated
    require(allocated == min(seed['raw'], review['grossDebits']), 'allocation disagreement')
    review.update(allocated=allocated, remaining=remaining)
    endings = [dict(row, ending='hop limit' if row['hop'] else 'history incomplete', label=None)
               for row in report['endpoints']]
    report.update(directReview=review,
                  originDetails=[dict(endpoints=endings, nodes={}, strictRootSendBounds=None,
                                      summary=dict(labelledShare=None, historyComplete=None))],
                  method='Selected tokens leave first, capped by selected raw units after the seed transaction. '
                         'No currency conversion or native fee deduction. Coin provenance is unknown.',
                  scope='One direct Base token hop after the selected transaction. '
                        'SQD and dRPC agree on sender logs checked against receipts.',
                  issues=[
                      f"Observed {review['observedDebits']} debits. Allocated {allocated} raw. "
                      f"Unallocated {remaining} raw. Both portions have unknown final disposition.",
                      f"Additional same-token credits in the SQD window (excluded): {len(review['additionalIndexCredits'])}.",
                      'Agreement covers movements only. History completeness and coin provenance are unknown.',
                      'Balances, conversion, native network fees and services are unassessed. '
                      'Zero credited to labels does not establish zero service activity.'])
