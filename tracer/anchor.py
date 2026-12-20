"""Receipt-bound historical native credit evidence. Never interpret calldata."""
import re
from collections import Counter

from live import fields, Missing, number
from normalize import address, row, index_rows


def execution_query(tx):
    n = number(tx['blockNumber'])
    return dict(type='evm', fromBlock=n, toBlock=n,
                transactions=[{'from': [tx['from']], 'traces': True}],
                fields=dict(block=fields('number hash timestamp'),
                            transaction=fields('transactionIndex hash from to value status'),
                            trace=fields('transactionIndex traceAddress type callType callFrom callTo callValue error')))


def portal(t, tx):
    if t.net.dataset not in str(t.ask('SQD')):
        raise Missing('missing dataset')
    return t.ask('SQD', '/' + t.net.dataset + '/stream', execution_query(tx))


def refresh(t, tx, host):
    # Older projections omitted balance fields. Bind a fresh projection to its header.
    q = [dict(id=i, method=m, params=params, jsonrpc='2.0') for i, (m, params) in enumerate([
        ('eth_getBlockByNumber', [tx['blockNumber'], False]),
        ('trace_transaction', [tx['hash']])], 1)]
    return t.ask(host, '', q)



BALANCE = ('suicide', 'selfdestruct')


def require(ok, why):
    if not ok:
        raise ValueError(why)


def qty(x):
    require(type(x) is int and x >= 0 or isinstance(x, str) and
            re.fullmatch('0x(?:0|[1-9a-f][0-9a-f]*)', x), 'malformed execution quantity')
    return number(x)


def validate(tx, receipt, header):
    n, i = qty(tx['blockNumber']), qty(tx['transactionIndex'])
    require(re.fullmatch('0x[0-9a-f]{64}', tx['hash']) and
            re.fullmatch('0x[0-9a-f]{64}', header['hash']) and
            receipt['transactionHash'] == tx['hash'] and
            tx['blockHash'] == receipt['blockHash'] == header['hash'] and
            n == qty(receipt['blockNumber']) == qty(header['number']) and
            i == qty(receipt['transactionIndex']) and qty(receipt['status']) == 1 and
            (tx['from'], tx['to']) == (receipt['from'], receipt['to']),
            'receipt, position or header mismatch')
    return n, i


def indexed(tx, blocks):
    """Require the projected transaction and its full tree in the same block."""
    b, = blocks
    i = qty(tx['transactionIndex'])
    x, = [v for v in b['transactions'] if qty(v['transactionIndex']) == i]
    require(qty(x['status']) == 1 and qty(x['value']) == qty(tx['value']) and
            all(x.get(k) == tx[k] for k in ('hash', 'from', 'to')), 'index transaction mismatch')
    return b['header'], [v for v in b['traces'] if qty(v['transactionIndex']) == i]


def resolve_path(tx, receipt, header, traces, recipient, source, chain, is_index=False):
    """Resolve exactly one successful native receipt, never alias an index ID to a path."""
    n, i = validate(tx, receipt, header)
    paths = {}
    for item in traces:
        path = item['traceAddress']
        require(type(path) is list and all(type(j) is int and j >= 0 for j in path)
                and tuple(path) not in paths, 'invalid or duplicate execution path')
        if is_index:
            require(qty(item['transactionIndex']) == i, 'foreign index trace')
        else:
            require(item['transactionHash'] == tx['hash'] and qty(item['transactionPosition']) == i
                    and qty(item['blockNumber']) == n and item.get('blockHash') in (None, header['hash']),
                    'foreign execution record')
        paths[tuple(path)] = item
    count = Counter(k[:-1] for k in paths if k)
    require(() in paths and all(k[:-1] in paths and k[-1] < count[k[:-1]] for k in paths if k),
            'incomplete execution tree')
    root = paths[()]
    a = root['action']
    require(root['error'] is None and a['from'] == tx['from'] and a.get('to') == tx['to']
            and qty(a['value']) == qty(tx['value']) and
            (root['type'] == 'create' if tx['to'] is None else
             root['type'] == 'call' and a.get('callType', a.get('type')) == 'call'),
            'unbound root execution')
    hits = []
    for seq, (k, record) in enumerate(paths.items(), 1):
        if not k or any(paths[k[:j]]['error'] is not None for j in range(len(k)+1)):
            continue
        a = record['action']
        kind = record['type']
        if kind in BALANCE:
            src, dest, amount = a['address'], a['refundAddress'], qty(a['balance'])
        elif kind == 'call' and a.get('callType', a.get('type')) == 'call':
            src, dest, amount = a['from'], a['to'], qty(a['value'])
        elif kind in ('call', 'create', 'create2'):
            continue
        else:
            raise ValueError('unsupported execution record')
        if (recipient is not None and dest != recipient) or src == dest or amount == 0:
            continue
        require(address(src) and address(dest) and int(src, 16) and int(dest, 16), 'invalid credit')
        location = 'trace:' + '.'.join(map(str, k))
        item = row(tx['hash'], n, i, 'trace', src, dest, amount, location, seq=seq)
        item['execution'] = dict(chainId=chain, blockHash=header['hash'], recordType=kind,
                                 provider=source, traceAddress=list(k),
                                 movementId=f"{chain}/{tx['hash']}/{location}")
        hits.append(item)
    require(len(hits) == 1 and not ((recipient is None or tx['to'] == recipient) and qty(tx['value']) > 0),
            'select a unique successful execution credit')
    return hits[0]


def recover(t, tx, rec, traces, recipient, host):
    n = qty(tx['blockNumber'])
    require(qty(t.rpc('eth_chainId', host=host)) == t.chain and n+64 < t.head(), 'network or age mismatch')
    header = t.header(n)
    validate(tx, rec, header)
    if not traces:
        block, items = indexed(tx, portal(t, tx))
        require(block['hash'] == header['hash'], 'index header mismatch')
        result = resolve_path(tx, rec, block, items, recipient, 'SQD', t.chain, True)
    else:
        if any(v['type'] in BALANCE and 'balance' not in v['action'] for v in traces):
            # Re-read an older lossy projection only if it identifies this operation.
            block, items = refresh(t, tx, host)
            require(header == block and isinstance(items, list), 'missing balance projection')
            for a, b in zip(traces, items, strict=True):
                require(all(b.get(k) == v for k, v in a.items() if k != 'action')
                        and all(b['action'].get(k) == v for k, v in a['action'].items()),
                        'changed execution projection')
            traces = items
        result = resolve_path(tx, rec, header, traces, recipient, host, t.chain)
    result['execution']['receiptProvider'] = host
    return result


def checked_credit(t, tx, rec, traces, recipient, host):
    try:
        return recover(t, tx, rec, traces, recipient, host)
    except (KeyError, TypeError, IndexError, AttributeError) as e:
        raise ValueError('incomplete native execution evidence') from e


def corroborated_balances(records, seeds):
    # An index row can corroborate the credit. Its sequential ID is not an execution path.
    rows = [r for r in index_rows(records, 'txlistinternal', True)
            if r['ok'] and r['location'].startswith('index:') and r['raw'] > 0]
    result = []
    for seed in seeds:
        candidates = [r for r in rows if r['tx'] == seed['tx'] and r['to'] == seed['to']]
        if len(candidates) != 1:
            continue
        item = candidates[0]
        if (item['index'] in (None, seed['index']) and
                all(item[k] == seed[k] for k in ('block', 'from', 'asset', 'raw'))):
            result.append(item)
    return result
