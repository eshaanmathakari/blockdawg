"""Minimal read-only capture of historical source-side native OFT payments."""
import argparse
from datetime import date
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from fetch import Tape, Missing, compact, number, project
from live import fields
from networks import NETWORKS
from normalize import address

# OFTSent(bytes32 indexed guid,uint32 dstEid,address indexed fromAddress,
#         uint256 amountSentLD,uint256 amountReceivedLD)
SENT = '0x85496b760a4b7f8d66384b9df21b381f5d1b1e79f229a47aaf4c232edc2fe59a'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def registry(path):
    p = json.loads(Path(path).read_bytes())
    date.fromisoformat(p['retrieved'])
    require(p['chainId'] in NETWORKS and NETWORKS[p['chainId']].native == p['asset']
            and 0 < p['fromBlock'] <= p['throughBlock'], 'wrong native scope')
    require(all(address(p[k]) and int(p[k], 16) for k in ('address', 'messaging'))
            and p['address'] != p['messaging'], 'invalid service')
    for k in ('source', 'abiSource', 'feeSource', 'messagingSource'):
        u = urlsplit(p[k])
        require(u.scheme == 'https' and u.hostname and not u.username and not u.password, 'missing source')
    return p


def log_projection(log):
    return {k: log.get(k) for k in ('address','topics','data','transactionHash','logIndex',
                                     'blockHash','transactionIndex','blockNumber','removed')}


def events(logs):
    return [log_projection(x) for x in logs if x.get('topics', [])[:1] == [SENT]]


class EventTape(Tape):
    @staticmethod
    def projection(provider, payload, body):
        if provider == 'SQD' and payload:
            blocks = project(provider, payload, body)
            for b in blocks:
                b['logs'] = events(b.get('logs', []))
            return blocks
        if not isinstance(payload, list):
            return project(provider, payload, body)
        replies = json.loads(body)
        if not isinstance(replies, list):
            return []
        by_id = {x['id']: x for x in replies}
        if len(by_id) != len(replies) or set(by_id) != {x['id'] for x in payload}:
            return []
        rows = []
        for q in payload:
            answer = by_id[q['id']]
            v = answer.get('result')
            if 'error' in answer or not v:
                return []
            value = compact(q['method'], v)
            if q['method'] == 'eth_getTransactionReceipt':
                value.pop('logs')
                value['events'] = events(v['logs'])
            rows.append(value)
        return rows


def requests(m):
    rpc = [dict(id=i, jsonrpc='2.0', method=method, params=params) for i, (method, params)
           in enumerate([('eth_getTransactionByHash', [m['tx']]),
                          ('eth_getTransactionReceipt', [m['tx']]),
                          ('eth_getBlockByNumber', [hex(m['block']), False])], 1)]
    query = dict(type='evm', fromBlock=m['block'], toBlock=m['block'],
                 transactions=[{'from':[m['from']], 'to':[m['to']], 'traces':True, 'logs':True}],
                 fields=dict(block=fields('number hash timestamp'),
                             transaction=fields('transactionIndex hash from to value status gasUsed effectiveGasPrice'),
                             log=fields('address topics data transactionIndex transactionHash logIndex'),
                             trace=fields('transactionIndex traceAddress type callType callFrom callTo callValue error')))
    return rpc, query


def read(t, m):
    require(number(t.rpc('eth_chainId')) == t.chain and number(t.rpc('eth_blockNumber')) > m['block']+64,
            'wrong chain or recent block')
    require(t.net.dataset in str(t.ask('SQD')), 'unknown dataset')
    rpc, query = requests(m)
    trio = t.ask('dRPC', '', rpc)
    require(isinstance(trio, list) and len(trio) == 3, 'missing canonical records')
    blocks = t.ask('SQD', '/'+t.net.dataset+'/stream', query)
    require(isinstance(blocks, list) and len(blocks) == 1, 'missing indexed execution')
    return (*trio, blocks[0])


def candidates(report, p):
    require(report['chainId'] == p['chainId'], 'network mismatch')
    return [m for m in report['movements'] if m['to'] == p['address'] and m['asset'] == p['asset']
            and m['kind'] == 'outer' and m['location'] == 'outer' and m['ok'] is True
            and 'swapOutput' not in m and p['fromBlock'] <= m['block'] <= min(p['throughBlock'], report['cutoff'])
            and re.fullmatch('0x[0-9a-f]{64}',m['tx']) and address(m['from'])]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('registry')
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--limit', type=int, required=True)
    args = parser.parse_args()
    p = registry(args.registry)
    data = json.loads(args.report.read_bytes())
    require(0 < args.limit <= 5000, 'set remaining incident request allowance')
    tape = EventTape(args.capture, True, args.limit, p['chainId'])
    payments = {m['tx']:m for m in candidates(data, p)}
    for h, m in sorted(payments.items()):
        try:
            read(tape, m)
        except (Missing, ValueError) as e:
            print(h, str(e))
            if tape.down:
                break
    print('candidate transactions',len(payments),'attempts',tape.calls)
