"""Read-only Ethereum native history. The transport alone sees a credential."""
import json
import os
import re
from urllib import error, request

try:
    from . import arena_events, arena_reads as reads
except ImportError:
    import arena_events
    import arena_reads as reads

ENDPOINT = 'https://eth-mainnet.g.alchemy.com/v2/<redacted>'
METHODS = {'eth_chainId', 'eth_getTransactionReceipt', 'eth_getCode',
           'eth_getTransactionByHash', 'trace_transaction', 'alchemy_getAssetTransfers'}


class Alchemy(reads.Readers):
    providers = ("Alchemy", "Alchemy")

    def __init__(self, *args, index_budget=9500, **kwargs):
        super().__init__(*args, **kwargs)
        self.gates = {'Alchemy': reads.Gate(500, index_budget)}

    def _send(self, payload, key):
        req = request.Request(ENDPOINT.replace('<redacted>', key), json.dumps(payload).encode(),
                              {'Content-Type': 'application/json'})
        with request.build_opener(reads._NoRedirect()).open(req, timeout=self.timeout) as response:
            return json.load(response)

    def _read(self, provider, url, payload):
        key = os.environ.get('ALCHEMY_API_KEY', '')
        gate = self.gates[provider]
        if not re.fullmatch('[A-Za-z0-9_-]{8,128}', key):
            return None, 'error', 'missing or invalid credential'
        for attempt in range(self.retries + 1):
            stop = gate.enter()
            if stop:
                return None, 'error', stop
            delay = 2 ** attempt
            try:
                reply = self._send(payload, key)
                if key.lower() in json.dumps(reply, ensure_ascii=False).lower():
                    gate.outcome(refusal='unsafe provider response')
                    break
                if reply.get('id') == 1 and reply.get('result') is not None and 'error' not in reply:
                    gate.outcome()
                    return reply['result'], 'complete', ''
                if reply.get('error', {}).get('code') != 429:
                    gate.outcome(failed=True)
                    break
            except error.HTTPError as exc:
                if exc.code in (401, 403):
                    gate.outcome(refusal='provider refused request')
                    break
                if exc.code != 429 and exc.code < 500:
                    gate.outcome(failed=True)
                    break
                delay = reads.retry_seconds((exc.headers or {}).get('Retry-After'), attempt)
            except Exception:
                pass  # Never propagate URL-bearing exceptions or response bodies.
            gate.outcome(failed=True)
            if delay > 60:
                gate.outcome(refusal='cooldown exceeds limit')
                break
            gate.pause(delay)
        return None, 'error', gate.refusal or 'historical request failed'

    def rpc(self, method, params):
        if method not in METHODS:
            raise ValueError('unsupported RPC method')
        payload = dict(jsonrpc='2.0', method=method, id=1, params=params)
        return self._obtain('Alchemy', ENDPOINT, payload,
                            cached_only=self.offline_index and method == 'alchemy_getAssetTransfers')

    def required(self, method, params):
        result, status, _ = self.rpc(method, params)
        if status != 'complete':
            raise ValueError
        return result

    def pages(self, addr, category, start, end, direction):
        query = dict(fromBlock=hex(start), toBlock=hex(end), category=[category],
                     maxCount='0x3e8', excludeZeroValue=category == 'internal', order='asc')
        query[direction + 'Address'] = addr
        seen = set()
        for _ in range(32):
            result = self.required('alchemy_getAssetTransfers', [query.copy()])
            for item in result['transfers']:
                if (item['category'] != category or item[direction].lower() != addr
                        or not start <= int(item['blockNum'], 16) <= end):
                    raise ValueError
                # Count self-transfers once, retaining repeated internal calls.
                if direction == 'to' and item['from'].lower() == addr:
                    continue
                yield item
            cursor = result.get('pageKey')
            if not cursor:
                return
            if not isinstance(cursor, str) or cursor in seen:
                raise ValueError
            seen.add(cursor)
            query['pageKey'] = cursor
        raise ValueError

    def normalize(self, item):
        tx = reads.rc._norm_hash(item['hash'])
        receipt = self.required('eth_getTransactionReceipt', [tx])
        block = int(item['blockNum'], 16)
        if (not re.fullmatch('0x[a-f0-9]{64}', receipt['blockHash'])
                or receipt['transactionHash'] != tx or int(receipt['blockNumber'], 16) != block
                or receipt['status'] != '0x1'):
            raise ValueError
        row = {'hash': tx, 'from': reads.rc._norm_addr(item['from']),
               'to': reads.rc._norm_addr(item['to']), 'blockNumber': block,
               'transactionIndex': int(receipt['transactionIndex'], 16),
               'value': str(int(item['rawContract']['value'], 16))}
        if item['category'] == 'external':
            if (receipt['from'], receipt['to']) != (row['from'], row['to']):
                raise ValueError
            row.update(gasUsed=str(int(receipt['gasUsed'], 16)),
                       gasPrice=str(int(receipt['effectiveGasPrice'], 16)))
            # Asset Transfers has no decoded method. Leave router direction unresolved.
        else:
            traces = self.required('trace_transaction', [tx])
            path = arena_events.internal_path(dict(row, tx=tx, block=block, raw=row['value']),
                                              receipt, traces)
            if not path:
                raise ValueError
            row['traceId'] = '.'.join(map(str, path))
        return row

    def index(self, action, address, start, end, page, offset):
        category = {'txlist': 'external', 'txlistinternal': 'internal'}.get(action)
        if not category or page != 1:
            return [], 'error', 'unsupported history request'
        rows = []
        try:
            for direction in ('from', 'to'):
                for item in self.pages(address, category, start, end, direction):
                    rows.append(self.normalize(item))
                    if len(rows) >= offset:
                        return rows, 'truncated', 'range ceiling'
        except Exception:
            return [], 'error', 'incomplete native history'
        return rows, 'complete', ''


def smoke():
    try:
        reader = Alchemy(index_budget=2, retries=0)
        if reader.required('eth_chainId', []) != '0x1':
            return False
        query = dict(fromBlock=hex(14442835), toBlock=hex(14442835),
                     toAddress=reads.rc.RONIN_EXPLOITER, category=['internal'], maxCount='0x1')
        result = reader.required('alchemy_getAssetTransfers', [query])
        return isinstance(result['transfers'], list) and len(result['transfers']) == 1
    except Exception:
        return False
