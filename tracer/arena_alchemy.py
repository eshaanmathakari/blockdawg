"""Read-only Ethereum native history. The transport alone sees a credential."""
from collections import Counter, OrderedDict, deque
from concurrent.futures import Future
import hashlib
import time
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
# https://www.alchemy.com/docs/reference/compute-unit-costs
# Billing CU. eth_chainId uses 5 throughput CU despite being free.
RECEIPT = 'eth_getTransactionReceipt'
TRACE = 'trace_transaction'
TRANSFERS = 'alchemy_getAssetTransfers'
COST = {'eth_chainId': 0, RECEIPT: 20, 'eth_getCode': 20,
        'eth_getTransactionByHash': 20, TRACE: 40, TRANSFERS: 120}
FAIL = (None, 'error', 'historical request failed')


class Budget(reads.Gate):
    """Shared smooth spacing and hard ten-second throughput window, including retries."""

    def __init__(self, limit, cu_limit, rate, interval_ms):
        super().__init__(interval_ms)
        if not (0 <= limit <= 200000 and 120 <= cu_limit <= 10000000
                and 120 <= rate <= 10000 and 10 <= interval_ms <= 1000):
            raise ValueError('invalid Alchemy limits')
        self.limit = limit
        self.cu_limit = cu_limit
        self.rate = rate
        self.methods = Counter()
        self.cu = self.batches = self.used = 0
        self.window = deque()

    def reserve(self, method, count):
        cost = COST[method] * count
        weight = cost or 5
        while True:
            with self.lock:
                if self.refusal:
                    return self.refusal
                if self.methods.total() + count > self.limit or self.cu + cost > self.cu_limit:
                    self.refusal = 'local method or CU ceiling'
                    return self.refusal
                now = time.monotonic_ns()
                while self.window and self.window[0][0] <= now:
                    self.used -= self.window.popleft()[1]
                if self.used + weight > self.rate * 10:
                    self.after = max(self.after, self.window[0][0])
                if now >= self.after:
                    self.after = now + max(self.interval, weight * 10**9 // self.rate)
                    self.window.append((now + 10**10, weight))
                    self.used += weight
                    self.calls += 1
                    self.batches += int(count > 1)
                    self.methods[method] += count
                    self.cu += cost
                    return None
                wait = self.after - now
            time.sleep(wait / 10**9)


class Alchemy(reads.Readers):
    providers = ("Alchemy", "Alchemy")

    def __init__(self, *args, index_budget=9500, batch_size=20, rate=300,
                 cu_limit=250000, interval_ms=50, require_traces=False, **kwargs):
        super().__init__(*args, **kwargs)
        if not 20 <= batch_size <= 50:
            raise ValueError('invalid receipt batch size')
        self.require_traces = require_traces
        self.trace_unavailable = False
        self.batch_size = batch_size
        self.gate = Budget(index_budget, cu_limit, rate, interval_ms)
        self.gates = {'Alchemy': self.gate}
        self.pending = {}
        self.memo = OrderedDict()

    def usage(self):
        g = self.gate
        return dict(methods=dict(g.methods), logicalAttempts=g.methods.total(),
                    batchAttempts=g.batches, estimatedCU=g.cu, methodLimit=g.limit,
                    cuLimit=g.cu_limit, throughputCUPerSecond=g.rate, batchSize=self.batch_size,
                    minIntervalMs=g.interval // 1000000)

    def _send(self, payload, key):
        req = request.Request(ENDPOINT.replace('<redacted>', key), json.dumps(payload).encode(),
                              {'Content-Type': 'application/json'})
        with request.build_opener(reads._NoRedirect()).open(req, timeout=self.timeout) as response:
            return json.load(response)

    def _exchange(self, calls, *, receipt_array=False):
        """Only receipt requests may use arrays. Retry only outstanding transient IDs."""
        key = os.environ.get('ALCHEMY_API_KEY', '')
        method = calls[0]['method']
        # https://www.alchemy.com/docs/reference/batch-requests excludes Trace and Transfers.
        if len(calls) > 1 and (method != RECEIPT or len(calls) > self.batch_size
                               or any(c['method'] != method for c in calls)):
            raise ValueError('unsupported batch')
        if method == TRACE and self.trace_unavailable:
            return {c['id']: FAIL for c in calls}
        pending = {c['id']: c for c in calls}
        done = {}
        gate = self.gate
        if not re.fullmatch('[A-Za-z0-9_-]{8,128}', key):
            return {i: (None, 'error', 'missing or invalid credential') for i in pending}
        for attempt in range(self.retries + 1):
            if not pending or gate.reserve(method, len(pending)):
                break
            payload = list(pending.values())
            batch = len(payload) > 1 or (receipt_array and method == RECEIPT)
            delay = 2 ** attempt
            try:
                reply = self._send(payload if batch else payload[0], key)
                raw = json.dumps(reply, ensure_ascii=False).lower()
                if key.lower() in raw or 'https://' in raw or 'http://' in raw:
                    gate.outcome(refusal='unsafe provider response')
                    break
                rows = reply if batch else [reply]
                indexed = {}
                if isinstance(reply, dict) and reply.get('error', {}).get('code') in (401, 403):
                    gate.outcome(refusal='provider refused request')
                    break
                if not isinstance(rows, list):
                    raise ValueError
                for row in rows:
                    i = row['id']
                    if (type(i) is not int or i not in pending or i in indexed
                            or row.get('jsonrpc', None if batch else '2.0') != '2.0'
                            or ('result' in row) == ('error' in row)):
                        raise ValueError
                    indexed[i] = row
                failed = False
                for i, row in indexed.items():
                    code = row.get('error', {}).get('code')
                    # Only a validated method-not-found is scoped to Trace.
                    if method == TRACE and code == -32601:
                        self.trace_unavailable = True
                        return {i: FAIL}
                    if code in (401, 403):
                        gate.outcome(refusal='provider refused request')
                    if code in (429, 500, 502, 503, 504, -32005):
                        continue
                    if row.get('result') is None:
                        failed = True
                        done[i] = FAIL
                    else:
                        done[i] = row['result'], 'complete', ''
                    del pending[i]
                gate.outcome(failed=failed or bool(pending))
                if not pending or gate.refusal:
                    break
            except error.HTTPError as exc:
                if exc.code in (401, 403):
                    gate.outcome(refusal='provider refused request')
                    break
                gate.outcome(failed=True)
                if exc.code != 429 and exc.code < 500:
                    break
                delay = reads.retry_seconds((exc.headers or {}).get('Retry-After'), attempt)
            except (ValueError, TypeError, KeyError, AttributeError):
                gate.outcome(failed=True)
                break
            except Exception:
                gate.outcome(failed=True)
            if delay > 60:
                gate.outcome(refusal='cooldown exceeds limit')
                break
            gate.pause(delay)
        for i in pending:
            done[i] = None, 'error', gate.refusal or FAIL[2]
        return done

    def _read(self, provider, url, payload):
        return self._exchange([payload])[1]

    def transactions(self, method, hashes):
        """Coalesce overlapping workers. Persist each result under its singleton cache key."""
        if method not in (RECEIPT, TRACE):
            raise ValueError('unsupported transaction lookup')
        waiting, owned = {}, {}
        with self.lock:
            for tx in dict.fromkeys(hashes):
                k = method, tx
                if k in self.memo:
                    waiting[tx] = Future()
                    waiting[tx].set_result(self.memo[k])
                elif k in self.pending:
                    waiting[tx] = self.pending[k]
                else:
                    waiting[tx] = owned[tx] = self.pending[k] = Future()
        try:
            missing = {}
            for tx, future in owned.items():
                call = dict(jsonrpc='2.0', method=method, id=1, params=[tx])
                hit = self._obtain('Alchemy', ENDPOINT, call, cached_only=True)
                if self.offline or hit[1] == 'complete':
                    future.set_result(hit)
                else:
                    missing[tx] = call
            size = self.batch_size if method == RECEIPT else 1
            items = list(missing.items())
            for start in range(0, len(items), size):
                group = items[start:start+size]
                result = self._exchange([dict(call, id=i) for i, (_, call) in enumerate(group, 1)])
                for i, (tx, call) in enumerate(group, 1):
                    owned[tx].set_result(self._obtain('Alchemy', ENDPOINT, call, supplied=result[i]))
        finally:
            with self.lock:
                for tx, future in owned.items():
                    del self.pending[method, tx]
                    if not future.done():
                        future.set_result(FAIL)
                    if future.result()[1] == 'complete':
                        self.memo[method, tx] = future.result()
                        if len(self.memo) > 128:
                            self.memo.popitem(last=False)
        return {tx: f.result() for tx, f in waiting.items()}

    def rpc(self, method, params):
        if method not in COST:
            raise ValueError('unsupported RPC method')
        if method in (RECEIPT, TRACE):
            tx, = params
            return self.transactions(method, [tx])[tx]
        payload = dict(jsonrpc='2.0', method=method, id=1, params=params)
        return self._obtain('Alchemy', ENDPOINT, payload,
                            cached_only=self.offline_index and method == TRANSFERS)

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

    def normalize(self, item, receipt=None):
        tx = reads.rc._norm_hash(item['hash'])
        if receipt is None:
            receipt = self.required(RECEIPT, [tx])
        block = arena_events._num(item['blockNum'])
        if (not re.fullmatch('0x[a-f0-9]{64}', receipt['blockHash'])
                or receipt['transactionHash'] != tx or arena_events._num(receipt['blockNumber']) != block
                or receipt['status'] != '0x1'):
            raise ValueError
        row = {'hash': tx, 'from': reads.rc._norm_addr(item['from']),
               'to': reads.rc._norm_addr(item['to']), 'blockNumber': block,
               'transactionIndex': arena_events._num(receipt['transactionIndex']),
               'value': str(arena_events._num(item['rawContract']['value']))}
        if item['category'] == 'external':
            if (receipt['from'], receipt['to']) != (row['from'], row['to']):
                raise ValueError
            row.update(gasUsed=str(arena_events._num(receipt['gasUsed'])),
                       gasPrice=str(arena_events._num(receipt['effectiveGasPrice'])))
            if row['to'] == arena_events.ROUTER and int(row['value']):
                row['routerOperation'] = self.direction(row, receipt)
        elif item['category'] != 'internal':
            raise ValueError
        elif self.require_traces:
            traces = self.required('trace_transaction', [tx])
            path = arena_events.internal_path(dict(row, tx=tx, block=block, raw=row['value']),
                                              receipt, traces)
            if not path:
                raise ValueError
            row['traceId'] = '.'.join(map(str, path))
        else:
            # Provider identity only. Never interpret the suffix as a call path.
            uid = item.get('uniqueId')
            pattern = tx + r':internal:[A-Za-z0-9]+(?:[_.:-][A-Za-z0-9]+)*'
            if (not isinstance(uid, str) or len(uid) > 204 or not re.fullmatch(pattern, uid)
                    or receipt['blockHash'] == '0x' + '0' * 64
                    or item.get('transactionHash', tx) != tx
                    or item.get('success', True) is not True
                    or item.get('isReverted', False) is not False
                    or item.get('traceError') is not None
                    or not 0 < int(row['value']) < 2**256
                    or item.get('asset', 'ETH') != 'ETH'
                    or item['rawContract'].get('address') is not None
                    or item['rawContract'].get('decimal', '0x12') not in ('0x12', 18)
                    or item.get('isError', '0') not in ('0', '0x0')
                    or item.get('error') is not None or item.get('reverted', False) is not False
                    or item.get('removed', False) is not False or item.get('status', '0x1') != '0x1'
                    or item.get('blockHash', receipt['blockHash']) != receipt['blockHash']
                    or arena_events._num(item.get('transactionIndex', row['transactionIndex'])) != row['transactionIndex']):
                raise ValueError
            row['indexedLocation'] = 'alchemy-index:' + hashlib.sha256(uid.encode()).hexdigest()
            row['blockHash'] = receipt['blockHash']
        return row

    def direction(self, row, receipt):
        """Only an outer call with matching transaction and event can earn credit."""
        unknown = 'unresolved'
        try:
            tx = self.required('eth_getTransactionByHash', [row['hash']])
            if (tx['hash'] != row['hash'] or tx['from'] != row['from']
                    or tx['to'] != arena_events.ROUTER or tx['blockHash'] != receipt['blockHash']
                    or arena_events._num(tx['blockNumber']) != row['blockNumber']
                    or arena_events._num(tx['transactionIndex']) != row['transactionIndex']
                    or arena_events._num(tx['value']) != int(row['value'])
                    or not re.fullmatch('0x(?:[0-9a-fA-F]{2}){4,}', tx['input'])):
                return unknown
            prefix = tx['input'][:10].lower()
            if prefix == '0x574da717':
                return 'payout'
            edge = dict(row, asset='ETH', tx=row['hash'], raw=row['value'], location='outer',
                        block=row['blockNumber'], txIndex=row['transactionIndex'])
            if prefix == '0x44bc937b' and arena_events.evidence(edge, receipt):
                return 'deposit-event'
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
        return unknown

    def resolve(self, items):
        rows = []
        seen = set()
        for start in range(0, len(items), self.batch_size):
            group = items[start:start+self.batch_size]
            hashes = [reads.rc._norm_hash(item['hash']) for item in group]
            if len(set(hashes)) == 1:
                receipts = {hashes[0]: (self.required(RECEIPT, hashes[:1]), 'complete', '')}
            else:
                receipts = self.transactions(RECEIPT, hashes)
            for tx, item in zip(hashes, group):
                receipt, status, _ = receipts[tx]
                if status != 'complete':
                    raise ValueError
                row = self.normalize(item, receipt)
                if 'indexedLocation' in row:
                    if row['indexedLocation'] in seen:
                        raise ValueError('duplicate indexed identity')
                    seen.add(row['indexedLocation'])
                rows.append(row)
        return rows

    def history(self, action, address, start, end, page, offset):
        return self.index(action, address, start, end, page, offset, defer=True)

    def index(self, action, address, start, end, page, offset, *, defer=False):
        category = {'txlist': 'external', 'txlistinternal': 'internal'}.get(action)
        if not category or page != 1:
            return [], 'error', 'unsupported history request'
        rows = []
        try:
            for direction in ('from', 'to'):
                items = []
                for item in self.pages(address, category, start, end, direction):
                    items.append(dict(item, blockNumber=arena_events._num(item['blockNum'])))
                    if len(rows) + len(items) >= offset:
                        return rows + items, 'truncated', 'range ceiling'
                rows.extend(items if defer else self.resolve(items))
        except Exception:
            return [], 'error', 'incomplete native history'
        return rows, 'complete', ''


def smoke():
    try:
        reader = Alchemy(index_budget=3, retries=0)
        if reader.required('eth_chainId', []) != '0x1':
            return False
        query = dict(fromBlock=hex(14442835), toBlock=hex(14442835),
                     toAddress=reads.rc.RONIN_EXPLOITER, category=['internal'], maxCount='0x1')
        result = reader.required('alchemy_getAssetTransfers', [query])
        item, = result['transfers']
        if (item['category'] != 'internal' or item['to'].lower() != query['toAddress']
                or item['blockNum'] != query['fromBlock']):
            return False
        tx = reads.rc._norm_hash(item['hash'])
        call = dict(jsonrpc='2.0', method=RECEIPT, id=1, params=[tx])
        receipt, status, _ = reader._exchange([call], receipt_array=True)[1]
        return status == 'complete' and bool(reader.normalize(item, receipt))
    except Exception:
        return False
