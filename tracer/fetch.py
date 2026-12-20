"""Anonymous historical reads only. Persist every attempt, cache by payload and host."""
import json,gzip,hashlib,time,urllib.request as http,urllib.error,email.utils,datetime
from pathlib import Path
import threading
from urllib.parse import urlencode

from networks import NETWORKS,hosts
READS={'eth_blockNumber','eth_chainId','eth_getBlockByNumber','eth_getTransactionByHash','eth_getTransactionReceipt',
       'trace_transaction','eth_getBalance','eth_getCode','eth_getTransactionCount'}
class Missing(Exception):pass
class Redirect(http.HTTPRedirectHandler):
    def redirect_request(self,*args):return None
def encode(x):return json.dumps(x,separators=(',',':'),sort_keys=True).encode()
def digest(x):return hashlib.sha256(x).hexdigest()
def number(x):return int(x,0) if isinstance(x,str) else int(x)
def delay(header,i):
    try: t=float(header)
    except (ValueError,TypeError):
        try:t=email.utils.parsedate_to_datetime(header).timestamp()-time.time()
        except (ValueError,TypeError,OverflowError):t=0
    return max(2**i,t)
def compact(k,v):
    if v is None:return None
    if k=='eth_getBlockByNumber':return {f:v[f] for f in ('hash','number','timestamp')}
    if k=='eth_getCode':return v!='0x'
    if k=='eth_getTransactionByHash':return {f:v.get(f) for f in ('from','to','value','transactionIndex','blockNumber','hash','blockHash')}
    if k=='trace_transaction':return [{f:x.get(f) for f in ('error','traceAddress','type','transactionHash','transactionPosition','blockNumber','blockHash')}|{'action':{f:x['action'].get(f) for f in ('from','to','value','callType','address','refundAddress','balance')}} for x in v]
    if k=='eth_getTransactionReceipt':
        return {f:v.get(f) for f in ('blockHash','transactionHash','transactionIndex','from','to','status','blockNumber','effectiveGasPrice','gasUsed')}|{'logs':[{f:l.get(f) for f in ('address','topics','logIndex','data','removed')} for l in v['logs'] if len(l['topics'])==3 and l['topics'][0].startswith('0xddf252ad')]}
    return v
def project(provider,payload,body):
    if provider=='SQD' and payload:return [json.loads(l) for l in body.splitlines() if l.strip()]
    obj=json.loads(body)
    if provider=='Llama':
        from feed import project_feed
        return project_feed(obj)
    if provider=='SQD':return obj
    if provider=='Routescan':
        if isinstance(obj.get('result'),list):
            return [{k:v for k,v in x.items() if k in 'blockNumber timeStamp transactionIndex hash transactionHash from to value type traceId contractAddress logIndex isError txreceipt_status gasUsed gasPrice nonce'.split()} for x in obj['result']]
        return {'error':str(obj.get('result') or obj.get('message'))[:140]}
    def one(q,r):
        if r.get('id')!=q['id'] or 'error' in r:return {'error':str(r.get('error',{}).get('code','rpc'))}
        if q['method']=='eth_getBlockByNumber' and q['params'][1] and r.get('result'):
            b=r['result']
            return {'number':b['number'],'hash':b['hash'],
                    'transactions':[compact('eth_getTransactionByHash',x) for x in b['transactions'] if number(x['value'])>0]}
        return compact(q['method'],r.get('result'))
    if isinstance(payload,list):
        if not isinstance(obj,list):return {'error':'batch'}
        rs={r.get('id'):r for r in obj}
        return [one(q,rs.get(q['id'],{})) for q in payload]
    return one(payload,obj)

class Tape:
    projection = staticmethod(project)
    def __init__(self,path,live=False,budget=5000,chain=1):
        self.chain=chain;self.net=NETWORKS[chain];self.hosts=hosts(chain)
        self.lock=threading.Lock(); self.path=Path(path); self.live=live;self.budget=budget
        if live:self.path.mkdir(parents=True,exist_ok=True)
        self.last={};self.cache={};self.down=set();self.counts={};self.calls=0
        for p in sorted(self.path.glob('*.gz')):
            row=json.loads(gzip.decompress(p.read_bytes()))
            if row['key']!=digest(encode([row['url'],row['payload']])):raise ValueError('capture key mismatch')
            if not row['url'].startswith(self.hosts[row['provider']]) or (row['provider']=='SQD' and row['payload'] and '/'+self.net.dataset+'/' not in row['url']):
                raise ValueError('use a separate capture folder per network')
            self.index(row)
        self.reserved=self.calls
        self.booked=self.counts.copy()
    def index(self,row):
        self.calls+=1
        host=row['provider'];self.counts[host]=self.counts.get(host,0)+1
        if (host=='dRPC' and row['status']==200 and isinstance(row.get('payload'),list)
                and isinstance(row.get('value'),list)):
            for q,r in zip(row['payload'],row['value']):
                if (isinstance(q,dict) and q.get('method')=='eth_getBlockByNumber'
                        and isinstance(r,dict) and 'parentHash' in r and q['params'][1] is False):
                    self.linked_headers=getattr(self,'linked_headers',{})
                    if self.linked_headers.setdefault(q['params'][0],r)!=r:
                        raise ValueError('conflicting linked headers')
        self.cache[row['key']]=row
        if row['status'] in (401,403):self.down.add(host)
    def cached(self,host,suffix,payload):return digest(encode([self.hosts[host]+suffix,payload])) in self.cache
    def ask(self,host,suffix='',payload=None):
        url=self.hosts[host]+suffix
        key=digest(encode([url,payload]))
        if key in self.cache:
            r=self.cache[key]
            if r['status']==200 and 'value' in r:return r['value']
            # Replay the same failure text as the last live attempt. The tape
            # retains HTTP status and time for each attempt, including retries.
            raise Missing(host+' HTTP '+str(r['status']))
        if host in self.down:raise Missing(host+' stopped')
        if not self.live:
            if self.calls>=self.budget:raise Missing('budget')
            raise Missing(host+' absent from tape')
        for i in range(6):
            with self.lock:
                if host in self.down:raise Missing(host+' stopped')
                if self.reserved>=self.budget or (host=='Routescan' and self.booked.get(host,0)>=10000):raise Missing('budget')
                self.reserved+=1
                self.booked[host]=self.booked.get(host,0)+1
                slot=self.reserved
                pause={'SQD':.505,'Routescan':.505,'dRPC':.4,'PublicNode':.5,'BSC':.4,'Llama':1}[host]
                time.sleep(max(0,self.last.get(host,0)+pause-time.monotonic()))
                self.last[host]=time.monotonic()
            request=http.Request(url,encode(payload) if payload else None,{'User-Agent':'BlockDawg-private-prototype/1','Content-Type':'application/json','Accept-Encoding':'gzip'})
            row=dict(key=key,provider=host,url=url,payload=payload,at=datetime.datetime.now(datetime.timezone.utc).isoformat(),status=0)
            try:
                try:r=http.build_opener(Redirect).open(request,timeout=70)
                except urllib.error.HTTPError as e:r=e
                with r:
                    row.update(status=r.code,retry=r.headers.get('Retry-After'))
                    raw=r.read()
                    row.update(size=len(raw),sha256=digest(raw))
                    if r.headers.get('Content-Encoding')=='gzip':raw=gzip.decompress(raw)
                    if r.code==200:row['value']=self.projection(host,payload,raw)
                    elif r.code==400:row['reason']=raw[:190].decode(errors='replace')
            except (OSError,ValueError,TypeError,KeyError,EOFError,AttributeError) as exc:row['error']=type(exc).__name__
            p=self.path/f'{slot:05d}.gz'
            p.with_suffix('.tmp').write_bytes(gzip.compress(encode(row)))
            p.with_suffix('.tmp').replace(p)
            with self.lock:self.index(row)
            status=row['status']
            print(self.calls,host,status,row.get('size'),row.get('retry'),row.get('reason',''),flush=True)
            if status==200 and 'value' in row:return row['value']
            if i==5 or (status not in (0,429) and status<500):break
            time.sleep(delay(row.get('retry'),i))
        raise Missing(host+' HTTP '+str(status))
    def rpc(self,k,*params,host='dRPC'):
        assert k in READS
        if k=='eth_getBlockByNumber' and host=='dRPC' and len(params)==2 and params[1] is False:
            # A revision can carry compact parent-linked headers in RPC batches.
            linked=getattr(self,'linked_headers',{})
            if params[0] in linked:
                return linked[params[0]]
        result=self.ask(host,'',dict(jsonrpc='2.0',id=1,method=k,params=list(params)))
        if result is None or isinstance(result,dict) and 'error' in result:raise Missing(host+' '+k+' unavailable')
        return result
    def head(self):
        for h in ('dRPC','PublicNode'):
            try:return number(self.rpc('eth_blockNumber',host=h))
            except Missing:pass
        raise Missing('head unavailable')
    def header(self,n):
        for h in ('dRPC','PublicNode'):
            try:return self.rpc('eth_getBlockByNumber',hex(n),False,host=h)
            except Missing:pass
        raise Missing('header unavailable')
    def window(self,start,days):
        head=self.head()
        if start+65>head or not 1<=days<=365:raise ValueError('historical blocks required')
        target=number(self.header(start)['timestamp'])+86400*days
        # Reuse a captured pair bracketing the exact UTC boundary.
        stamps={number(r['value']['number']):number(r['value']['timestamp']) for r in self.cache.values()
                if isinstance(r.get('payload'),dict) and r['payload'].get('method')=='eth_getBlockByNumber'
                and isinstance(r.get('value'),dict) and 'timestamp' in r['value']}
        for h in sorted(stamps):
            if h+1 in stamps and stamps[h]<=target<stamps[h+1] and h+65<=head:return h
        lo,hi=start,start+days*9000
        while number(self.header(min(hi,head-65))['timestamp'])<=target:
            if hi>=head-65:raise ValueError('window not historical')
            hi+=days*9000
        hi=min(hi,head-65)
        while hi>lo+1:
            a=number(self.header(lo)['timestamp'])
            b=number(self.header(hi)['timestamp'])
            mid=max(lo+1,min(hi-1,lo+(hi-lo)*(target-a)//(b-a)))
            if number(self.header(mid)['timestamp'])<=target:lo=mid
            else:hi=mid
        return lo
