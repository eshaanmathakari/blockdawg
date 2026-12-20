"""Normalize provider observations without merging equal transfers in one transaction."""
from collections import defaultdict,Counter
from fetch import number
from live import TRANSFER
import re

ETH='ETH'
def address(a):
    return isinstance(a,str) and re.fullmatch('0x[0-9a-f]{40}',a) is not None

class Book:
    def __init__(self):
        self.moves={};self.external={};self.positions={};self.accounts=defaultdict(set);self.issues=set()
    def add(self,rows,source):
        seen=Counter()
        for r in rows:
            a,b,h,n,k,x=r['from'],r['to'],r['tx'],r['block'],r['kind'],r['raw']
            if not (address(a) and (address(b) or not b) and re.fullmatch('0x[0-9a-f]{64}',h) and x>=0):
                self.issues.add(source+' malformed row');continue
            self.accounts[a].add(h);self.accounts[b].add(h)
            if r.get('index') is not None:
                if self.positions.setdefault(h,r['index'])!=r['index']:self.issues.add('position disagreement '+h)
            if k=='outer':
                old=self.external.setdefault(h,r.copy()|{'providers':[]})
                if (a,b,n,x,r['ok'])!=(old['from'],old['to'],old['block'],old['raw'],old['ok']):
                    self.issues.add('outer disagreement '+h)
                elif source not in old['providers']:old['providers'].append(source)
            if not r['ok'] or not x or not b or a==b:continue
            key=(n,h,k,a,b,r['asset'],x)
            seen[key]+=1
            event=self.moves.setdefault((*key,seen[key]),r.copy()|{'sources':{},'occurrence':seen[key]})
            event['sources'][source]=r['location']
            if r.get('index') is not None:event['index']=r['index']
    def events(self):
        rows=[]
        for r in self.moves.values():
            h=r['tx']
            if r['kind']=='outer' and (not self.external[h]['ok'] or 'outer disagreement '+h in self.issues):continue
            if h in self.external and not self.external[h]['ok']:continue
            rows.append(r|{'index':self.positions.get(h),'confidence':'Confirmed' if len(r['sources'])>1 else 'Probable'})
        return sorted(rows,key=order)
    def outgoing(self,a):
        return sorted([r for r in self.external.values() if r['from']==a],key=order)

def order(r):
    return (r['block'],r['index'] if r.get('index') is not None else 10**9,r['tx'],r.get('sequence',0),r['location'])
def row(h,n,i,k,a,b,x,loc,ok=True,asset=ETH,fee=0,seq=0):
    return {'tx':h.lower(),'block':number(n),'index':None if i is None else number(i),'kind':k,'from':a.lower(),
            'to':(b or '').lower(),'asset':asset.lower() if asset!=ETH else ETH,'raw':number(x),'location':loc,
            'ok':ok,'fee':fee,'sequence':seq}
def index_rows(rows,action,seed_lookup=False):
    for j,r in enumerate(rows):
        ok=r.get('isError','0')=='0' and r.get('txreceipt_status')!='0'
        k={'txlist':'outer','txlistinternal':'trace','tokentx':'log'}[action]
        balance=seed_lookup and k=='trace' and r.get('type') in ('suicide','selfdestruct')
        if balance and (r.get('isError')!='0' or r.get('traceId') is None):continue
        if k=='trace' and not balance and r.get('type')!='call':continue
        loc={'outer':'outer','trace':'trace:'+str(r.get('traceId')),'log':'log:'+str(r.get('logIndex','unindexed'))}[k]
        if balance:loc='index:'+str(r['traceId'])
        yield row(r.get('hash') or r['transactionHash'],r['blockNumber'],r.get('transactionIndex'),k,
                  r['from'],r['to'],r['value'],loc,ok,r['contractAddress'] if k=='log' else ETH,
                  int(r['gasUsed'])*int(r['gasPrice']) if k=='outer' else 0,j if k!='outer' else 0)

def token(l,h,n,i,ok):
    topics=l['topics']
    if (not ok or l.get('removed') or len(topics)!=3 or topics[0]!=TRANSFER
        or any(not re.fullmatch('0x0{24}[0-9a-f]{40}',t) for t in topics[1:])
        or not re.fullmatch('0x[0-9a-f]{64}',l['data'])):return
    j=number(l['logIndex'])
    yield row(h,n,i,'log','0x'+topics[1][-40:],'0x'+topics[2][-40:],l['data'],'log:'+str(j),True,l['address'],seq=j)
def calls(traces,h,n,i,ok):
    failures=[r['traceAddress'] for r in traces if r.get('error')]
    for j,r in enumerate(traces):
        path=r['traceAddress'];a=r.get('action') or {}
        if not path or not ok or a.get('callType',a.get('type'))!='call' or not a.get('value'):continue
        if any(path[:len(p)]==p for p in failures):continue
        yield row(h,n,i,'trace',a['from'],a['to'],a['value'],'trace:'+('.'.join(map(str,path))),seq=j+1)
def sqd_rows(b):
    n=b['header']['number']
    for t in b.get('transactions',[]):
        i=t['transactionIndex'];h=t['hash'];ok=number(t['status'])==1
        yield row(h,n,i,'outer',t['from'],t.get('to'),t['value'],'outer',ok,fee=number(t['gasUsed'])*number(t['effectiveGasPrice']))
        yield from calls([x for x in b.get('traces',[]) if x['transactionIndex']==i],h,n,i,ok)
        for l in b.get('logs',[]):
            if l['transactionIndex']==i and l['transactionHash']==h:yield from token(l,h,n,i,ok)
def rpc_rows(tx,rec,traces):
    h=tx['hash'];i=number(tx['transactionIndex']);n=number(tx['blockNumber'])
    if (h!=rec['transactionHash'] or tx['blockHash']!=rec['blockHash'] or i!=number(rec['transactionIndex'])
        or n!=number(rec['blockNumber']) or (tx['from'],tx['to'])!=(rec['from'],rec['to'])):raise ValueError('transaction mismatch')
    ok=number(rec['status'])==1
    yield row(h,n,i,'outer',tx['from'],tx.get('to'),tx['value'],'outer',ok,fee=number(rec['gasUsed'])*number(rec['effectiveGasPrice']))
    yield from calls([r for r in traces if r['transactionHash']==h and number(r['blockNumber'])==n],h,n,i,ok)
    for l in rec['logs']:yield from token(l,h,n,i,ok)
