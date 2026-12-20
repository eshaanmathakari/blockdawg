"""Historical incident credits. Receipt-bound RPC movement plus a separate index."""
import re
from urllib.parse import urlsplit
from fetch import number
from anchor import require, validate, resolve_path
from normalize import address, ETH, rpc_rows, sqd_rows
from live import stream
from networks import NETWORKS


def policy(doc, chain):
    require(doc['version']=='incident-credits/1' and doc['chainId']==chain, 'manifest network mismatch')
    rows=doc['credits']
    require(type(doc['cutoff']) is int and isinstance(rows,list) and rows,'missing cutoff or credits')
    seen=set()
    for c in rows:
        ref=urlsplit(c['source'])
        require(ref.scheme=='https' and ref.hostname and not ref.username and not ref.password
                and not any(x in c['source'] for x in '()\n\r ') and c['support'] in
                ('published transaction','published aggregate','ledger only'), 'invalid provenance')
        require(re.fullmatch('0x[0-9a-f]{64}',c['tx']) and c['tx'] not in seen, 'duplicate or malformed credit')
        seen.add(c['tx'])
        require(type(c['block']) is int and 0<c['block']<=doc['cutoff'] and
                type(c['index']) is int and c['index']>=0 and
                all(address(c[k]) and int(c[k],16) for k in ('sender','recipient')) and
                c['sender']!=c['recipient'] and re.fullmatch('[1-9][0-9]*',c['raw']), 'bad credit')
        if c['kind']=='log':
            require(address(c['asset']) and int(c['asset'],16) and
                    re.fullmatch('log:(0|[1-9][0-9]*)',c['location']),'token log required')
        else:
            require(c['kind'] in ('outer','trace') and c['asset']==NETWORKS[chain].native,'bad native credit')
    require(len({(c['block'],c['index']) for c in rows})==len(rows),'conflicting credit positions')
    return sorted(rows,key=lambda c:(c['block'],c['index']))


def canonical(t, credit):
    h,n=credit['tx'],credit['block']
    methods=['eth_getTransactionByHash','eth_getTransactionReceipt']
    if credit['kind']=='trace':
        methods.append('trace_transaction')
    batch=[dict(id=i,method=m,params=[h],jsonrpc='2.0') for i,m in enumerate(methods,1)]
    if t.cached('dRPC','',batch) or t.live:
        items=t.ask('dRPC','',batch)
    else:
        items=[t.rpc(m,h) for m in methods]
    require(isinstance(items,list) and len(items)==len(batch) and all(items),'missing credit records')
    tx,receipt=items[:2]
    header=t.rpc('eth_getBlockByNumber',hex(n),False)
    require(tx['hash']==h and validate(tx,receipt,header)==(n,credit['index']),'wrong historical credit')
    return tx,receipt,header,items[2] if len(items)>2 else []


def select(rows, c):
    asset=c['asset'] if c['kind']=='log' else ETH
    matches=[m for m in rows if m['tx']==c['tx'] and m['ok'] and m['kind']==c['kind'] and
             m['asset']==asset and (m['from'],m['to'],m['raw'],m['block'],m['index'])==
             (c['sender'],c['recipient'],int(c['raw']),c['block'],c['index'])
             and (c['kind']!='log' or m['location']==c['location'])]
    require(len(matches)==1,'ambiguous or missing credit')
    if 'pairedDebit' in c:
        d=c['pairedDebit']
        require(address(d['asset']) and d['asset']!=asset and re.fullmatch('[1-9][0-9]*',d['raw']),
                'bad debit asset or quantity')
        debit=[m for m in rows if m['tx']==c['tx'] and m['ok'] and m['kind']=='log'
               and m['asset']==d['asset'] and m['from']==c['recipient'] and m['to']==c['sender']]
        require(len(debit)==1 and debit[0]['raw']==int(d['raw']) and debit[0]['location']==d['location'],
                'unverified paired debit')
    return matches[0]


def checked(t,c):
    tx,receipt,header,traces=canonical(t,c)
    rows=list(rpc_rows(tx,receipt,traces))
    m=select(rows,c)
    if c['kind']=='trace':
        actual=resolve_path(tx,receipt,header,traces,c['recipient'],'dRPC',t.chain)
        require(actual['location']==m['location'] and actual['raw']==m['raw'],'unbound internal credit')
        m.update(execution=dict(actual['execution'],receiptProvider='dRPC'))
    require(c.get('location',m['location'])==m['location'],'RPC path mismatch')
    n=c['block']
    def candidates():
        for record in list(t.cache.values()):
            if record['provider']=='SQD' and record.get('payload') and record['status']==200:
                for b in record.get('value',[]):
                    if b['header']['number']==n and any(x['hash']==c['tx'] for x in b.get('transactions',[])):
                        yield b
    blocks=list(candidates())
    if not blocks and t.live:
        blocks=list(stream(t,[c['recipient']],n,n))
    require(blocks,'missing corroborating historical index')
    locations=set()
    for b in blocks:
        require(b['header']['hash']==header['hash'],'block disagreement')
        hits=[x for x in b['transactions'] if x['hash']==c['tx']]
        require(len(hits)==1 and hits[0]['transactionIndex']==c['index'] and number(hits[0]['status'])==1,
                'index transaction mismatch')
        item=select(list(sqd_rows(b)),c)
        locations.add(item['location'])
    require(len(locations)==1,'inconsistent index location')
    # Filtered internal trace ordinals can differ. Only RPC supplies the canonical path.
    m['creditProof']=dict(blockHash=header['hash'],rpcLocation=m['location'],indexLocation=locations.pop(),
                          source=c['source'],support=c['support'],pairedDebit=c.get('pairedDebit'))
    return m,rows,'dRPC',{'SQD':m['creditProof']['indexLocation']}
