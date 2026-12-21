"""Historical cross-transaction incident manifests. One queue per address and asset."""
from collections import Counter,defaultdict
from fractions import Fraction
import json

from credit_records import policy,checked,canonical
from anchor import require
from fetch import Tape, number
from live import TRANSFER
from discover import run_many
from multi import check_allocations
from flow import allocate_many,group_edges,validate_seeds,order
from normalize import token,rpc_rows,ETH
from networks import render
from reporting import make,write,WARNING,METHOD,txlink,pct


COVERAGE_NOTICE = 'Provider coverage can be incomplete. No assertion of incident-wide recovery.'


def debit_window(t,seeds,end):
    """Offline direct token diagnostic. Require a contiguous, sender-filtered log tape."""
    pairs={(s['asset'],s['to']) for s in seeds}
    require(not t.live and len(pairs)==1 and seeds[0]['asset']!=ETH,'one token and recipient, replay only')
    asset,payer=pairs.pop()
    pos=min(s['block'] for s in seeds)
    pages={}
    for record in t.cache.values():
        requests=record.get('payload')
        if record['provider']!='dRPC' or not isinstance(requests,list) or record['status']!=200:
            continue
        values=record.get('value')
        if not isinstance(values,list) or len(values)!=len(requests):
            continue
        for req,logs in zip(requests,values):
            if req['method']!='eth_getLogs' or not isinstance(logs,list):
                continue
            q,=req['params']
            if set(q)!={'address','topics','fromBlock','toBlock'} or q['address']!=asset or q['topics']!=[TRANSFER,'0x'+'0'*24+payer[2:]]:
                continue
            lo,hi=number(q['fromBlock']),number(q['toBlock'])
            require(lo<=hi and len(logs)<10000 and lo not in pages,'ambiguous token page')
            pages[lo]=(hi,logs)
    events=[];seen=set()
    while pos<=end:
        require(pos in pages,'incomplete token debit coverage')
        hi,logs=pages[pos]
        for l in logs:
            n=number(l['blockNumber']);i=number(l['transactionIndex']);h=l['transactionHash']
            require(pos<=n<=hi and l['removed'] is False,'removed or misplaced token event')
            if n>end:continue
            m,=token(l,h,n,i,True)
            key=h,m['location']
            require(key not in seen and m['asset']==asset and m['from']==payer,'ambiguous token log')
            seen.add(key)
            tx,rc,b,_=canonical(t,dict(tx=h,block=n,index=i,kind='log'))
            require(b['hash']==l['blockHash'] and [x for x in rpc_rows(tx,rc,[]) if x['location']==m['location']]==[m],
                    'unverified debit')
            if m['to']!=payer and m['raw']:
                events.append(dict(m,confidence='Probable',sources={'dRPC':m['location']}))
        pos=hi+1
    return events


def combine(seeds,allocations,labels,chain):
    totals=defaultdict(Counter)
    lots=[];movements=[];balances=[]
    used=Counter();capacity={}
    def consume(row, amount):
        # Amount and counterparties describe a location, never additional capacity.
        loc=row.get('sources',{}).get('dRPC',row['location'])
        if row['kind']=='outer':
            require(loc==row['location']=='outer','conflicting outer location')
        if row['kind']=='log' and row['location']!='log:unindexed':
            require(loc==row['location'],'conflicting log location')
        slot=chain,row['tx'],loc
        signature=(row['block'],row['index'],row['kind'],row['from'],row['to'],row['asset'],row['raw'])
        require(capacity.setdefault(slot,signature)==signature,'conflicting payment identity')
        used[slot]+=amount
        require(0<=amount and used[slot]<=row['raw'],'reused payment capacity')

    for j,(s,a) in enumerate(zip(seeds,allocations,strict=True),1):
        require(a['fees']+sum(x['basis'] for x in a['left'])==s['raw'],'origin is not balanced')
        unit=s['asset']
        totals[unit]['principal']+=s['raw']
        totals[unit]['fees']+=a['fees']
        totals[unit]['endpointBasis']+=sum(x['basis'] for x in a['left'])
        totals[unit]['labelledBasis']+=sum(x['basis'] for x in a['left'] if x['address'] in labels)
        lots.append(dict(origin=j,credit=s,feeBasis=a['fees']))
        balances.extend(dict(x,origin=j,basisAsset=unit) for x in a['left'])
        for x in a['flows']:
            require(x['amount']>0,'empty payment')
            consume(x,x['amount'])
            if 'swapOutput' in x:
                y=x['outputEvidence']
                require((x['tx'],x['block'],x['index'],x['from'],x['swapOutput'])==
                        (y['tx'],y['block'],y['index'],y['to'],y['asset']),'detached return')
                consume(y,x['swapRaw'])
            movements.append(dict(x,origin=j,basisAsset=unit))
    for k,v in totals.items():
        require(v['principal']==v['fees']+v['endpointBasis'],'asset conservation')
        v['labelledShare']=pct(v['labelledBasis'],v['principal'])
    movements.sort(key=order)
    report=dict(version='incident-credits/1',chainId=chain,notice=WARNING,method=METHOD,
                credits=lots,byAsset=dict(totals),endpoints=balances,movements=movements,
                edges=group_edges(movements),nodes={x:dict(label=y) for x,y in labels.items()
                if any(m['to']==x for m in movements)})
    return report


def emit(out,r):
    lines=['# Historical incident credits','',WARNING,'',r['method'],'',r['scope'],
           f"Cutoff {r['cutoff']} · {r['attempts']} recorded history and credit requests.",
           'Separate original units by asset. Labelled basis and fees are in those units.',
           '','| Asset | Principal | Fees | Endpoint basis | Labelled basis | Share |','|---|---:|---:|---:|---:|---:|']
    for k,v in r['byAsset'].items():
        lines.append(f"| {k} | {v['principal']} | {v['fees']} | {v['endpointBasis']} | {v['labelledBasis']} | {v['labelledShare']} |")
    lines+=['','## Credits','',
            'RPC and SQD agree on each movement. The RPC execution path is used where index ordinals differ.',
            'A documented aggregate supports selection only. See the source and raw amounts for each credit.']
    link=lambda h:txlink(h,r['chainId'])
    for item in r['credits']:
        m=item['credit'];proof=m['creditProof']
        lines.append(f"- {item['origin']}. {link(m['tx'])} · {m['raw']} {m['asset']} · {m['location']} · SQD {proof['indexLocation']} · [{proof['support']}]({proof['source']})")
    lines+=['','## Allocations','',
            '| Credit | Hop | Transaction | Location | To | Asset | Allocated | Confidence |',
            '|---:|---:|---|---|---|---|---:|---|']
    for m in r['movements']:
        lines.append(f"| {m['origin']} | {m['hop']} | {link(m['tx'])} | {m['location']} | {m['to']} | {m['asset']} | {m['amount']} | {m['confidence']} |")
    if 'poolReview' in r:
        p=r['poolReview']
        lines+=['','## Historical source pool payments','',
                f"{p['exact']} of {p['candidatePayments']} with an exact execution path. {p['evidenceAttempts']} supplemental requests.",
                'These payments overlap the labelled balances. Mixing and later destinations are unknown.']
        lines.extend(f"- {link(x['tx'])} · {x['location']} · {x['allocated']} raw · {x['confidence']} · [pool]({x['source']})" for x in r['terminalEvents'])
    lines+=['','## Scope limits','']+['- '+x for x in r['issues']]
    lines+=['','See incident.json for exact lots, origin fees and evidence. No cross-asset total.']
    out.mkdir(parents=True)
    write(out/'incident.json',r)
    (out/'incident.md').write_text('\n'.join(lines)+'\n')


def execute(a, *, use_labels=True, history_split=None):
    require(not (a.address or a.tx or a.asset or a.block or a.recipient or a.history_only or a.bridge
                 or a.native_bridge or a.index_fallback or a.through is not None),'manifest supplies credits and cutoff')
    require(not a.pools or a.replay and a.chain==1 and not a.token_debits,'pool evidence requires Ethereum replay')
    doc=json.loads(a.incident.read_bytes())
    requested=policy(doc,a.chain)
    end=doc['cutoff']
    paired=getattr(a,'paired_debits',False)
    if paired:
        import paired_debits
        paired_debits.preflight(a.chain,requested,end)
    require(not a.token_debits or not a.live,'--token-debits is replay only')
    t=Tape(a.live or a.replay,bool(a.live),a.budget,a.chain)
    if paired:
        t.projection=paired_debits.project
    if history_split is not None:
        require(not a.live, 'split is a pinned replay option')
        t.history_split=history_split
    require(number(t.rpc('eth_chainId'))==a.chain and number(t.rpc('eth_blockNumber'))>end+64,'wrong chain or cutoff')
    credits=[checked(t,c) for c in requested]
    seeds=[x[0] for x in credits]
    validate_seeds(seeds,True)
    if paired:
        events,review=paired_debits.verify(t,seeds[0],end)
        allocations=allocate_many(seeds,events,{seeds[0]['to']},set(),1,incident=True)
        report=combine(seeds,allocations,{},a.chain)
        paired_debits.describe(report,review)
    elif a.token_debits:
        events=debit_window(t,seeds,end)
        allocations=allocate_many(seeds,events,{seeds[0]['to']},set(),1,incident=True)
        report=combine(seeds,allocations,{},a.chain)
        report.update(scope='Direct token debits only. One hop. Receipt and log records share one provider.',
                      issues=['No general address history, service labels or native fee accounting in this view.'])
    else:
        results=[list(x) for x in run_many(t,credits,end,a.hops,a.floor,incident=True,use_labels=use_labels)]
        check_allocations(t,seeds,results,a.hops,incident=True)
        book,_,_,labels,_,_,coverage=results[0]
        report=combine(seeds,[r[1] for r in results],labels,a.chain)
        origins=[]
        for s,res in zip(seeds,results):
            res[5]=res[5]&set(res[1]['first'])
            res[2]={k:v for k,v in res[2].items() if k in res[1]['first']}
            detail=make(s,end,a.hops,a.floor,res,dict(note='Joint history.',total=t.calls,checkedTransactions=len(getattr(book,'rpc_samples',{}))))
            origins.append({k:detail[k] for k in ('nodes','summary','endpoints','strictRootSendBounds')})
        report.update(scope=f"Full tracer · {a.hops} hop cap · aggregate floor {a.floor} by original asset.",
                      originDetails=origins,issues=sorted(book.issues),coverage=coverage)
        if a.pools:
            import pool
            pool.review(report,pool.registry(a.pools[0]),Tape(a.pools[1]))
    report.update(attempts=t.calls,cutoff=end,providers=t.counts)
    if a.chain!=1:
        report.update(callAccounting=dict(note='Historical incident manifest.'))
        report=render(report,a.chain)
    if not report['issues']:
        report['issues'].append(COVERAGE_NOTICE)
    emit(a.out,report)
    print(len(seeds),'credits',report['byAsset'])
