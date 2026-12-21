from batch import *
from normalize import *
from live import *
from flow import *
from pathlib import Path

def read_index(t,book,addrs,start,end):
    def query(item):
        a,action=item
        rows=[]
        try:
            hashes=set()
            for raw in routes(t,a,start,end,action):
                rows.append(raw)
                hashes.add(raw.get('hash') or raw.get('transactionHash'))
                # The service threshold stops expansion. A checkpoint must
                # still reconcile every row in the page already captured.
                if len(hashes)>5000 and (not getattr(t,'graph',None) or len(rows)%10000==0):break
            if action=='tokentx' and getattr(getattr(t,'graph',None),'validated_projections',False):
                # Validate and count the entire page first. An index omission
                # never supplies another source for a canonical token event.
                rows=[r for r in rows if 'logIndex' in r]
            if action=='txlistinternal' and getattr(book,'balance_seeds',None):
                from anchor import corroborated_balances
                extra=corroborated_balances(rows,book.balance_seeds)
                return list(index_rows(rows,action))+extra,None
            return list(index_rows(rows,action,getattr(book,'seed_lookup',False))),None
        except (Missing,KeyError,TypeError,ValueError) as exc:
            return [],f'{a} {action} {exc}'
    req=[(a,k) for a in sorted(addrs) for k in ('txlist','txlistinternal','tokentx')]
    serial = getattr(t, "graph", None) or getattr(t, "serial_history", False)
    for rows,issue in (map(query,req) if serial else parallel(query,req)):
        if issue:book.issues.add(issue)
        book.add(rows,'Routescan')
def from_sqd(t,book,addrs,start,end):
    last=None
    try:
        for b in stream(t,addrs,start,end):
            book.add(sqd_rows(b),'SQD');last=b['header']['number']
    except (Missing,ValueError,KeyError,TypeError) as exc:
        book.issues.add(f'SQD after {last} {exc}')
    return last
def is_mixed(prior,asset,amount):
    return prior*10>amount if asset==ETH and prior is not None else None

def completeness(book,addr,st):
    xs=book.outgoing(addr);n=st['nonceStart'];m=st['nonceEnd']
    diff=m-n if None not in (n,m) else None
    return dict(nonceDelta=diff,externalCount=len(xs),nonceMatch=st['code'] is False and diff==len(xs),
                distinctTransactions=len(book.accounts[addr]))
def trace_seed(t,h,asset=ETH,recipient=None):
    try:
        return rpc_seed(t,h,asset,recipient,'dRPC')
    except Missing:
        if t.chain==1:raise
    try:
        if number(t.rpc('eth_chainId',host='PublicNode'))!=t.chain:raise ValueError('wrong network')
        return rpc_seed(t,h,asset,recipient,'PublicNode')
    except Missing:
        # Only a successful, indexed, historical native outer in this chain's sample.
        if asset!=ETH or not recipient:raise
        for record in t.cache.values():
            q=record['payload']
            if record['provider']!='SQD' or not q or q.get('transactions')!=[{}]:continue
            for b in record.get('value',[]):
                n=b['header']['number']
                for x in b.get('transactions',[]):
                    if (x['hash']==h and x.get('to')==recipient and number(x['status'])==1
                            and number(x['value'])>0 and n+65<=t.head()):
                        seed=row(h,n,x['transactionIndex'],'outer',x['from'],recipient,x['value'],'outer')
                        t.seed_source='SQD'
                        return seed,[seed]
        raise

def rpc_seed(t,h,asset,recipient,host):
    tx=t.rpc('eth_getTransactionByHash',h,host=host)
    if tx['hash']!=h or number(tx['blockNumber'])+65>t.head():raise ValueError('historical seed required')
    rec=t.rpc('eth_getTransactionReceipt',h,host=host)
    # An explicit positive outer seed on the new chains needs no execution RPC.
    try:tr=[] if t.chain!=1 and number(tx['value'])>0 and tx.get('to')==recipient else t.rpc('trace_transaction',h,host=host)
    except Missing:tr=[]
    if number(rec['status'])!=1:raise ValueError('unsuccessful seed transaction')
    rows=list(rpc_rows(tx,rec,tr))
    from anchor import checked_credit,BALANCE
    outer=number(tx['value'])>0 and (recipient is None or tx['to']==recipient)
    if asset==ETH and (any(v['type'] in BALANCE for v in tr) or
            (not outer and (not tr or t.chain==42161))):
        seed=checked_credit(t,tx,rec,tr,recipient,host)
        t.seed_source=seed['execution']['provider']
        return seed,[seed]
    candidates=[r for r in rows if r['asset']==asset and r['ok'] and r['raw'] and (recipient is None or r['to']==recipient)]
    back=[r for r in candidates if r['to']==tx['from']]
    if len(back)==1:seed=back[0]
    elif len(candidates)==1:seed=candidates[0]
    else:raise ValueError('select a unique seed credit with --recipient and --asset')
    t.seed_source=host
    return seed,rows
def run(t,seed,seedrows,end,hops=8,floor=Fraction(1,1000),secondary=False,prior=()):
    credits=[(seed,seedrows,getattr(t,'seed_source','dRPC'),getattr(t,'seed_index',{}))]
    return run_many(t,credits,end,hops,floor,secondary,prior)[0]


def run_many(t,credits,end,hops,floor,secondary=False,prior=(),incident=False,*,use_labels=True):
    seeds=[s for s,_,_,_ in credits]
    validate_seeds(seeds,incident)
    start=min(s['block'] for s in seeds)
    if use_labels and t.chain==1 and not Path(__file__).with_name("labels.json").is_file():
        raise SystemExit("Run tracer/build_labels.py with the pinned public CSV first. See tracer/README.md.")
    labels=json.loads(Path(__file__).with_name('labels.json').read_text()) if use_labels and t.chain==1 else {}
    book=Book()
    from anchor import BALANCE
    book.balance_seeds=[s for s in seeds if s.get('execution',{}).get('recordType') in BALANCE]
    for seed,seedrows,origin,index in credits:
        book.add(seedrows,origin)
        for provider,location in index.items():
            book.add([seed|dict(location=location)],provider)
        if origin=='SQD' and 'execution' in seed:
            book.issues.add('RPC execution unavailable. SQD path checked against RPC receipt and header.')
        elif origin!='dRPC':book.issues.add('dRPC seed record unavailable. Used '+origin+' for seed.')
    for b in prior:
        if start<=b['header']['number']<=end:book.add(sqd_rows(b),'SQD')
    states={};expanded=set();stops=set(labels);skip={};covered=[]
    while True:
        allocations=allocate_many(seeds,book.events(),expanded,stops,hops,book.external.values(),incident)
        todo=incident_frontier(seeds,allocations,expanded,stops|set(skip),hops,floor) if incident else sorted({a for r,s in zip(allocations,seeds)
                     for a in frontier(r,expanded,stops|set(skip),s,hops,floor)})
        print('WAVE',len(expanded),'expand',len(todo),'edges',sum(len(r['flows']) for r in allocations),
              'calls',t.calls,flush=True)
        if not todo:break
        graph=getattr(t,"graph",None)
        if graph:graph.begin(todo)
        first={a:min(r['first'][a][0] for r in allocations if a in r['first']) for a in todo}
        fresh=state(t,[(a,first[a],start,end) for a in todo])
        states.update(fresh)
        for a,s in fresh.items():
            if s['code'] is True:skip[a]='unresolved contract'
            elif s['code'] is None and a not in {seed['to'] for seed in seeds}:
                skip[a]='history incomplete'
                book.issues.add(a+' downstream code unavailable. Stopped before history expansion.')
            elif s['nonceStart'] is not None and s['nonceEnd'] is not None and s['nonceEnd']-s['nonceStart']>5000:skip[a]='service, unlabelled'
        active=sorted(set(todo)-set(skip))
        if graph:graph.active(active,skip)
        if active:
            if not secondary:
                through=from_sqd(t,book,active,start,end)
                covered.append(dict(frontier=active,through=through))
                if through!=end:secondary=True
            if getattr(t, "route_review", False):
                t.review_history(book, active, states, start, end)
            else:
                read_index(t,book,active,start,end)
            for a in active:
                states[a].update(completeness(book,a,states[a]))
                if len(book.accounts[a])>5000:skip[a]='service, unlabelled'
                else:expanded.add(a)
        if graph:graph.finish(expanded,skip,states,book)
        stops.update(skip)
    results=[]
    for allocation in allocations:
        details={a:s.copy() for a,s in states.items()}
        for a in allocation['first']:
            if a not in states:continue
            first,asset,amt,_=allocation['first'][a]
            s=details[a]
            if first!=s['firstBlock']:
                try:s['priorWei']=number(t.rpc('eth_getBalance',a,hex(first-1)))
                except Missing:s['priorWei']=None
                s['firstBlock']=first
            s['mixed']=is_mixed(s['priorWei'],asset,amt)
            s['unrelated']=allocation['unrelated'].get(a,{})
        results.append((book,allocation,details,labels,skip,expanded,covered))
    return results
