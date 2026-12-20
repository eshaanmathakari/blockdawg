"""Recompute a chronological allocation after each breadth-first discovery wave."""
from collections import defaultdict, deque
from itertools import groupby
from fractions import Fraction
from normalize import order,ETH

def allocate(seed,events,expanded,stops,hops=8,fees=()):
    return allocate_many([seed],events,expanded,stops,hops,fees)[0]


def validate_seeds(seeds,incident=False):
    if incident:
        if not seeds or len({s['tx'] for s in seeds})!=len(seeds):
            raise ValueError('one unique credit per transaction required')
        positions=set()
        for s in seeds:
            pos=s['block'],s['index']
            if (type(pos[0]) is not int or pos[0]<=0 or type(pos[1]) is not int or pos[1]<0
                    or pos in positions or s['raw']<=0 or s['ok'] is not True or s['from']==s['to']):
                raise ValueError('ambiguous or invalid credit')
            positions.add(pos)
        return
    if not seeds or len({s["asset"] for s in seeds}) != len(seeds):
        raise ValueError("select distinct seed assets")
    if len({(s["block"],s["to"]) for s in seeds}) != 1:
        raise ValueError("select credits at one address in one block")
    positions={}
    for s in seeds:
        if s["raw"]<=0 or not s["ok"] or s["from"]==s["to"]:
            raise ValueError("expected positive successful external credit")
        if len(seeds)>1:
            i=s.get("index")
            if i is None or positions.setdefault(i,s["tx"])!=s["tx"]:
                raise ValueError("ambiguous seed position")


def allocate_many(seeds,events,expanded,stops,hops=8,fees=(),incident=False):
    """One chronological consumption queue per (address, asset).

    Every lot retains its origin. Even after swaps converge into a common
    currency, one observed debit has only one capacity and one fee.
    """
    validate_seeds(seeds,incident)
    lots=defaultdict(deque)
    results=[dict(left=[],flows=[],first={},inflow=defaultdict(Fraction),
                  unrelated=defaultdict(dict),fees=Fraction()) for _ in seeds]
    def put(origin,addr,asset,amount,basis,hop,n):
        if amount<=0 or basis<=0:return
        lots[addr,asset].append([amount,basis,hop,origin])
        result=results[origin]
        result['inflow'][addr]+=basis
        result['first'].setdefault(addr,(n,asset,amount,hop))
    def take(a,k,want):
        q=lots[a,k]
        while want and q:
            n,p,h,origin=q[0]
            if h>=hops:break
            x=min(n,want);v=p*x/n
            if x==n:q.popleft()
            else:q[0]=[n-x,p-v,h,origin]
            want-=x
            yield x,v,h,origin
    first=min(seeds,key=order)
    def later(r):
        return (r['block']>first['block'] or
                (r['block']==first['block'] and first['index'] is not None and
                 r.get('index') is not None and r['index']>first['index']))
    if incident:
        events=list(events)
        seed_blocks={s['block'] for s in seeds}
        if any(r['block'] in seed_blocks and r.get('index') is None and r['raw'] for r in events):
            raise ValueError('unknown order in a seed block')
    allrows=[r for r in events if later(r)]
    allrows.extend(r|{'kind':'fee','sequence':10**12,'raw':r['fee']} for r in fees if later(r) and r['fee'])
    # Seed credits activate after the selected transaction. Do not bootstrap
    # a second principal from an earlier traced lot in that transaction.
    origins=defaultdict(list)
    for j,s in enumerate(seeds):
        origins[s['tx']].append(j)
        allrows.append(s|dict(kind='origin'))
    if incident:
        # An unknown index or a conflicting slot could activate a credit twice.
        scope={(s['block'],s['index']):s['tx'] for s in seeds}
        expected={s['tx']:(s['block'],s['index']) for s in seeds}
        for r in allrows:
            pos=r['block'],r.get('index')
            if r['tx'] in expected and pos!=expected[r['tx']] or pos in scope and scope[pos]!=r['tx']:
                raise ValueError('conflicting seed position')
            if pos[1] is None and pos[0] in seed_blocks and r['raw']:
                raise ValueError('unknown order in a seed block')
    for tx,group in groupby(sorted(allrows,key=order),lambda r:r['tx']):
        rows=list(group)
        if tx in origins:
            if incident and any(lots[seeds[j]['from'],seeds[j]['asset']] for j in origins[tx]):
                raise ValueError('seed reuses a traced balance')
            if any(r['kind']!='origin' and lots[r['from'],r['asset']] for r in rows):
                raise ValueError('later seed transaction spends an earlier traced balance')
            for j in origins[tx]:
                s=seeds[j]
                put(j,s['to'],s['asset'],s['raw'],Fraction(s['raw']),0,s['block'])
            continue
        by_out=defaultdict(list);by_in=defaultdict(list)
        for i,r in enumerate(rows):
            if r['kind']!='fee':
                by_out[r['from']].append(i);by_in[r['to']].append(i)
        swaps={}
        for a,oi in by_out.items():
            if a not in expanded or len(oi)!=1 or len(by_in[a])!=1:continue
            i,j=oi[0],by_in[a][0];x,y=rows[i],rows[j]
            if (x['asset']!=y['asset'] and x['to']==y['from'] and x['to'] not in stops
                and int(y['from'],16)!=0 and not lots[y['from'],y['asset']]):
                swaps[i]=j
        consumed=set()
        credits=defaultdict(int)
        for i,r in enumerate(rows):
            a,k=r['from'],r['asset']
            if a not in expanded or a in stops or i in consumed:continue
            if r['kind']=='fee':
                for _,value,_,j in take(a,ETH,r['raw']):results[j]['fees']+=value
                continue
            if not lots[a,k]:continue
            pieces=list(take(a,k,r['raw']))
            if not pieces:continue
            if i in swaps:
                y=rows[swaps[i]]
                consumed.add(swaps[i])
            cum=0
            for amount,value,h,j in pieces:
                item=r|{'amount':amount,'basis':value,'hop':h+1,'lowerBound':0}
                if i in swaps:
                    size=y['raw']*(cum+amount)//r['raw']-y['raw']*cum//r['raw']
                    cum+=amount
                    item.update(swapOutput=y['asset'],swapRaw=size,outputEvidence=y,confidence='Probable')
                    if size==0:put(j,r['to'],k,amount,value,h+1,r['block'])
                    else:put(j,a,y['asset'],size,value,h+1,r['block'])
                else:put(j,r['to'],k,amount,value,h+1,r['block'])
                results[j]['flows'].append(item)
                credits[i]+=amount
            if credits[i]>r['raw']:raise ValueError('movement capacity exceeded')
        for i,r in enumerate(rows):
            if r['kind']=='fee' or i in consumed:continue
            leftover=r['raw']-credits[i]
            for result in results:
                if leftover>0 and r['to'] in result['first']:
                    extra=result['unrelated'][r['to']]
                    extra[r['asset']]=extra.get(r['asset'],0)+leftover
    for (a,k),q in sorted(lots.items()):
        for n,p,h,j in q:
            results[j]['left'].append(dict(address=a,asset=k,raw=n,basis=p,hop=h))
    for s,result in zip(seeds,results):
        if sum((x['basis'] for x in result['left']),result['fees'])!=s['raw']:
            raise ValueError('principal conservation')
    return results

def frontier(result,expanded,stops,seed,hops,floor):
    return sorted({r['address'] for r in result['left'] if r['hop']<hops and
        result['inflow'][r['address']]>=seed['raw']*floor and r['address'] not in expanded|stops})

def group_edges(flows):
    groups={}
    for r in flows:
        key=r['from'],r['to'],r['asset']
        g=groups.setdefault(key,dict(sender=key[0],receiver=key[1],asset=key[2],count=0,total=0,
            first=r['tx'],last=r['tx'],hashes=[],movementIds=[],confidence='Confirmed',hops=[]))
        if r['tx'] not in g['hashes']:g['hashes'].append(r['tx'])
        if r['hop'] not in g['hops']:g['hops'].append(r['hop'])
        identity=[r['tx'],r['kind'],r['raw'],r.get('occurrence',1)]
        if identity not in g['movementIds']:g['movementIds'].append(identity);g['count']+=1
        if r['confidence']!='Confirmed':g['confidence']='Probable'
        g['last']=r['tx'];g['total']+=r['amount']
    return list(groups.values())


def incident_frontier(seeds,results,expanded,stops,hops,floor):
    # Use aggregate original units per seed asset, even when a path converted.
    principal=defaultdict(int)
    inflow=defaultdict(Fraction)
    active=set()
    for seed,result in zip(seeds,results,strict=True):
        asset=seed['asset']
        principal[asset]+=seed['raw']
        for a,v in result['inflow'].items():
            inflow[asset,a]+=v
        active.update(x['address'] for x in result['left'] if x['hop']<hops)
    return sorted({a for (k,a),n in inflow.items() if n>=floor*principal[k] and a in active} - expanded - stops)
