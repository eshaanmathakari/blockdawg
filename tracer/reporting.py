"""Versioned first-pass reports. Raw units and rational seed equivalents are text."""
import sys,json
from pathlib import Path
from flow import *
from networks import NETWORKS
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ethereum'))
from bounds import first_exit
WARNING='First pass, unreviewed, may contain errors.'
METHOD=('Traced funds leave first, FIFO after receipt, capped by available traced units. '
        'Fees consume ETH separately. Same-transaction paired returns carry proportional seed value. '
        'This accounting convention does not establish individual coin provenance.')
def safe(x):
    if isinstance(x,Fraction):return str(x)
    if type(x) is int and abs(x)>9007199254740991:return str(x)
    if isinstance(x,dict):return {k:safe(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)):return [safe(v) for v in x]
    return x
def write(path,obj):
    path.write_text(json.dumps(safe(obj),sort_keys=True,indent=2)+'\n')
def pct(n,d):return f'{float(Fraction(n,d)*100):.5f}%'
def txlink(h,chain=1):return f'[{h}](https://{NETWORKS[chain].explorer}/tx/{h})'
def strict(seed,book):
    if seed['asset']!=ETH:return None
    steps=[]
    for r in book.events():
        if r['asset']==ETH and r['from']==seed['to'] and order(r)>order(seed) and r['tx']!=seed['tx']:
            steps.append(dict(asset=ETH,kind='send',raw=str(r['raw']),id=r['tx']+':'+r['location']+':'+str(r['occurrence']),
                              order=[r['block'],r['index'] or 0,len(steps)]))
    try:return first_exit(str(seed['raw']),None,None,steps)['verifiedSendBounds']
    except (ValueError,KeyError,TypeError):return {'unavailable':'ambiguous ordering'}
def sample_counts(book,history):
    samples=getattr(book,'rpc_samples',{})
    if not samples:return history
    completed=sum(samples.values())
    history=history|dict(checkedTransactions=completed)
    missing=len(samples)-completed
    if missing:
        history.update(selectedTransactions=len(samples),unavailableTransactions=missing)
        history["note"]+=f" RPC sample: {completed} of {len(samples)} selected hashes checked, {missing} unavailable."
    return history


def make(seed,end,hops,floor,run,history):
    book,res,states,labels,skip,expanded,covered=run
    history=sample_counts(book,history)
    totals=defaultdict(Fraction);ends=[];principal=seed['raw']
    edges=group_edges(res['flows'])
    for x in res['left']:
        a=x['address'];s=states.get(a,{})
        if a in labels:kind=labels[a]['category']
        elif a in skip:kind=skip[a]
        elif x['hop']>=hops:kind='hop limit'
        elif a not in expanded:kind='below aggregate floor'
        elif not s.get('nonceMatch'):kind='history incomplete'
        elif any(i.startswith(a) for i in book.issues):kind='history incomplete'
        elif any(e['sender']==a for e in edges):kind='residual balance'
        else:kind='holding'
        totals[kind]+=x['basis']
        ends.append(x|dict(ending=kind,label=labels.get(a)))
    by_label=sum((totals[k] for k in ('mixer','exchange','bridge')),Fraction())
    terminal_checks=defaultdict(Fraction)
    for flow in res['flows']:
        if flow['to'] in labels and 'swapOutput' not in flow:
            terminal_checks[flow['confidence']]+=flow['basis']
    nodes={}
    for a,(n,k,amt,hop) in sorted(res['first'].items()):
        nodes[a]=dict(firstBlock=n,firstAsset=k,firstRaw=str(amt),hop=hop,totalReceivedBasis=res['inflow'][a],
                      label=labels.get(a),checks=states.get(a))
    for a in expanded:
        if not states[a]['nonceMatch']:book.issues.add(a+' history incomplete')
    if sum(totals.values())+res['fees']!=principal:raise ValueError('unbalanced endpoints')
    observed=next((x for x in book.events() if all(x[k]==seed[k] for k in ('tx','asset','raw','to','from','kind'))),seed)
    if 'execution' in seed:
        observed=next(r for r in book.events() if r.get('execution')==seed['execution'])
    return dict(version='first-pass-1',notice=WARNING,method=METHOD,chainId=1,seed=observed,cutoff=end,
                maxHops=hops,aggregateFloor=str(floor),callAccounting=history,coverage=covered,
                summary=dict(terminalEdgeBasis=dict(terminal_checks),labelledBasis=by_label,labelledShare=pct(by_label,principal),endings=dict(totals),feeBasis=res['fees'],
                 hops=max([r['hop'] for r in res['flows']]+[0]),addresses=len(nodes),checked=len(states),
                 nonceMatched=sum(s.get('nonceMatch',False) for s in states.values()),
                 groupedEdges=len(edges),confirmedGroups=sum(e['confidence']=='Confirmed' for e in edges)),
                strictRootSendBounds=strict(seed,book),issues=sorted(book.issues),nodes=nodes,
                endpoints=ends,edges=edges,movements=res['flows'])
def markdown(r):
    s=r['summary'];seed=r['seed'];den=seed['raw']
    link=lambda h:txlink(h,r['chainId'])
    lines=['# Historical '+NETWORKS[r['chainId']].name+' trace','',WARNING,'',f"Seed {link(seed['tx'])} at block {seed['block']} · {seed.get('location')} · {seed.get('confidence','Probable')}",
        f"Principal {den} raw {seed['asset']} units to {seed['to']}. Inclusive cutoff {r['cutoff']}.",
        f"**{s['labelledShare']}** credited to source-labelled terminals. {s['hops']} hops, {s['addresses']} addresses, {s['groupedEdges']} grouped edges.",
        'Final edge breakdown in seed units · '+' · '.join(f'{k} {v}' for k,v in sorted(s['terminalEdgeBasis'].items())),
        'Final edge confidence does not certify the whole path.',
        '',r['method'],'','## Endings by original seed units','',
        '| Ending | Original units | Share |','|---|---:|---:|']
    if 'execution' in seed:
        e=seed['execution']
        lines[6:6]=[f"Seed record {e['recordType']} · {e['provider']} path, {e['receiptProvider']} receipt · {e['movementId']}"]
    for k,x in sorted({**s['endings'],'fees':s['feeBasis']}.items()):lines.append(f'| {k} | {x} | {pct(x,den)} |')
    lines+=['','## Coverage','',r['callAccounting']['note'],
        f"{s['nonceMatched']} plain-wallet nonce checks matched. Nonces cover external transactions only.",
        f"Historical calls recorded {r['callAccounting']['total']}. RPC cross-check sample {r['callAccounting']['checkedTransactions']} hashes.",
        'Confirmed means two providers agree on the movement. Probable means one provider or a supported conversion. '
        'Flow lower bounds remain zero without closed execution history. Unrelated credits are excluded. '
        'A label describes a service destination and implies no responsibility. Bridges stop the path.',
        'See report.json for movement locations, checks, mixed balances, unrelated credits and exact rational amounts.']
    lines+=['- '+i for i in r['issues']]
    if "poolReview" in r:
        b=r["poolReview"]
        lines+=["","## Historical pool entries","",
                f"Exact movements {b['exact']} of {b['candidatePayments']} payments. Allocated {b['allocated']} wei.",
                "These calls document existing terminal credits. Do not add them to the labelled total.",
                "A transfer into a pool establishes neither mixing nor any subsequent destination.",
                "","| Transaction | Internal path | Pool | Observed wei | Allocated wei | Tier |",
                "|---|---|---|---:|---:|---|"]
        for e in r["terminalEvents"]:
            if e["category"]=="mixer":
                lines.append(f"| {link(e['tx'])} | {e['location']} | [{e['terminal']}]({e['source']}) | "
                             f"{e['raw']} | {e['allocated']} | {e['confidence']} |")
        lines+=[""]+[f"- {link(x['tx'])} · {x['reason']}" for x in b["unresolved"]]
    if "bridgeReview" in r:
        b=r["bridgeReview"]
        lines+=["","## Historical bridge entries","",
                f"Matched {sum(b['finalTransfers'].values())} of {len(b['transactions'])} payments. "
                f"Allocated {b['seedUnits']} original units ({b['seedShare']}).",
                "Corroborated payments · "+" · ".join(f"{k} {v}" for k,v in b["paymentsWithReceipts"].items()),
                "Matched entry transfers · "+" · ".join(f"{k} {v}" for k,v in b["finalTransfers"].items()),
                f"Additional recorded HTTP attempts {b['supplementalAttempts']}. "
                f"[Router source]({b['manifest']['source']}) · [Event format]({b['manifest']['eventSource']})",
                "Entry evidence ends here. No destination or settlement is established.",
                ("The bridge entries are included in the labelled share." if b["nodeLabelApplied"] else
                 "The address remains unresolved. Individual entries are shown separately from the labelled share."),
                "","| Transaction | Evidence | Allocated raw units |","|---|---|---:|"]
        for x in b["transactions"]:
            status=(f"Deposit log {x['logIndex']} · {x['confidence']}" if x["result"]=="bridge entry" else
                    x["result"]+(" · "+x["paymentConfidence"]+" payment" if "paymentConfidence" in x else ""))
            lines.append(f"| {link(x['tx'])} | {status} | {x['allocated']} |")
    if "nativeBridgeReview" in r:
        b=r["nativeBridgeReview"]
        p=b["manifest"]
        lines+=["","## Native bridge source entries","",
                f"Confirmed {b['exact']} · abstained {b['abstained']} · supplemental requests {b['supplementalAttempts']}.",
                f"[Pool]({p['source']}) · [OFTSent]({p['abiSource']}) · [Fee rule]({p['feeSource']}) · [Messaging]({p['messagingSource']}).",
                "Source entries only. Destination and settlement unknown. Fee forwarding uses SQD alone.",
                "Deposit before messaging fee for allocation. Fee-first shows the ordering sensitivity.",
                "These are parts of existing payments. Address totals stay unchanged. All figures in raw native units."]
        for x in b['transactions']:
            label=link(x['tx'])
            if 'reason' in x:
                lines+=['',f"{label} · abstained · {x['reason']}"]
                continue
            path=x['direct'][0]['location'] if x['direct'] else 'no fee'
            lines+=['',f"{label} · {x['location']} Confirmed · gross {x['gross']} · sent {x['eventRaw']} · "
                    f"messaging {x['messagingForwarded']} ({path}) · gas {x['gas']} · "
                    f"allocated {x['depositFirst']} · fee-first {x['feeFirst']}"]
    lines+=['','## Endpoint lots','','| Address | Hop | Asset | Raw units | Seed units | Ending |','|---|---:|---|---:|---:|---|']
    for x in r['endpoints']:
        kind=f"[{x['ending']}]({x['label']['source']})" if x['label'] else x['ending']
        lines.append(f"| {x['address']} | {x['hop']} | {x['asset']} | {x['raw']} | {x['basis']} | {kind} |")
    lines+=['','## Grouped flows','']
    for e in r['edges']:
        lines.extend([f"### Hops {','.join(map(str,e['hops']))} · {e['sender']} → {e['receiver']}",
                      f"{e['confidence']} · {e['count']} movements · {e['total']} raw {e['asset']} units",
                      'Transactions in order · '+' '.join(map(link,e['hashes'])),''])
    return '\n'.join(lines)+'\n'
