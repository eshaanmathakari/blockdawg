"""One historical incident, one receiving address and block, distinct assets."""
from fractions import Fraction
from corroborate import annotate,run_many,allocate_many,validate_seeds
from networks import NETWORKS,render
from reporting import sample_counts,make,write,markdown,WARNING,txlink
from normalize import ETH,address


def assets_for(chain,assets):
    native=NETWORKS[chain].native
    keys=[ETH if v.upper()==native else v.lower() for v in assets]
    if any(x!=ETH and not address(x) for x in keys):
        raise ValueError('use the native ticker or a token contract, never an inferred symbol')
    if len(set(keys))!=len(keys):raise ValueError('duplicate seed asset')
    return sorted(keys)


def check_allocations(t,seeds,results,hops,incident=False):
    # Exclude disagreements jointly. Recompute all origins because they may
    # share a converted asset and compete for the same later movement.
    book,_,_,labels,skip,expanded,_=results[0]
    excluded=set()
    while True:
        flows=[f for result in results for f in result[1]['flows']]
        probes=annotate(t,seeds[0],book,dict(flows=flows))
        bad={x['tx'] for x in flows if x['confidence']=='Disputed'}
        if not bad:return probes
        if excluded & bad:raise ValueError('unresolved conflicting observations')
        excluded.update(bad)
        allocations=allocate_many(seeds,[x for x in book.events() if x['tx'] not in excluded],
                                  expanded,set(labels)|set(skip),hops,book.external.values(),incident)
        for result,alloc in zip(results,allocations):result[1]=alloc


def trace_many(t,a,assets,resolve):
    if a.history_only or a.index_fallback:
        raise ValueError('multiple credits require normal trace mode')
    if a.tx and not a.recipient:raise ValueError('specify --recipient for several credits')
    credits=[]
    for asset in assets:
        a.asset=asset
        t.seed_index={}
        seed,rows=resolve(t,a)
        credits.append((seed,rows,t.seed_source,t.seed_index.copy()))
    seeds=[x[0] for x in credits]
    validate_seeds(seeds)
    start=seeds[0]['block']
    end=t.window(start,a.days) if a.through is None else a.through
    if not start<=end<=t.head()-65:raise ValueError('cutoff must be historical and at or after seed')
    results=[list(r) for r in run_many(t,credits,end,a.hops,a.floor)]
    probes=check_allocations(t,seeds,results,a.hops)
    shared=dict(total=t.calls,byProvider=t.counts,reason=a.reason,budget=a.budget,
                checkedTransactions=probes,sqdThrough=None,
                note='Shared incident calls, including cached attempts. Do not sum across assets. '
                     'Each asset uses its own cumulative floor. Expand when any origin qualifies. '
                     'A shared FIFO queue limits allocations after conversion. Token opening balances unknown.')
    shared=sample_counts(results[0][0],shared)
    reports=[]
    for seed,result in zip(seeds,results):
        result[5]=result[5]&set(result[1]['first'])
        result[2]={k:v for k,v in result[2].items() if k in result[1]['first']}
        r=render(make(seed,end,a.hops,a.floor,result,shared),a.chain)
        reports.append(r)
    emit(a.out,reports,shared)


def emit(out,reports,shared):
    index=[];unique=set()
    intro='One queue per address and current asset. Traced lots leave first in receipt order. '
    intro+='Each principal keeps its original raw units. No cross-asset total or proof of coin provenance.'
    lines=['# Selected seed credits','',WARNING,'',intro,'',
           f"{shared['total']} shared HTTP attempts. Cutoff block {reports[0]['cutoff']}.",
           '','| Seed asset | Raw units | Source | Labelled share | Hops | Endings | Report |',
           '|---|---:|---|---:|---:|---|---|']
    for i,r in enumerate(reports,1):
        seed=r['seed'];s=r['summary'];tag=f'asset-{i:02d}'
        if Fraction(s['feeBasis'])+sum(Fraction(x['basis']) for x in r['endpoints'])!=int(seed['raw']):
            raise ValueError('unbalanced origin')
        summary=dict(asset=seed['asset'],raw=str(seed['raw']),tx=seed['tx'],location=seed['location'],
                     confidence=seed['confidence'],sources=seed['sources'],summary=s,report=tag+'/report.json')
        index.append(summary);unique.update(r['nodes'])
        link=txlink(seed['tx'],r['chainId'])
        endings=', '.join(k for k,v in s['endings'].items() if v) or 'fees'
        lines.append(f"| {seed['asset']} | {seed['raw']} | {link} {seed['location']} · {seed['confidence']} | "
                     f"{s['labelledShare']} | {s['hops']} | {endings} | [Trace]({tag}/report.md) |")
    out.mkdir(parents=True)
    for item,r in zip(index,reports):
        dest=out/item['report'];dest.parent.mkdir()
        write(dest,r)
        dest.with_suffix('.md').write_text(markdown(r))
    write(out/'portfolio.json',dict(version='first-pass-multi-1',notice=WARNING,method=intro,
          chainId=reports[0]['chainId'],block=reports[0]['seed']['block'],cutoff=reports[0]['cutoff'],
          recipient=reports[0]['seed']['to'],addressCount=len(unique),callAccounting=shared,assets=index,traces=reports))
    (out/'portfolio.md').write_text('\n'.join(lines)+'\n')
    print(len(index),'asset reports',len(unique),'unique addresses',shared['total'],'shared calls')
