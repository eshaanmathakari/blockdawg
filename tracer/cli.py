"""Local evidence from historical EVM records only."""
import argparse
import sys
from corroborate import *
from networks import render
from reporting import make,write,markdown,WARNING

def resolve(t,args):
    if args.tx:
        if not re.fullmatch('0x[0-9a-f]{64}',args.tx):raise ValueError('invalid seed hash')
        return trace_seed(t,args.tx,args.asset,args.recipient)
    if not address(args.address) or not args.block or args.block<1 or args.block+65>t.head():
        raise ValueError('historical address and block required')
    book=Book()
    book.seed_lookup=True
    from_sqd(t,book,[args.address],args.block,args.block)
    read_index(t,book,[args.address],args.block,args.block)
    credits=[r for r in book.events() if r['to']==args.address and r['asset']==args.asset and r['block']==args.block]
    if len(credits)!=1:raise ValueError('ambiguous or missing credit, specify the seed transaction')
    observed=credits[0]
    seed,rows=trace_seed(t,observed['tx'],args.asset,args.address)
    if any(seed[k]!=observed[k] for k in ('tx','block','kind','from','to','asset','raw')):
        raise ValueError('indexed credit and RPC seed disagree')
    t.seed_index=observed['sources']
    return seed,rows

def cached_scope(t,root,start,end):
    # Previously captured overlapping SQD segments can corroborate the index.
    for r in t.cache.values():
        q=r.get('payload')
        if r['provider']=='SQD' and q and r.get('value') and {'from':[root]} in q.get('transactions',[]):
            for b in r['value']:
                if start<=b['header']['number']<=end:yield b

def single_report(t,seed,seedrows,end,a,prior=(),*,use_labels=True):
    """Shared traversal, disagreement handling and rendering for a single historical seed."""
    if use_labels:
        data=run(t,seed,seedrows,end,a.hops,a.floor,a.index_fallback,prior)
    else:
        credits=[(seed,seedrows,t.seed_source,{})]
        data=run_many(t,credits,end,a.hops,a.floor,a.index_fallback,prior,use_labels=False)[0]
    book,alloc=data[:2]
    probes=annotate(t,seed,book,alloc)
    if any(x['confidence']=='Disputed' for x in alloc['flows']):
        conflict={x['tx'] for x in alloc['flows'] if x['confidence']=='Disputed'}
        data=list(data)
        data[1]=allocate(seed,[e for e in book.events() if e['tx'] not in conflict],data[5],
            set(data[3])|set(data[4]),a.hops,book.external.values())
        annotate(t,seed,book,data[1])
    note=('SQD capacity interruptions. Used Routescan history with partial SQD cross-checks.'
          if a.index_fallback else 'SQD stream and Routescan index. See issues for gaps.')
    if a.index_fallback and not prior:
        note="Routescan history. No cached SQD history was used. See issues for gaps."
    statement=dict(total=t.calls,byProvider=t.counts,reason=a.reason,budget=a.budget,checkedTransactions=probes,
        note=note+' Cached attempts include prior source checks and retries.',
        sqdThrough=max((b['header']['number'] for b in prior),default=None))
    return render(make(seed,end,a.hops,a.floor,data,statement),a.chain)


def main():
    if "--routescan-first" in sys.argv[1:]:
        from route_review import main as review
        raise SystemExit(review())
    if sys.argv[1:2] == ["--capacity"]:
        from capacity import main as capacity_review
        raise SystemExit(capacity_review(sys.argv[2:]))
    if "--capabilities" in sys.argv[1:]:
        from capabilities import main as show_capabilities
        raise SystemExit(show_capabilities(sys.argv[1:]))
    p=argparse.ArgumentParser(description=__doc__,
        epilog="Offline capacity review: --capacity --help. Offline coverage: --capabilities [--chain ID] [--json]. "
               "Add --replay DIR with a chain ID for local method counts.")
    seed=p.add_mutually_exclusive_group(required=True)
    seed.add_argument('--tx',type=str.lower)
    seed.add_argument('--incident',type=Path,help='historical incident credit manifest')
    p.add_argument('--paired-debits',action='store_true',help='one Base token credit, direct debits with two historical indexes and successful receipts')
    p.add_argument('--bnb-token',action='store_true',help='BNB single token, SQD and official BSC, requires --hops 1')
    p.add_argument('--token-debits',action='store_true',help='direct, single-token historical log replay')
    seed.add_argument('--address',type=str.lower)
    p.add_argument('--block',type=int);p.add_argument('--recipient',type=str.lower)
    p.add_argument('--asset',action='append',help='repeat for distinct credits at one address and block');p.add_argument('--days',type=int,default=30)
    p.add_argument('--hops',type=int,default=8);p.add_argument('--floor',type=Fraction,default=Fraction(1,1000))
    p.add_argument('--budget',type=int,default=5000);p.add_argument('--reason')
    p.add_argument('--chain',type=int,default=1,choices=sorted(NETWORKS))
    p.add_argument('--through',type=int,help='inclusive historical cutoff instead of days')
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--history-only',action='store_true')
    p.add_argument('--routescan-first',action='store_true',help='strict historical ETH review, use --routescan-first --help')
    p.add_argument('--index-fallback',action='store_true',help='continue using Routescan after SQD capacity failure')
    p.add_argument("--pools", nargs=2, metavar=("REGISTRY","EXECUTION_TAPE"), help="offline pool-entry evidence")
    p.add_argument("--bridge",nargs=2,metavar=("REGISTRY","EVENT_TAPE"),help="read optional offline ETH entry evidence")
    p.add_argument("--native-bridge",nargs=2,metavar=("REGISTRY","EVENT_TAPE"),help="offline native OFT source review")
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--live',type=Path);mode.add_argument('--replay',type=Path)
    a=p.parse_args()
    if a.routescan_first:p.error("spell --routescan-first in full")
    if a.budget<1 or a.budget>5000 and not a.reason or a.hops<1 or not 0<=a.floor<=1:p.error('invalid budget, hops or floor')
    if a.out.exists():p.error('choose a new output directory')
    if a.bnb_token:
        from bnb_token import execute as direct_token
        raise SystemExit(direct_token(a))
    if a.incident or len(a.asset or []) > 1:
        from capacity import CAUTION
        print(CAUTION + " See --capacity --help for offline incident checks.", file=sys.stderr)
    if a.paired_debits and (not a.incident or a.token_debits or a.pools):
        p.error('--paired-debits requires --incident alone without other debit or pool modes')
    if a.incident:
        from incident_run import execute
        return execute(a)
    if a.token_debits:p.error('--token-debits requires --incident')
    from multi import assets_for,trace_many
    assets=assets_for(a.chain,a.asset or [NETWORKS[a.chain].native])
    if (a.bridge or a.pools) and (a.history_only or a.chain!=1 or len(assets)!=1 or not a.replay):
        p.error("terminal review requires a single seed and offline Ethereum trace")
    if a.native_bridge and (not a.replay or a.history_only or a.pools or a.bridge or assets != ['ETH']):
        p.error("native bridge review requires a single native seed replay without other reviews")
    a.asset=assets[0]
    t=Tape(a.live or a.replay,bool(a.live),a.budget,a.chain)
    if a.chain!=1 and number(t.rpc('eth_chainId'))!=a.chain:raise ValueError('RPC network mismatch')
    if len(assets)>1:return trace_many(t,a,assets,resolve)
    seed,seedrows=resolve(t,a)
    root=seed['to'];start=seed['block']
    end=t.window(start,a.days) if a.through is None else a.through
    if not start<=end<=t.head()-65:raise ValueError('cutoff must be historical and at or after seed')
    prior=list(cached_scope(t,root,start,end)) if a.index_fallback else []
    if a.history_only:
        b=Book();b.add(seedrows,t.seed_source)
        for block in prior:b.add(sqd_rows(block),'SQD')
        if not a.index_fallback:from_sqd(t,b,[root],start,end)
        read_index(t,b,[root],start,end)
        info=state(t,[(root,start,start,end)])[root]
        info.update(completeness(b,root,info))
        outgoing=b.outgoing(root)
        obs=next((x for x in b.events() if all(x[k]==seed[k] for k in ('tx','asset','raw','to','from','kind'))),seed)
        obj=dict(notice=WARNING,seed=obs,cutoff=end,checks=info,allExternal=outgoing,
                 afterSeed=[r for r in outgoing if r['tx']!=seed['tx'] and order(r)>order(seed)],
                 movements=[r for r in b.events() if r['from']==root and r['tx']!=seed['tx'] and order(r)>order(seed)],
                 issues=sorted(b.issues),sqdThrough=max([x['header']['number'] for x in prior],default=None),
                 calls=t.calls)
        a.out.mkdir(parents=True)
        write(a.out/'history.json',obj)
        print(info)
        return
    report=single_report(t,seed,seedrows,end,a,prior)
    a.out.mkdir(parents=True)
    if a.bridge:
        from bridge import review
        review(report,*a.bridge)
        if "bridgeReview" in report:
            b=report["bridgeReview"]
            print("Bridge evidence",b["outcomes"],"supplemental calls",b["supplementalAttempts"])
        else:
            print("No eligible historical contract stop for this router")
    if a.pools:
        import pool
        pool.review(report,pool.registry(a.pools[0]),Tape(a.pools[1]))
    if a.native_bridge:
        import oft
        oft.review(report,*a.native_bridge)
    write(a.out/'report.json',report)
    (a.out/'report.md').write_text(markdown(report))
    print(report['summary'],report['issues'][:4])
if __name__=='__main__':main()
