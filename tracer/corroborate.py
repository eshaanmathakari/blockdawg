"""Cross-check first movement per group and root sends. Never promote unobserved group members."""
from discover import *
def corroborate(t,flows,seed):
    picks={}
    grouped=group_edges(flows)
    hashes={g['first'] for g in grouped}
    for r in flows:
        h=r['tx']
        if h in hashes or r['from']==seed['to']:
            picks.setdefault(h,set()).add(r['kind'])
    def query(h):
        methods=['eth_getTransactionByHash','eth_getTransactionReceipt']
        if 'trace' in picks[h]:methods.append('trace_transaction')
        batch=[dict(id=i+1,jsonrpc='2.0',method=m,params=[h]) for i,m in enumerate(methods)]
        try:
            res=t.ask('dRPC','',batch)
            if not isinstance(res,list) or res[0]['hash']!=h:return h,[]
            return h,list(rpc_rows(res[0],res[1],res[2] if len(res)>2 else []))
        except (Missing,KeyError,TypeError,ValueError):return h,[]
    if getattr(t,"graph",None):
        return dict(map(query,t.graph.payment_order(picks,t.captured_order)))
    if getattr(t, "serial_history", False):
        return dict(map(query, sorted(picks)))
    return dict(parallel(query,sorted(picks)))

def annotate(t,seed,book,allocation):
    checks=corroborate(t,allocation['flows'],seed)
    # Count unique sampled hashes, including follow-up checks after a dispute.
    book.rpc_samples=getattr(book,'rpc_samples',{})
    book.rpc_samples.update({h:bool(rows) for h,rows in checks.items()})
    ref=Book()
    for h,rows in checks.items():
        if not rows:book.issues.add('RPC check unavailable '+h)
        else:ref.add(rows,'dRPC')
    for r in allocation['flows']:
        k=tuple(r[x] for x in ('block','tx','kind','from','to','asset','raw','occurrence'))
        if k in ref.moves:
            r['sources'].update(ref.moves[k]['sources'])
            if len(r['sources'])>1 and 'swapOutput' not in r:r['confidence']='Confirmed'
        elif checks.get(r['tx']):
            book.issues.add('RPC disagreement '+r['tx'])
            r['confidence']='Disputed'
    return sum(book.rpc_samples.values())
