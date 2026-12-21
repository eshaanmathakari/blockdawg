from fetch import *
from concurrent.futures import ThreadPoolExecutor
def parallel(fn,items):
    with ThreadPoolExecutor(max_workers=16) as pool:return list(pool.map(fn,items))

def state(t,items):
    def get(row):
        a,first,start,end=row
        req=[('eth_getCode',end),('eth_getBalance',first-1),('eth_getTransactionCount',start-1),('eth_getTransactionCount',end)]
        values=[None]*4
        data=[dict(id=i+1,jsonrpc='2.0',method=k,params=[a,hex(n)]) for i,(k,n) in enumerate(req[1:])]
        split=getattr(t,'history_split',None)
        if type(split) is int and start<=split<end:
            # Reuse both opening observations from the original batch.
            # Discard its closing nonce and request the new end separately.
            data[-1]['params'][-1]=hex(split)
        if t.cached('dRPC','',data) or not t.cached('dRPC','',dict(id=1,jsonrpc='2.0',method=req[1][0],params=[a,hex(first-1)])):
            try:
                res=t.ask('dRPC','',data)
                if isinstance(res,list):values[1:]=res
            except Missing:pass
        if type(split) is int and start<=split<end:values[3]=None
        for i,(k,n) in enumerate(req):
            if values[i] is None or isinstance(values[i],dict):
                try:values[i]=t.rpc(k,a,hex(n))
                except Missing:values[i]=None
        # A pruned archive is not a zero balance or an empty account.
        if t.chain!=1 and None in values:
            try:
                if number(t.rpc('eth_chainId',host='PublicNode'))==t.chain:
                    for i,(k,n) in enumerate(req):
                        if values[i] is None:
                            try:values[i]=t.rpc(k,a,hex(n),host='PublicNode')
                            except Missing:pass
            except Missing:pass
        code,balance,x,y=values
        return a,dict(code=code,priorWei=number(balance) if balance is not None else None,
            nonceStart=number(x) if x is not None else None,nonceEnd=number(y) if y is not None else None,firstBlock=first)
    serial = getattr(t,"graph",None) or getattr(t,"route_review",False)
    if serial or getattr(t, "serial_history", False):
        return dict(map(get, items))
    return dict(parallel(get, items))
