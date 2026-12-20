from fetch import *
TRANSFER='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
def fields(names):return dict.fromkeys(names.split(),True)
def stream(t,addrs,start,end):
    split=getattr(t,'history_split',None)
    if type(split) is int and start<=split<end:
        yield from stream(t,addrs,start,split)
        yield from stream(t,addrs,split+1,end)
        return
    names=t.ask('SQD')
    dataset=getattr(t,'net',NETWORKS[1]).dataset
    if dataset not in str(names):raise Missing('dataset')
    topics=['0x'+'0'*24+x[2:] for x in sorted(addrs)]
    while start<=end:
        q=dict(type='evm',fromBlock=start,toBlock=end,
          transactions=[{k:sorted(addrs)} for k in ('from','to')],
          traces=[{k:sorted(addrs),'transaction':True} for k in ('callFrom','callTo')],
          logs=[{'topic0':[TRANSFER],k:topics,'transaction':True} for k in ('topic1','topic2')],
          fields=dict(block=fields('number hash timestamp'),transaction=fields('transactionIndex hash from to value status gasUsed effectiveGasPrice nonce'),
          log=fields('address topics data transactionIndex transactionHash logIndex'),
          trace=fields('transactionIndex traceAddress type callType callFrom callTo callValue error')))
        rows=t.ask('SQD','/'+dataset+'/stream',q)
        if not rows:raise Missing('empty stream')
        for b in rows:
            n=b['header']['number']
            if not start<=n<=end:raise Missing('stream stalled')
            start=n+1
            yield b

def routes(t,address,start,end,action):
    split=getattr(t,'history_split',None)
    if type(split) is int and start<=split<end:
        yield from routes(t,address,start,split,action)
        yield from routes(t,address,split+1,end,action)
        return
    for page in range(1,10001):
        q=dict(module='account',action=action,address=address,startblock=start,endblock=end,page=page,offset=10000,sort='asc')
        rows=t.ask('Routescan','?'+urlencode(q))
        if not isinstance(rows,list):raise Missing(str(rows)[:150])
        if not rows:break
        if page>1 and rows==previous:raise Missing('stalled')
        yield from rows
        if len(rows)<10000:break
        previous=rows
