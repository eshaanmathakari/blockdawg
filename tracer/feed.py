"""Project the retrospective incident list. Drop narrative, personal links and unverified seeds."""
from decimal import Decimal,InvalidOperation
import re

ALIASES={'ethereum':1,'eth':1,'bsc':56,'binance smart chain':56,'bnb smart chain':56,
         'bnb chain':56,'arbitrum':42161,'arbitrum one':42161,'base':8453,
         'polygon':137,'polygon pos':137}
SOURCE='https://api.llama.fi/hacks'
def project_feed(rows):
    if not isinstance(rows,list):raise ValueError('unexpected feed')
    out=[]
    for row in rows:
        if not isinstance(row,dict):continue
        names=row.get('chain') or row.get('chains') or []
        if isinstance(names,str):names=[names]
        name=str(row.get('name') or '').strip()
        if '@' in name or '://' in name or not name.isprintable() or len(name)>120:name=''
        out.append(dict(name=name,chain=[x for x in names if isinstance(x,str)] if isinstance(names,list) else [],
            amount=str(row.get('amount')),date=str(row.get('date')),
            seedField=any(row.get(k) for k in ('txHash','tx','transactionHash','seed','seedTx','seedAddress','seedTransaction'))))
    return dict(source=SOURCE,fields=sorted({k for r in rows if isinstance(r,dict) for k in r if re.fullmatch('[A-Za-z_0-9]{1,48}',k)}),rows=out)

def screen(feed,cutoff):
    eligible=[];seen=set()
    for i,row in enumerate(feed['rows']):
        ids=sorted({ALIASES[x.strip().lower()] for x in row['chain'] if x.strip().lower() in ALIASES})
        try:
            date=int(row['date']);usd=Decimal(row['amount'])
        except (ValueError,InvalidOperation):continue
        if not ids or not 0<date<=cutoff or not usd.is_finite() or usd<1000000:continue
        key=(date,row['name'],tuple(ids),usd)
        if row['name'] and key in seen:continue
        seen.add(key)
        eligible.append(dict(project=row['name'] or 'Unspecified',date=date,usd=str(usd),
                             supportedChainIds=ids,listedChains=row['chain'],sourceIndex=i,
                             seedField=row['seedField'],source=SOURCE))
    return sorted(eligible,key=lambda x:(-x['date'],x['sourceIndex']))
