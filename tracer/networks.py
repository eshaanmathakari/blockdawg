"""One immutable network selection per CLI run. Native units are 10^-18."""
from typing import NamedTuple

class Network(NamedTuple):
    name:str
    dataset:str
    rpc:str
    public:str
    explorer:str
    native:str
    sample:int

NETWORKS={
    1:Network("Ethereum","ethereum-mainnet","eth","ethereum","etherscan.io","ETH",21895000),
    56:Network("BNB Chain","binance-mainnet","bsc","bsc","bscscan.com","BNB",45500000),
    42161:Network("Arbitrum","arbitrum-one","arbitrum","arbitrum-one","arbiscan.io","ETH",290000000),
    8453:Network("Base","base-mainnet","base","base","basescan.org","ETH",25000000),
    137:Network("Polygon","polygon-mainnet","polygon","polygon-bor","polygonscan.com","POL",67000000),
}
def hosts(chain):
    n=NETWORKS[chain]
    return {**({'BSC':'https://bsc-dataseed.bnbchain.org'} if chain==56 else {}),
            'Llama':'https://api.llama.fi/hacks','dRPC':f'https://{n.rpc}.drpc.org','PublicNode':f'https://{n.public}-rpc.publicnode.com',
            'SQD':'https://portal.sqd.dev/datasets',
            'Routescan':f'https://api.routescan.io/v2/network/mainnet/evm/{chain}/etherscan/api'}

def render(r,chain):
    if chain==1:return r
    n=NETWORKS[chain]
    def visit(x):
        if isinstance(x,list):return [visit(v) for v in x]
        if isinstance(x,dict):return {n.native if k=='ETH' else k:visit(v) for k,v in x.items()}
        return n.native if x=='ETH' else x
    r=visit(r)
    r['chainId']=chain
    r['network']=n.name
    r['method']=r['method'].replace('ETH separately',n.native+' separately')
    r['callAccounting']['note']+=' Network-specific fee extras are outside this smoke test. No Ethereum labels reused.'
    return r
