/** Parse the local projection. This does not authenticate the supplied evidence. */
export const groups = ["balances", "internal", "tokens"] as const;
export const states = ["matched", "missing", "conflicting", "not-checked"] as const;
export type Group = typeof groups[number];
export type State = typeof states[number];
type Obj = Record<string,unknown>;
type Item = {id:string; state:State; detail:string};
export type Ledger = {cutoff:number; status:string; providerIssues:number;
  sections:{group:Group; counts:number[]; rows:Item[]}[]};

function check(x:unknown): asserts x {
  if(!x) throw Error("Invalid ledger review");
}
function obj(x:unknown):Obj {
  check(x && typeof x==="object" && !Array.isArray(x) && Object.getPrototypeOf(x)===Object.prototype);
  return x as Obj;
}
function uint(x:unknown) {
  check(typeof x==="number" && Number.isSafeInteger(x) && x>=0);
  return x;
}
function decimal(x:unknown, signed=false) {
  check(typeof x==="string" && x.length<=84 && /^(?:0|-?[1-9]\d*)$/.test(x) && (signed || !x.startsWith("-")));
  return BigInt(x);
}
function hex(x:unknown,n=40) {
  check(typeof x==="string" && x.length===n+2 && /^0x[a-f0-9]+$/.test(x));
  return x;
}
export function ledger(input:unknown):Ledger {
  const d=obj(input), cutoff=uint(d.cutoff), providerIssues=uint(d.providerIssues);
  check(cutoff>0 && d.version==="ethereum-ledger/1" && d.chainId===1);
  const seen=new Set<string>();
  const sections=groups.map(group=>{
    const values=d[group], tally=obj(obj(d.counts)[group]);
    check(Array.isArray(values) && values.length<=(group==="balances"?10000:20000));
    const rows=values.map(v=>{
      const e=obj(v), state=e.state as State;
      check(states.includes(state));
      let id:string, detail:string;
      if(group==="balances"){
        id=hex(e.wallet);
        check(uint(e.firstBlock)>0 && uint(e.firstBlock)<=cutoff && state!=="not-checked");
        const net=decimal(e.externalNet,true)+decimal(e.internalNet,true)-decimal(e.fees);
        const before=e.opening===null?null:decimal(e.opening), after=e.closing===null?null:decimal(e.closing);
        if(e.delta!==null){
          const diff=decimal(e.delta,true);
          check(before!==null && after!==null && after-before-net===diff &&
            state===(diff===BigInt(0)?"matched":"conflicting"));
          detail="Block "+e.firstBlock+" onward · closing "+after+" wei · difference "+diff+" wei";
        } else {
          check(state==="missing" || state==="conflicting");
          detail="Balance comparison unavailable";
        }
      }else{
        check(uint(e.block)>0 && uint(e.block)<=cutoff);
        uint(e.index);
        const native=group==="internal", loc=e.location;
        check(typeof loc==="string" && loc.length<=256 &&
          (native?/^trace:\d+(?:\.\d+)*$/:/^log:\d+$/).test(loc));
        check(native ? e.asset==="ETH" : !!hex(e.asset));
        hex(e.sender);hex(e.receiver);
        id=hex(e.tx,64)+" / "+loc;
        detail="Block "+e.block+" · "+decimal(e.raw)+(native?" wei":" raw units · "+e.asset);
      }
      check(!seen.has(id)); seen.add(id);
      return {id,detail,state};
    });
    const counts=states.map(s=>{
      const n=uint(tally[s]);
      check(n===rows.filter(r=>r.state===s).length);
      return n;
    });
    return {group,counts,rows};
  });
  const status=sections.some(x=>x.counts[2])?"held":
    providerIssues || !sections[0].rows.length || sections.some(x=>x.counts[1] || x.counts[3])?"partial":"reconciled";
  check(d.status===status);
  return {cutoff,providerIssues,status,sections};
}
