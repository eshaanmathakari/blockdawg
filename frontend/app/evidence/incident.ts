// Local projection of the CLI's incident-credits/1 output. Never render unvalidated fields.
type Obj = Record<string, unknown>;
type Q = [bigint,bigint];
type Tier = "Confirmed" | "Probable";
const zero = BigInt(0), one = BigInt(1);
const networks = new Map<number,string[]>([
  [1,["Ethereum","ETH","etherscan.io"]],[56,["BNB Chain","BNB","bscscan.com"]],
  [42161,["Arbitrum","ETH","arbiscan.io"]],[8453,["Base","ETH","basescan.org"]],
  [137,["Polygon","POL","polygonscan.com"]]
]);
export const warning = "First pass, unreviewed, may contain errors.";
function requireFact(ok: unknown): asserts ok {
  if (!ok) throw new Error("Invalid or inconsistent incident report");
}
function obj(v: unknown): Obj {
  requireFact(v && typeof v==="object" && !Array.isArray(v) && Object.getPrototypeOf(v)===Object.prototype);
  return v as Obj;
}
function list(v: unknown, max=50000): unknown[] {
  requireFact(Array.isArray(v) && v.length<=max);
  return v;
}
function text(v: unknown, max=1024) {
  requireFact(typeof v==="string" && v.length>0 && v.length<=max && !/[\u202a-\u202e\u2066-\u2069]/u.test(v));
  return v;
}
function integer(v: unknown, max=Number.MAX_SAFE_INTEGER) {
  requireFact(typeof v==="number" && Number.isSafeInteger(v) && v>=0 && v<=max);
  return v;
}
function hex(v: unknown, n=40) {
  const s=text(v,66);
  requireFact(s.length===n+2 && /^0x[0-9a-f]+$/.test(s));
  return s;
}
function units(v: unknown, positive=false) {
  const s=typeof v==="number" ? String(integer(v)) : text(v,100);
  requireFact(/^(0|[1-9][0-9]*)$/.test(s));
  const n=BigInt(s);
  requireFact(!positive || n>zero);
  return n;
}
function rational(v: unknown): Q {
  if(typeof v==="string" && v.includes("/")){
    const parts=text(v,201).split("/");
    requireFact(parts.length===2);
    return [units(parts[0]),units(parts[1],true)];
  }
  return [units(v),one];
}
function add([a,b]:Q,[c,d]:Q):Q {
  const n=a*d+b*c, m=b*d;
  let x=n<zero?-n:n, y=m;
  while(y!==zero) [x,y]=[y,x%y];
  requireFact((m/x).toString().length<=150);
  return [n/x,m/x];
}
function equal([a,b]:Q,[c,d]:Q){return a*d===b*c;}
const blank = ():Q=>[zero,one];
function scalar([n,d]:Q){return d===one?String(n):n+"/"+d;}
export function decimal(raw:string, places:number) {
  integer(places,36);
  const [n,d]=rational(raw);
  const scale=d*BigInt(10)**BigInt(places);
  let rest=n%scale, digits="";
  while(rest && digits.length<places+12){
    rest*=BigInt(10);
    digits+=String(rest/scale);
    rest%=scale;
  }
  return (n/scale).toLocaleString("en-US")+(digits?"."+digits:"")+(rest?"…":"");
}
export function parseLocal(body:string): unknown {
  return JSON.parse(body,(k,v)=>{
    requireFact(!["__proto__","constructor","prototype"].includes(k));
    return v;
  });
}
function proofUrl(v:unknown){
  const s=text(v,2048);
  const url=new URL(s);
  requireFact(url.protocol==="https:" && !url.username && !url.password && !/\s|[<>\\]/.test(s));
  return s; // Untrusted citations stay as plain text.
}
function tier(v:unknown):Tier {
  requireFact(v==="Probable"||v==="Confirmed");
  return v;
}
function loc(m:Obj) {
  const s=text(m.location,180);
  requireFact(!/\s/.test(s));
  requireFact((m.kind==="outer" && s==="outer") ||
    (m.kind==="log" && /^log:(0|[1-9]\d*)$/.test(s)) ||
    (m.kind==="trace" && /^trace:\d+(\.\d+)*$/.test(s)));
  return s;
}

type Part={origin:number;hop:number;amount:string;basis:string;basisAsset:string;swap?:string};
type Payment={tx:string;location:string;block:number;capacity:bigint;total:bigint;tier:Tier;parts:Part[]};
type Group={from:string;to:string;asset:string;total:bigint;tier:Tier;payments:Payment[];hashes:Set<string>;hops:Set<number>};
type Ending={address:string;asset:string;basisAsset:string;reason:string;source:string;raw:bigint;basis:Q;origins:Set<number>};
const reasons=new Set(["holding","residual balance","below aggregate floor","hop limit","history incomplete","unresolved contract","service, unlabelled"]);
function label(v:unknown) {
  const l=obj(v), category=text(l.category), source=proofUrl(l.source);
  requireFact(["mixer","exchange","bridge"].includes(category) &&
    /^https:\/\/github\.com\/dawsbot\/eth-labels\/blob\/[a-f0-9]{40}\/data\/csv\/accounts\.csv#L\d+$/.test(source));
  return {category,source};
}

export function incident(value:unknown) {
  const d=obj(value),chain=integer(d.chainId),net=networks.get(chain);
  requireFact(net && d.version==="incident-credits/1" && d.notice===warning);
  const [name,native,explorer]=net, cutoff=integer(d.cutoff), attempts=integer(d.attempts);
  const asset=(v:unknown)=>v===native?native:hex(v);
  const scope=text(d.scope), method=text(d.method), issues=list(d.issues,50000).map(v=>text(v,2048));
  const details=d.originDetails===undefined?null:list(d.originDetails,2000);
  const direct=scope==="Direct token debits only. One hop. Receipt and log records share one provider.";
  requireFact(direct===!details);
  const creditRows=list(d.credits,2000);
  requireFact(creditRows.length && (!details || details.length===creditRows.length));
  const seeds=new Set<string>(), positions=new Map<string,string>(), slots=new Map<string,string>();
  const accounts=new Map<string,{asset:string;raw:bigint;basis:Q;origin:number}>();
  function post(origin:number,a:string,k:string,hop:number,raw:bigint,basis:Q,sign:1|-1) {
    const id=[origin,a,k,hop].join("/");
    const b=accounts.get(id)??{asset:k,raw:zero,basis:blank(),origin};
    b.raw+=BigInt(sign)*raw;
    b.basis=add(b.basis,[BigInt(sign)*basis[0],basis[1]]);
    requireFact(b.raw>=zero && b.basis[0]>=zero && (b.raw===zero)===(b.basis[0]===zero));
    accounts.set(id,b);
  }
  function record(m:Obj) {
    const tx=hex(m.tx,64),block=integer(m.block), index=integer(m.index), at=block+"/"+index;
    const from=hex(m.from),to=hex(m.to),k=asset(m.asset),location=loc(m),raw=units(m.raw,true);
    requireFact(m.ok===true && from!==to && block>0 && block<=cutoff && (m.kind==="log")===(k!==native));
    requireFact((!slots.has(at)||slots.get(at)===tx)&&(!positions.has(tx)||positions.get(tx)===at));
    slots.set(at,tx);positions.set(tx,at);
    return {tx,block,index,from,to,asset:k,location,raw};
  }
  const totals=new Map<string,{principal:bigint;fees:Q;labelled:Q;other:Q}>();
  const credits=creditRows.map((v,i)=>{
    const row=obj(v),m=obj(row.credit),proof=obj(m.creditProof),c=record(m),origin=i+1;
    requireFact(row.origin===origin && !seeds.has(c.tx) && proof.rpcLocation===c.location);
    hex(proof.blockHash,64);
    const support=text(proof.support),source=proofUrl(proof.source),indexLocation=text(proof.indexLocation,180);
    requireFact(["published transaction","published aggregate","ledger only"].includes(support));
    requireFact(m.kind==="trace"?/^trace:\d+(\.\d+)*$/.test(indexLocation):indexLocation===c.location);
    seeds.add(c.tx);
    const fee=rational(row.feeBasis);
    const t=totals.get(c.asset)??{principal:zero,fees:blank(),labelled:blank(),other:blank()};
    t.principal+=c.raw;t.fees=add(t.fees,fee);totals.set(c.asset,t);
    post(origin,c.to,c.asset,0,c.raw,[c.raw,one],1);
    return {...c,origin,support,source,indexLocation,fees:scalar(fee)};
  });
  requireFact(totals.size<=128);
  const earlier=(a:{block:number;index:number},b:{block:number;index:number})=>
    a.block<b.block || (a.block===b.block && a.index<b.index);
  credits.forEach((c,i)=>requireFact(!i||earlier(credits[i-1],c)));
  if(direct)requireFact(credits.every(c=>c.fees==="0") && totals.size===1&&credits.every(c=>c.asset!==native&&c.to===credits[0].to));
  const swapOutputs=new Map<string,{capacity:bigint;total:bigint;payment:string}>();
  const converted=new Set<number>();
  const groups=new Map<string,Group>(),payments=new Map<string,Payment>(), owners=new Map<string,Group>();
  const groupKey=(from:string,to:string,k:string)=>[from,to,k].join("/");
  let prev:ReturnType<typeof record>|undefined;
  for(const v of list(d.movements)){
    const m=obj(v),x=record(m),origin=integer(m.origin),hop=integer(m.hop,128),c=credits[origin-1];
    const amount=units(m.amount,true),basis=rational(m.basis), confidence=tier(m.confidence);
    requireFact(c && hop && m.basisAsset===c.asset && basis[0]>zero && !seeds.has(x.tx) &&
      earlier(c,x) && (!prev || !earlier(x,prev)) && (!direct || hop===1));
    prev=x;
    const sources=obj(m.sources);
    const providers=Object.keys(sources);
    for(const k of providers)text(sources[k],180);
    requireFact(providers.length>0 && providers.every(k=>["SQD","Routescan","dRPC","PublicNode"].includes(k)) &&
      (confidence!=="Confirmed" || providers.length>1));
    const key=groupKey(x.from,x.to,x.asset),id=x.tx+"/"+x.location;
    requireFact(!swapOutputs.has(id) && (converted.has(origin) || equal(basis,[amount,one])));
    let g=groups.get(key);
    if(!g){
      g={from:x.from,to:x.to,asset:x.asset,total:zero,tier:confidence,payments:[],hashes:new Set(),hops:new Set()};
      groups.set(key,g);
    }
    let p=payments.get(id);
    if(!p){
      p={tx:x.tx,block:x.block,location:x.location,capacity:x.raw,total:zero,tier:confidence,parts:[]};
      payments.set(id,p);owners.set(id,g);g.payments.push(p);
    }
    requireFact(owners.get(id)===g && p.capacity===x.raw && p.total+amount<=x.raw);
    if(confidence==="Probable"){p.tier=confidence;g.tier=confidence;}
    p.total+=amount;g.total+=amount;g.hashes.add(x.tx);g.hops.add(hop);
    post(origin,x.from,x.asset,hop-1,amount,basis,-1);
    const part:Part={origin,hop,amount:String(amount),basis:scalar(basis),basisAsset:c.asset};
    if(m.swapOutput!==undefined){
      const output=asset(m.swapOutput),quantity=units(m.swapRaw),y=record(obj(m.outputEvidence));
      requireFact(!direct && confidence==="Probable" && y.tx===x.tx && y.to===x.from && y.from===x.to &&
        y.asset===output && output!==x.asset && quantity<=y.raw);
      const outputId=y.tx+"/"+y.location;
      const used=swapOutputs.get(outputId)??{capacity:y.raw,total:zero,payment:id};
      requireFact(!payments.has(outputId) && used.payment===id && used.capacity===y.raw && used.total+quantity<=y.raw);
      used.total+=quantity;
      swapOutputs.set(outputId,used);
      if(quantity){
        converted.add(origin);
        post(origin,x.from,output,hop,quantity,basis,1);
        part.swap=String(quantity)+" raw "+output;
      }else post(origin,x.to,x.asset,hop,amount,basis,1);
    }else post(origin,x.to,x.asset,hop,amount,basis,1);
    p.parts.push(part);
  }
  // Reconcile redundant group data. Never use imported links or edge summaries to draw a payment.
  const checked=new Set<string>();
  for(const v of list(d.edges)){
    const e=obj(v),key=groupKey(hex(e.sender),hex(e.receiver),asset(e.asset)),g=groups.get(key);
    requireFact(g && !checked.has(key) && g.total===units(e.total) && e.count===g.payments.length && e.confidence===g.tier);
    const hashes=[...g.hashes],hops=[...g.hops];
    requireFact(e.first===hashes[0] && e.last===hashes.at(-1) && list(e.hashes).length===hashes.length &&
      hashes.every((h,i)=>(e.hashes as unknown[])[i]===h) && list(e.hops,128).length===hops.length &&
      hops.every((h,i)=>(e.hops as unknown[])[i]===h));
    checked.add(key);
  }
  requireFact(checked.size===groups.size);
  const balances=new Map<string,Ending>(),counts=credits.map(()=>0);
  const allEnds=details?.map(v=>list(obj(v).endpoints));
  const nodes=obj(d.nodes);
  for(const v of list(d.endpoints)){
    const e=obj(v),origin=integer(e.origin),c=credits[origin-1],a=hex(e.address),k=asset(e.asset);
    const hop=integer(e.hop,128), raw=units(e.raw,true), basis=rational(e.basis);
    requireFact(c && e.basisAsset===c.asset && basis[0]>zero);
    requireFact(converted.has(origin) || equal(basis,[raw,one]));
    post(origin,a,k,hop,raw,basis,-1);
    let reason="direct scope ends",source="";
    if(allEnds){
      const end=obj(allEnds[origin-1][counts[origin-1]++]);
      requireFact(end.address===a && end.asset===k && end.hop===hop && units(end.raw)===raw && equal(rational(end.basis),basis));
      reason=text(end.ending,64);
      if(end.label){
        const link=label(end.label);
        requireFact(reason===link.category);
        source=link.source;
        if(Object.hasOwn(nodes,a)){
          const nodeLabel=label(obj(nodes[a]).label);
          requireFact(nodeLabel.source===source && nodeLabel.category===reason);
        }
      }else requireFact(reasons.has(reason)&&!Object.hasOwn(nodes,a));
    }
    const t=totals.get(c.asset)!;
    if(source)t.labelled=add(t.labelled,basis);else t.other=add(t.other,basis);
    const id=[a,k,c.asset,reason].join("/");
    const b=balances.get(id)??{address:a,asset:k,basisAsset:c.asset,reason,source,raw:zero,basis:blank(),origins:new Set<number>()};
    b.raw+=raw;b.basis=add(b.basis,basis);b.origins.add(origin);
    balances.set(id,b);
  }
  const remaining=credits.map(()=>blank());
  for(const b of accounts.values()){
    requireFact(b.asset===native || b.raw===zero);
    remaining[b.origin-1]=add(remaining[b.origin-1],b.basis);
  }
  credits.forEach((c,i)=>requireFact(equal(remaining[i],rational(c.fees)) && (!allEnds||counts[i]===allEnds[i].length)));
  const supplied=obj(d.byAsset);
  requireFact(Object.keys(supplied).length===totals.size);
  const assets=Array.from(totals,([key,t])=>{
    requireFact(Object.hasOwn(supplied,key));
    const v=obj(supplied[key]),end=add(t.labelled,t.other);
    requireFact(units(v.principal)===t.principal && equal(t.fees,rational(v.fees)) && equal(t.labelled,rational(v.labelledBasis)) &&
      equal(end,rational(v.endpointBasis)) && equal(add(t.fees,end),[t.principal,one]));
    // Compute the percentage from reconciled units, without trusting a formatted share.
    const denominator=t.labelled[1]*t.principal;
    const rounded=(t.labelled[0]*BigInt(10000000)+denominator/BigInt(2))/denominator;
    const digits=String(rounded).padStart(6,"0");
    const share=digits.slice(0,-5)+"."+digits.slice(-5);
    return {asset:key,share,principal:String(t.principal),fees:scalar(t.fees),labelled:scalar(t.labelled),other:scalar(t.other)};
  });
  const paymentList=[...payments.values()];
  return {name,native,explorer,cutoff,attempts,scope,method,issues,credits,assets,groups:[...groups.values()],
    payments:payments.size,hashes:new Set(paymentList.map(p=>p.tx)).size,
    confirmed:paymentList.filter(p=>p.tier==="Confirmed").length,
    shared:paymentList.filter(p=>new Set(p.parts.map(x=>x.origin)).size>1).length,
    balances:[...balances.values()].map(x=>({...x,basis:scalar(x.basis),origins:[...x.origins]}))};
}
export type IncidentReport=ReturnType<typeof incident>;

// A trusted external pin binds the packet review, including its exclusions, to these exact bytes.
// Independently recompute displayed totals and match each accepted terminal to its payment lots.
async function verifiedObject(bytes:ArrayBuffer,pin:string){
  requireFact(bytes.byteLength<=40_000_000 && /^[a-f0-9]{64}$/.test(pin));
  const hash=await crypto.subtle.digest("SHA-256",bytes);
  requireFact(Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,"0")).join("")===pin);
  return obj(parseLocal(new TextDecoder("utf-8",{fatal:true}).decode(bytes)));
}

export async function traceSummary(bytes:ArrayBuffer,pin:string){
  const d=await verifiedObject(bytes,pin);
  const digest=(v:unknown)=>requireFact(/^[a-f0-9]{64}$/.test(text(v,64)));
  const stamp=(v:unknown)=>{
    const s=text(v,20);
    requireFact(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s) &&
      new Date(s).toISOString()===s.slice(0,-1)+".000Z");
    return s;
  };
  requireFact(d.version==="trace-summary/1" && d.notice===warning);
  digest(d.packetPin);digest(d.ledgerPin);
  const trace=obj(d.trace),r=incident(trace),s=obj(d.summary),asset=r.assets[0];
  requireFact(trace.chainId===1 && r.assets.length===1 && asset.asset==="ETH" &&
    asset.labelled==="0" && asset.principal===s.principal && asset.fees===s.fees && s.block===r.cutoff);
  const review=text(s.review), indexes=text(s.indexes), conflicts=integer(s.conflicts),excluded=integer(s.excluded);
  requireFact(["held","partial","reconciled"].includes(review) &&
    ["held","partial","compared","not-checked"].includes(indexes) &&
    (!conflicts || indexes==="held") && (indexes!=="held" || review==="held") &&
    (indexes!=="partial" || review!=="reconciled"));
  const first=stamp(s.first),through=stamp(s.through),asOf=stamp(s.asOf);
  requireFact(first<=through && through<=asOf && typeof s.mixed==="boolean" && typeof s.unrelated==="boolean");
  const rows=list(d.destinations,5000);
  const available=d.registryPin!==null;
  if(available)digest(d.registryPin);
  const days=available?integer(d.maxAgeDays,365):0;
  requireFact(available?days>0:d.maxAgeDays===null && !excluded);
  const state=!available?"unavailable":review==="held"?"withheld":rows.length?"eligible":"no-eligible";
  requireFact(state===s.state && (state==="eligible" || rows.length===0));
  const source=(v:unknown)=>{
    const a=obj(v),url=text(a.source,512),seen=stamp(a.observedAt);
    requireFact(/^https:\/\/(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}\/[A-Za-z0-9/_-]+$/.test(url) &&
      a.archive==="https://web.archive.org/web/"+seen.replace(/\D/g,"")+"/"+url &&
      seen<=first && seen<=stamp(a.collectedAt));
    digest(a.pageSHA256);
    return {url,seen};
  };
  const spent=new Set(r.credits.map(c=>c.to)),funded=new Map<string,bigint>();
  const confirmed=new Map<string,bigint>(),ending=new Map<string,bigint>();
  const addTo=(m:Map<string,bigint>,k:string,v:bigint)=>m.set(k,(m.get(k)??zero)+v);
  for(const g of r.groups){
    requireFact(g.asset==="ETH");
    spent.add(g.from);
    for(const p of g.payments){
      requireFact(p.parts.every(x=>!x.swap));
      addTo(funded,g.to,p.total);
      if(p.tier==="Confirmed")addTo(confirmed,g.to,p.total);
    }
  }
  for(const b of r.balances)addTo(ending,b.address,units(b.basis));
  const categories=new Map<string,bigint>(),byAddress=new Map<string,string>();
  let credited=zero,direct=zero;
  const claims=rows.map(value=>{
    const c=obj(value),address=hex(c.address),kind=text(c.category);
    const a=source(c.addressSource),b=source(c.categorySource);
    const latest=a.seen>b.seen?a.seen:b.seen;
    requireFact(c.chainId===1 && ["exchange","bridge","mixer"].includes(kind) &&
      !byAddress.has(address) && !spent.has(address) && stamp(c.validFrom)<=first &&
      stamp(c.validUntil)>through && Date.parse(through)-Date.parse(latest)<days*86400000);
    const raw=units(c.raw,true), verified=units(c.confirmed);
    requireFact(ending.get(address)===raw && funded.get(address)===raw &&
      (confirmed.get(address)??zero)===verified);
    byAddress.set(address,kind);
    addTo(categories,kind,raw);
    credited+=raw;direct+=verified;
    return {address,kind,amount:String(raw),sources:[a,b]};
  });
  const totals=obj(s.categories);
  requireFact(Object.keys(totals).length===categories.size &&
    [...categories].every(([k,v])=>Object.hasOwn(totals,k)&&totals[k]===String(v)));
  const principal=units(asset.principal,true),other=principal-credited-units(asset.fees);
  const rounded=String((credited*BigInt(10000000)+principal/BigInt(2))/principal).padStart(6,"0");
  const share=rounded.slice(0,-5)+"."+rounded.slice(-5)+"%";
  requireFact(other>=zero && s.credited===String(credited) && s.confirmed===String(direct) &&
    s.unclassified===String(other) && share===s.share);
  return {report:r,summary:{asOf,through,review,indexes,conflicts,state,share,claims,categories,
    excluded,byAddress,credited:String(credited),unclassified:String(other),confirmed:String(direct),
    mixed:s.mixed,unrelated:s.unrelated}};
}
export type DatedSummary=Awaited<ReturnType<typeof traceSummary>>["summary"];

// A separate, raw-unit outcome for checked direct Polygon logs. The CLI pin binds the reviewed source.
export async function returnSummary(bytes:ArrayBuffer,pin:string){
  const d=await verifiedObject(bytes,pin);
  const stamp=(v:unknown)=>{
    const s=text(v,20);
    requireFact(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s) &&
      new Date(s).toISOString()===s.slice(0,-1)+".000Z");
    return s;
  };
  const digest=(v:unknown)=>requireFact(/^[a-f0-9]{64}$/.test(text(v,64)));
  requireFact(d.version==="return-summary/1" && d.chainId===137 && d.notice===warning);
  digest(d.inputPin);digest(d.snapshotPin);
  const asOf=stamp(d.asOf),through=stamp(d.through),block=integer(d.block);
  const review=text(d.review),observation=text(d.observation),asset=hex(d.asset);
  requireFact(through<=asOf && block>0 && ["held","partial","reconciled"].includes(review) &&
    ["held","reconciled"].includes(observation) && (review!=="reconciled"||observation==="reconciled") &&
    typeof d.serviceAssessed==="boolean");
  const doc=d.source===null?null:obj(d.source);
  const dest=doc?hex(doc.destination):null;
  if(doc)digest(d.sourcePin);else requireFact(d.sourcePin===null);
  const seen=new Set<string>();
  const citations=doc?list(doc.citations,8).map(v=>{
    const c=obj(v),source=proofUrl(c.source),published=text(c.published,10);
    const reviewed=stamp(c.reviewedAt),first=integer(c.firstBlock),last=integer(c.lastBlock);
    const day=stamp(published+"T00:00:00Z");
    requireFact(/^https:\/\/(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}\/[A-Za-z0-9/_-]+$/.test(source) &&
      !seen.has(source) && day<=through && day<=reviewed && reviewed<=asOf &&
      first>0 && first<=last && last<=block);
    seen.add(source);
    return {source,published,reviewed,first,last};
  }):[];
  requireFact(!doc || (citations.length>0 && BigInt(dest!)>zero));
  const principal=units(d.principal,true),fees=units(d.fees);
  let gross=zero,allocated=zero,service=zero,total=fees;
  const ids=new Set<string>();
  const payments=list(d.payments,5000).map(v=>{
    const p=obj(v),tx=hex(p.tx,64),log=integer(p.logIndex),height=integer(p.block);
    const blockTime=stamp(p.blockTime);
    requireFact(blockTime<=through);
    const id=tx+"/"+log,to=hex(p.to),raw=units(p.raw,true),amount=units(p.allocated,true);
    const evidence=text(p.evidence),confidence=tier(p.confidence);
    requireFact(!ids.has(id) && height>0 && height<=block && amount<=raw &&
      ["match","missing","conflict"].includes(evidence) && typeof p.service==="boolean" &&
      (!p.service || (d.serviceAssessed && dest!==to && evidence==="match")));
    ids.add(id);
    total+=amount;
    if(p.service)service+=amount;
    if(dest===to){
      requireFact(citations.every(c=>c.published<=blockTime.slice(0,10) && c.first<=height && c.last>=height));
      gross+=raw;allocated+=amount;
    }
    return {tx,log,height,blockTime,to,raw:String(raw),amount:String(amount),evidence,confidence};
  });
  const matched=payments.length>0 && payments.every(p=>p.evidence==="match");
  requireFact((observation!=="reconciled" || matched) && (!d.serviceAssessed || matched));
  const state=!doc?"unavailable":review==="held"||observation==="held"?"withheld":allocated?"credited":"no-match";
  const credited=state==="credited"?allocated:zero,remaining=principal-fees-service-credited;
  // Match decimal round-half-even on the five displayed percentage places.
  const scaled=credited*BigInt(10000000),q=scaled/principal,twice=BigInt(2)*(scaled%principal);
  const rounded=String(q+((twice>principal || (twice===principal && q%BigInt(2)))?one:zero)).padStart(6,"0");
  const share=state==="credited"||state==="no-match"?rounded.slice(0,-5)+"."+rounded.slice(-5)+"%":null;
  requireFact(total<=principal && remaining>=zero && d.state===state && d.credited===String(credited) &&
    d.share===share && d.service===String(service) && d.remaining===String(remaining) &&
    d.gross===(doc?String(gross):null) && d.overage===(doc?String(gross-allocated):null));
  return {state,share,principal:String(principal),service:String(service),assessed:d.serviceAssessed,
    remaining:String(remaining),credited:String(credited),gross:doc?String(gross):null,
    overage:doc?String(gross-allocated):null,fees:String(fees),dest,citations,asset,
    review,observation,asOf,through,block,payments};
}

// Project only bound values, never arbitrary labels or links from a local file.
export async function continuationSummary(bytes:ArrayBuffer,pin:string){
  requireFact(bytes.byteLength<=8_000_000);
  const r=await verifiedObject(bytes,pin);
  requireFact(r.version==="continuation-summary/1" && r.notice===warning);
  function digest(v:unknown){
    const s=text(v,64);
    requireFact(/^[a-f0-9]{64}$/.test(s));
    return s;
  }
  const checkpoint={packet:digest(r.packetPin), report:digest(r.reportPin)};
  if(r.reason!==null){
    requireFact(r.status==="held" && (r.reason==="missing" || r.reason==="conflict"));
    return {checkpoint,reason:String(r.reason),data:null};
  }
  const chain=integer(r.chainId), cutoff=integer(r.cutoff);
  requireFact((chain===1 || chain===56) && r.openingRaw===null && r.terminalRaw===null);
  const [network,native,host]=networks.get(chain)!;
  const seen=new Set<string>();
  function amount(v:unknown,positive=false){return units(text(v,100),positive);}
  function evidence(x:Obj){
    const tx=hex(x.tx,64),log=integer(x.log),key=tx+":"+log;
    requireFact(!seen.has(key)&&seen.size<4000);
    seen.add(key);
    return {tx,log,key,raw:amount(x.raw,true),href:"https://"+host+"/tx/"+tx};
  }
  function move(x:Obj){
    const block=integer(x.block),index=integer(x.index);
    requireFact(block<=cutoff);
    return {...evidence(x),block,index,sender:hex(x.sender),recipient:hex(x.recipient)};
  }
  type Move=ReturnType<typeof move>;
  function before(a:Move,b:Move){
    return a.block<b.block || (a.block===b.block && a.index<b.index);
  }
  const seed=move(obj(r.seed)), wallets=new Set<string>();
  let allocated=zero,observed=zero,reviewed=zero,fees=zero;
  const branches=list(r.branches,64).map(item=>{
    const b=obj(item),wallet=hex(b.wallet),state=text(b.state);
    requireFact(!wallets.has(wallet) && wallet!==seed.recipient);
    wallets.add(wallet);
    requireFact(chain===56 ? ["reviewed-stop","single-index","unsupported"].includes(state)
                           : ["checked","unsupported"].includes(state));
    const credits=list(b.credits,4000).map(row=>{
      const c=obj(row),e=move(c),assigned=amount(c.assigned,true);
      requireFact(e.sender===seed.recipient && e.recipient===wallet && before(seed,e) && assigned<=e.raw);
      reviewed+=assigned;
      return {...e,tier:tier(c.tier),assigned,left:assigned,remaining:amount(c.remaining)};
    });
    requireFact(credits.length && credits.every((c,i)=>!i || before(credits[i-1],c) ||
      (credits[i-1].tx===c.tx && credits[i-1].log<c.log)));
    const excluded=list(b.excluded,4000).map(x=>evidence(obj(x)));
    requireFact(state!=="checked" || !excluded.length);
    const payments=list(b.payments,4000).map(row=>{
      const p=obj(row),e=move(p),fee=amount(p.feeWei);
      requireFact(e.sender===wallet && before(credits[0],e) && e.recipient!==wallet);
      const claims=list(p.claims,credits.length);
      let left=e.raw,i=0;
      for(const c of credits){
        if(state!=="checked" || !before(c,e) || !left)break;
        if(!c.left)continue;
        const v=obj(claims[i++]),use=c.left<left?c.left:left;
        requireFact(v.tx===c.tx && v.log===c.log && amount(v.amount,true)===use);
        c.left-=use;
        left-=use;
      }
      const used=amount(p.allocated);
      requireFact(i===claims.length && used===e.raw-left);
      allocated+=used;
      observed+=e.raw;
      fees+=fee;
      return {...e,tier:tier(p.tier),fee,used,claims:claims.map(x=>{
        const c=obj(x);
        return {key:hex(c.tx,64)+":"+integer(c.log),amount:amount(c.amount,true)};
      })};
    });
    requireFact(payments.every((p,i)=>!i || before(payments[i-1],p)));
    requireFact(credits.every(c=>c.left===c.remaining));
    return {wallet,state,credits,excluded,payments,other:amount(b.otherRaw)};
  });
  const gross=amount(r.rootGross),status=branches.some(b=>b.state==="checked")?"partial":"held";
  requireFact(r.status===status && reviewed<=gross && reviewed<=seed.raw && amount(r.reviewed)===reviewed &&
    allocated===amount(r.allocated) && amount(r.unextended)===seed.raw-allocated &&
    amount(r.observed)===observed && amount(r.feesWei)===fees);
  return {checkpoint,reason:null,data:{network,native,seed,seedTier:tier(r.seedTier),cutoff,asset:hex(r.asset),
    asOf:new Date(integer(r.timestamp,253402300799)*1000).toISOString(),blockHash:hex(r.blockHash,64),
    gross,other:amount(r.otherRaw),allocated,observed,reviewed,fees,status,branches}};
}
