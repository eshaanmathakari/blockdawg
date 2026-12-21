// This profile is an offline projection. A matching external pin binds
// the bytes to the export. It cannot authenticate an untrusted operator.
export const maxRevision = 8_000_000;
export const notice = "First pass, unreviewed, may contain errors.";
export const demoNotice = "Synthetic training example. No real transactions or incident evidence.";
type State = "held" | "reconciled";
type EventState = "match" | "missing" | "conflict" | null;
export type Payment = {
  tx:string; location:string; block:number; raw:string; allocated:string; parts:number;
  confidence:"Confirmed"|"Probable"; event:EventState;
};
type Account = {
  asset:string; block:number; through:string; sourceTime:string; evidence:string;
  creditPin:string; credits:number; principal:string; fees:string; retained:string|null;
  unresolved:string; service:string|null; events:boolean; payments:Payment[];
};
export type Observation = {pin:string; previous:string|null; status:State; asOf:string; data:Account|null};
type Review = {
  version:"revision-view/1"|"synthetic-revision/1"; notice:string; manifest:string; chain:1|137;
  basis:"archive"|"retrieval"; status:State|"partial"; early:Observation; update:Observation;
};
type Obj = Record<string,unknown>;
const zero=BigInt(0);
function check(ok:unknown): asserts ok {
  if (!ok) throw Error("Invalid revision");
}
function fields(v:unknown, keys:string): asserts v is Obj {
  check(v && typeof v==="object" && Object.getPrototypeOf(v)===Object.prototype);
  const expected=keys.split(" ");
  check(Object.keys(v).length===expected.length && expected.every(k=>Object.hasOwn(v,k)));
}
function matches(v:unknown, pattern:RegExp):v is string {
  return typeof v==="string" && pattern.test(v);
}
export function isPin(s:unknown):s is string {return matches(s,/^[0-9a-f]{64}$/);}
function integer(v:unknown, max=Number.MAX_SAFE_INTEGER):v is number {
  return typeof v==="number" && Number.isSafeInteger(v) && v>0 && v<=max;
}
function raw(v:unknown){
  check(matches(v,/^(0|[1-9][0-9]{0,77})$/));
  return BigInt(v);
}
function time(v:unknown) {
  check(matches(v,/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/));
  const t=Date.parse(v);
  check(Number.isFinite(t) && new Date(t).toISOString()===v.slice(0,-1)+".000Z" && t<=Date.now());
  return t;
}
function observation(s:unknown, token:boolean):asserts s is Observation {
  fields(s,"pin previous status asOf data");
  const at=time(s.asOf), d=s.data;
  check(isPin(s.pin) && (s.status==="held" || s.status==="reconciled"));
  if (d===null) {check(s.status==="held");return;}
  fields(d,"asset block through sourceTime evidence creditPin credits principal fees retained unresolved service events payments");
  check(isPin(d.creditPin) && isPin(d.evidence) && integer(d.credits,64) && integer(d.block));
  check(time(d.sourceTime)<=at && time(d.through)<=at && typeof d.events==="boolean");
  const principal=raw(d.principal), fees=raw(d.fees);
  check(principal>zero && (token ? matches(d.asset,/^0x[a-f0-9]{40}$/) && fees===zero :
    d.asset==="ETH" && !d.events && d.retained===null));
  check(fees+raw(d.unresolved)+(token?raw(d.retained):zero)===principal);
  if(d.service!==null) check(s.status==="reconciled" && raw(d.service)<=principal-fees);
  check(Array.isArray(d.payments) && d.payments.length<=10000);
  let parts=0, held=d.events && !d.payments.length;
  const seen=new Set<string>();
  for (const p of d.payments) {
    fields(p,"tx location block raw allocated parts confidence event");
    check(matches(p.tx,/^0x[0-9a-f]{64}$/) && matches(p.location, token?/^log:(0|[1-9][0-9]{0,9})$/:/^outer$/));
    const key=p.tx+"/"+p.location;
    check(!seen.has(key) && integer(p.block) && p.block<=d.block && integer(p.parts,50000));
    seen.add(key);
    parts+=p.parts;
    const amount=raw(p.allocated);
    check(amount>zero && amount<=raw(p.raw) && amount<=principal && parts<=50000);
    check(p.confidence==="Confirmed" || p.confidence==="Probable");
    check(d.events ? p.event==="match" || p.event==="conflict" || p.event==="missing" : p.event===null);
    if (p.event==="conflict" || p.event==="missing") held=true;
  }
  check(s.status===(held?"held":"reconciled"));
}

function validate(v:unknown): asserts v is Review {
  fields(v,"version notice manifest chain status basis early update");
  check(isPin(v.manifest));
  if(v.version==="synthetic-revision/1")check(v.chain===137 && v.notice===demoNotice+" "+notice);
  else check(v.version==="revision-view/1" && v.notice===notice);
  check((v.chain===1 || v.chain===137) && (v.basis==="archive" || v.basis==="retrieval"));
  const a=v.early,b=v.update;
  observation(a,v.chain===137);
  observation(b,v.chain===137);
  check(a.previous===null && b.previous===a.pin && a.pin!==b.pin && a.asOf<b.asOf);
  const conflict=[a,b].some(o=>o.data?.payments.some(p=>p.event==="conflict"));
  check(v.status===(conflict?"held":a.status===b.status?a.status:"partial"));
  const x=a.data,y=b.data;
  if(!x)return;
  check(y && x.asset===y.asset && x.principal===y.principal && x.creditPin===y.creditPin &&
    x.credits===y.credits && x.events===y.events && x.sourceTime===y.sourceTime &&
    x.through<=y.through && x.block<=y.block && raw(x.fees)<=raw(y.fees));
  check(y.payments.length>=x.payments.length);
  for(const [i,p] of y.payments.entries()) {
    const old=x.payments[i];
    if (!old) check(p.block>x.block);
    else check(old.tx===p.tx && old.location===p.location && old.block===p.block &&
      old.raw===p.raw && old.allocated===p.allocated && old.confidence===p.confidence && old.parts===p.parts);
  }
  if(x.block===y.block)check(x.through===y.through && x.fees===y.fees &&
    x.unresolved===y.unresolved && x.retained===y.retained);
}

export async function revision(bytes:ArrayBuffer,pin:string){
  check(bytes.byteLength>0 && bytes.byteLength<=maxRevision && isPin(pin));
  const hash=await crypto.subtle.digest("SHA-256",bytes);
  check(Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,"0")).join("")===pin);
  const text=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes);
  // The exporter emits compact ASCII with fixed field names, no escapes.
  check(!/[^ -~]|\\/.test(text));
  const obj:unknown=JSON.parse(text);
  validate(obj);
  check(JSON.stringify(obj)===text); // rejects duplicate keys and rounded numbers
  const a=obj.early.data, b=obj.update.data;
  const difference=a && b ? {
    added:b.payments.slice(a.payments.length),
    changed:b.payments.flatMap((p,i)=>i<a.payments.length && p.event!==a.payments[i].event ?
      [{payment:p,previous:a.payments[i].event}]:[]),
    fees:BigInt(b.fees)-BigInt(a.fees)
  }:null;
  return {report:obj,difference};
}
export type Comparison=Awaited<ReturnType<typeof revision>>;
