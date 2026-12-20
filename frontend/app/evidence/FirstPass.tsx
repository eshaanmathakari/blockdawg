"use client";

import {useState} from "react";

const chains: Record<number, string[]> = {
  1:["Ethereum","ETH","etherscan.io"], 56:["BNB Chain","BNB","bscscan.com"],
  42161:["Arbitrum","ETH","arbiscan.io"],8453:["Base","ETH","basescan.org"],
  137:["Polygon","POL","polygonscan.com"]
};
type Raw=string|number;
type Edge={sender:string;receiver:string;asset:string;hops:number[];count:number;total:Raw;
  hashes:string[];first:string;last:string;confidence:"Confirmed"|"Probable"};
type NodeInfo={hop:number;label?:{category:string;source:string};checks?:{mixed?:boolean;nonceMatch?:boolean}};
export type Trace={version:string;chainId:number;notice:string;method:string;cutoff:number;
  seed:{to:string;asset:string;tx:string;raw:Raw;block:number;location:string;confidence:string};summary:{addresses:number;hops:number;labelledShare:string;
  terminalEdgeBasis:Record<string,Raw>;endings:Record<string,Raw>;feeBasis:Raw};
  nodes:Record<string,NodeInfo>;edges:Edge[];issues:string[];callAccounting:{total:number;note:string}};

const hash=(s:string)=>typeof s==="string"&&/^0x[0-9a-f]{64}$/.test(s);
const address=(s:string)=>typeof s==="string"&&/^0x[0-9a-f]{40}$/.test(s);
const raw=(v:Raw)=>(typeof v==="string"||Number.isSafeInteger(v))&&/^[0-9]+(\/[1-9][0-9]*)?$/.test(String(v)) && String(v).length<200;
const hop=(i:number)=>Number.isSafeInteger(i)&&i>=0&&i<=128;
export function validTrace(t:Trace){
  const s=t.summary;
  return t.version==="first-pass-1" && Number.isSafeInteger(t.chainId) && !!chains[t.chainId] && hash(t.seed.tx) && raw(t.seed.raw)
    && typeof t.seed.asset==="string" && Number.isSafeInteger(t.seed.block)
    && typeof t.seed.location==="string" && ["Confirmed","Probable"].includes(t.seed.confidence) && address(t.seed.to) && !!t.nodes[t.seed.to] && Number.isSafeInteger(t.cutoff)
    && t.notice==="First pass, unreviewed, may contain errors." && typeof t.method==="string"
    && Array.isArray(t.issues) && t.issues.every(v=>typeof v==="string")
    && Number.isSafeInteger(t.callAccounting.total) && typeof t.callAccounting.note==="string"
    && typeof s.labelledShare==="string" && hop(s.hops) && raw(s.feeBasis)
    && Object.values(s.endings).every(raw) && Object.values(s.terminalEdgeBasis).every(raw)
    && s.addresses===Object.keys(t.nodes).length && s.addresses<20000
    && Object.entries(t.nodes).every(([a,n])=>address(a)&&hop(n.hop)&&(!n.label||
      typeof n.label.category==="string"&&typeof n.label.source==="string"&&/^https:\/\/github\.com\/dawsbot\/eth-labels\/blob\/[a-f0-9]{40}\/data\/csv\/accounts\.csv#L[0-9]+$/.test(n.label.source)))
    && Array.isArray(t.edges) && t.edges.length<50000 && t.edges.every(e=>address(e.sender)&&address(e.receiver)
      && typeof e.asset==="string" && raw(e.total) && Number.isSafeInteger(e.count) && e.count>0
      && ["Confirmed","Probable"].includes(e.confidence) && Array.isArray(e.hashes) && e.hashes.length>0
      && e.hashes.every(hash) && e.first===e.hashes[0] && e.last===e.hashes.at(-1)
      && Array.isArray(e.hops) && e.hops.every(hop));
}
const short=(s:string)=>s.slice(0,7)+"…"+s.slice(-5);
function display(x:Raw,unit:string){
  if(!["ETH","BNB","POL"].includes(unit)||String(x).includes("/"))return String(x)+" raw";
  const digits=String(x).padStart(19,"0"),fraction=digits.slice(-18).replace(/0+$/,"");
  return BigInt(digits.slice(0,-18)).toLocaleString("en-US")+(fraction?"."+fraction.slice(0,6)+(fraction.length>6?"…":""):"")+" "+unit;
}
const chip="rounded-md border border-slate-700 px-3 py-2 text-sm hover:border-teal-300";
export default function FirstPass({t}:{t:Trace}){
  const [selected,pick]=useState<number>(0);
  const [query,search]=useState("");
  const [tier,filter]=useState("All");
  const [step,jump]=useState(0);
  const [name,coin,domain]=chains[t.chainId];
  const s=t.summary;
  const link=(h:string)=>"https://"+domain+"/tx/"+h;
  const unit=t.seed.asset==="ETH"?coin:t.seed.asset;
  const groups=t.edges.map((e,i)=>({e,i})).filter(({e})=>
    (tier==="All"||tier===e.confidence)&&(!step||e.hops.includes(step))&&
    [e.sender,e.receiver,e.asset,t.nodes[e.receiver]?.label?.category||"",...e.hashes].some(x=>x.toLowerCase().includes(query.toLowerCase())));
  const chosen=groups.find(g=>g.i===selected)??groups[0];
  const focus=chosen?.e;
  const columns=new Map<number,Set<string>>();
  function place(a:string,n:number){
    if(!columns.has(n))columns.set(n,new Set());
    columns.get(n)!.add(a);
  }
  groups.forEach(({e})=>{place(e.sender,t.nodes[e.sender]?.hop??0);place(e.receiver,t.nodes[e.receiver]?.hop??e.hops[0]??1);});
  const levels=[...columns.keys()].sort((a,b)=>a-b);
  const width=Math.max(720,levels.length*150);
  const height=Math.max(260,Math.min(680,Math.max(0,...levels.map(i=>columns.get(i)!.size))*16+64));
  const positions=new Map<string,[number,number]>();
  levels.forEach((n,i)=>[...columns.get(n)!].forEach((a,j)=>positions.set(a,[68+i*(width-136)/Math.max(1,levels.length-1),32+(height-56)*(j+.5)/columns.get(n)!.size])));
  return <section className="space-y-5 text-sm text-slate-300">
    <p className="text-amber-300">{t.notice}</p>
    <div className="grid gap-4 rounded-xl border border-slate-700 bg-slate-900 p-5 md:grid-cols-2">
      <div><p>Allocated to labelled terminals</p><strong className="block text-4xl mt-2 text-white">{s.labelledShare}</strong>
        <p className="mt-3">{s.hops} hops · {s.addresses} addresses · {t.callAccounting.total} calls</p></div>
      <div><p className="text-teal-300">Confirmed · two providers</p><p className="text-xl text-white">{display(s.terminalEdgeBasis.Confirmed??0,unit)}</p>
        <p className="mt-2 text-amber-300">Probable · single provider or conversion</p><p className="text-xl text-white">{display(s.terminalEdgeBasis.Probable??0,unit)}</p></div>
      <p className="md:col-span-2">Confidence describes the last transfer only. {t.method}</p>
    </div>
    <p>{name} · Through block {t.cutoff} · <a href={link(t.seed.tx)} className="text-sky-300 underline" target="_blank" rel="noreferrer">Seed {display(t.seed.raw,unit)}</a></p>
    <details><summary className="cursor-pointer text-white">Endings and source limits</summary>
      {Object.entries({...s.endings,fees:s.feeBasis}).map(([k,v])=><p key={k}>{k} · {display(v,unit)} · {v} raw</p>)}
      <p>{t.callAccounting.note}</p>{t.issues.map((x,i)=><p key={i} className="text-amber-300">{x}</p>)}</details>
    <div className="flex flex-wrap gap-2 items-center">
      <h2 className="font-semibold text-white text-xl mr-auto">Hop graph</h2>
      <select className={chip+" bg-slate-900"} aria-label="Confidence" value={tier} onChange={e=>filter(e.target.value)}>
        {["All","Confirmed","Probable"].map(x=><option key={x}>{x}</option>)}</select>
      <select className={chip+" bg-slate-900"} aria-label="Hop" value={step} onChange={e=>jump(Number(e.target.value))}>
        {Array.from({length:s.hops+1},(_,i)=><option key={i} value={i}>{i?"Hop "+i:"All hops"}</option>)}</select>
      <input aria-label="Find address or transaction" className={chip+" min-w-0 w-full sm:w-60"} value={query} onChange={e=>search(e.target.value)} placeholder="Address, label or transaction"/>
    </div>
    <p><span className="text-teal-300">{t.edges.filter(e=>e.confidence==="Confirmed").length} Confirmed</span> · <span className="text-amber-300">{t.edges.filter(e=>e.confidence==="Probable").length} Probable</span> across all groups</p>
    <p>{groups.length} of {t.edges.length} groups · Columns show first arrival. Select a path or table row.</p>
    {focus&&<>
    <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
      <svg width={width} height={height} viewBox={"0 0 "+width+" "+height} className="min-w-[720px] w-full h-auto" aria-label="Flow paths by hop">
        {levels.map((n,i)=><text key={n} x={68+i*(width-136)/Math.max(1,levels.length-1)} y={20} textAnchor="middle" fontSize="11" fill="#94a3b8">{n?"HOP "+n:"SEED"}</text>)}
        {[...groups].sort((a,b)=>Number(a.i===chosen.i)-Number(b.i===chosen.i)).map(({e,i})=>{
          const [x,y]=positions.get(e.sender)!,[u,v]=positions.get(e.receiver)!;
          const mid=x===u?x+52:(x+u)/2;
          return <path key={i} d={`M${x} ${y} C${mid} ${y},${mid} ${v},${u} ${v}`} fill="none" stroke={e.confidence==="Confirmed"?"#5eead4":"#fbbf24"} strokeWidth={chosen.i===i?4:2} opacity={chosen.i===i?1:.32} className="cursor-pointer hover:opacity-100" onClick={()=>pick(i)}><title>{short(e.sender)} → {short(e.receiver)} · {e.confidence}</title></path>
        })}
        {[...positions].map(([a,[x,y]])=><g key={a} onClick={()=>search(a)} className="cursor-pointer">
          <circle cx={x} cy={y} r={[focus.sender,focus.receiver].includes(a)?6:4} stroke="#020617" fill={t.nodes[a]?.label?"#c4b5fd":"#e2e8f0"}><title>{a}</title></circle>
          {columns.get(t.nodes[a]?.hop)?.size===1&&<text textAnchor="middle" x={x} y={y+20} fill="#cbd5e1" fontSize="11">{t.nodes[a]?.label?.category??short(a)}</text>}
        </g>)}
      </svg>
    </div>
    <div className="space-y-2 rounded-xl bg-slate-900 p-4" data-testid="selected-edge">
      <p className="font-mono">{focus.sender} → {focus.receiver}</p>
      <p>{focus.confidence} · {focus.count} movements · {focus.total} raw {focus.asset==="ETH"?coin:focus.asset}</p>
      {t.nodes[focus.receiver]?.label&&<a className="underline text-violet-300" href={t.nodes[focus.receiver].label!.source} target="_blank" rel="noreferrer">{t.nodes[focus.receiver].label!.category} · label source</a>}
      <details key={chosen.i}><summary className="cursor-pointer text-sky-300">Transaction evidence ({focus.hashes.length})</summary>
        {focus.hashes.map(h=><a key={h} className="block font-mono text-xs underline py-1" target="_blank" rel="noreferrer" href={link(h)}>{h}</a>)}</details>
    </div>
    <div className="max-h-96 overflow-auto">{groups.map(({e,i})=><button key={i} onClick={()=>pick(i)} aria-pressed={chosen.i===i}
      className="flex flex-wrap text-left w-full justify-between gap-2 border-b border-slate-800 py-3 px-2 hover:bg-slate-800 aria-pressed:bg-slate-800">
      <span>Hop {e.hops.join(", ")} · {short(e.sender)} → {short(e.receiver)}</span><span>{display(e.total,e.asset==="ETH"?coin:e.asset)}</span>
      <span className={e.confidence==="Confirmed"?"text-teal-300":"text-amber-300"}>{e.confidence}</span></button>)}</div></>}
  </section>
}
