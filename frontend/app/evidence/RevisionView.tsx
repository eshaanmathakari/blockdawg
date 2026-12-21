"use client";

import { useState } from "react";
import { ArrowRight, CheckCircle2, LockKeyhole, ShieldCheck } from "lucide-react";
import { demoNotice, notice, revision, type Comparison, type Observation, type Payment } from "./revision";

const stamp=(t:string)=>t.slice(0,10)+" · "+t.slice(11,19)+" UTC";
const tint=(s:string)=>s==="reconciled"?"text-teal-300 bg-teal-300/10":"text-amber-200 bg-amber-300/10";
const short=(v:string)=>v.slice(0,10)+"…"+v.slice(-8);

function amount(v:string, eth:boolean) {
  if(!eth)return v+" raw";
  const n=v.padStart(19,"0");
  const fraction=n.slice(-18).replace(/0+$/,"");
  return n.slice(0,-18).replace(/\B(?=(\d{3})+(?!\d))/g,",")+(fraction?"."+fraction:"")+" ETH";
}

function Stat({label,value}:{label:string;value:string}) {
  return <div className="flex flex-wrap justify-between gap-x-3 gap-y-1 border-t border-slate-800 py-2.5">
    <dt className="text-slate-400">{label}</dt><dd className="font-mono text-slate-100">{value}</dd>
  </div>;
}

function Panel({caption,o,retrieval}:{caption:string;o:Observation;retrieval:boolean}){
  const d=o.data,eth=d?.asset==="ETH";
  const count=(tier:string)=>d?.payments.filter(p=>p.confidence===tier).length;
  const events=(s:string)=>d?.payments.filter(p=>p.event===s).length;
  return <article className="min-w-0 rounded-2xl border border-slate-700/80 bg-slate-900/70 p-5 text-sm">
    <div className="flex items-center justify-between gap-3">
      <h3 className="text-lg font-semibold">{caption}</h3>
      <span className={"px-2 py-1 rounded-md text-xs capitalize "+tint(o.status)}>{o.status}</span>
    </div>
    <dl className="mt-4">
      <Stat label="Information cutoff" value={stamp(o.asOf)}/>
      <Stat label="Ledger through" value={d?stamp(d.through):"Unavailable"}/>
      {d && <Stat label="Last block" value={String(d.block)}/>}
    </dl>
    {!d ? <div className="mt-4 border-l-2 border-amber-300 bg-amber-300/5 p-4 text-amber-100">
      No eligible source and checked history at this cutoff. Amounts and payments are unknown.
    </div> : <>
      <p className="mt-2 text-xs text-teal-200">Eligible · {retrieval?"Reviewed retrieval":"Archived reference"}</p>
      <p className="mt-1 text-xs text-slate-300">Latest required source · {stamp(d.sourceTime)}</p>
      {d.sourceTime>d.through && <p className="mt-2 text-xs text-amber-200">Source evidence postdates this ledger window.</p>}
      <div className="my-5">
        <p className="text-2xl font-semibold tabular-nums">{d.payments.length} <span className="text-sm font-normal text-slate-300">payments · {d.payments.reduce((n,p)=>n+p.parts,0)} allocations</span></p>
        <p className="mt-1 text-xs text-slate-300">{count("Confirmed")} Confirmed · {count("Probable")} Probable</p>
        {d.events && <p className="mt-2 text-xs text-slate-300">Event checks · {events("match")} matched · {events("missing")} missing · {events("conflict")} conflicting</p>}
        {o.status==="held" && <p className="mt-2 text-amber-200">{d.payments.length?"Event review incomplete or conflicting.":"No payment to corroborate."} Accounting only.</p>}
      </div>
      <dl>
        <Stat label={"Selected principal · "+d.credits+" credit"+(d.credits===1?"":"s")} value={amount(d.principal,eth)}/>
        {eth ? <Stat label="Network fees" value={amount(d.fees,true)}/> :
          <Stat label="Retained by sender" value={amount(d.retained!,false)}/>}
        <Stat label={eth?"Unresolved before labels":"Unclassified payments"} value={amount(d.unresolved,eth)}/>
        {d.service!==null ? <>
          <Stat label="Dated service destinations" value={amount(d.service,eth)}/>
          <Stat label="Unknown after labels" value={amount(String(BigInt(d.principal)-BigInt(d.fees)-BigInt(d.service)),eth)}/>
        </>:<Stat label="Dated service share" value="Unknown"/>}
      </dl>
      {d.service!==null && <p className="text-xs text-slate-400">Dated labels reclassify the same balance. Do not add both views.</p>}
    </>}
  </article>;
}

function Rows({rows}:{rows:{payment:Payment;previous?:string|null}[]}) {
  const [limit,setLimit]=useState(20);
  return <div className="mt-2 divide-y divide-slate-800">
    {rows.slice(0,limit).map(({payment:p,previous})=><details key={p.tx+p.location} className="py-3 text-xs">
      <summary className="cursor-pointer"><span className="font-mono text-sky-200">{short(p.tx)} · {p.location}</span>
        <span className="ml-3 text-slate-300">Block {p.block} · {p.confidence}</span>
        {p.event && <span className="ml-3 text-amber-100">{previous && previous+" → "}{p.event}</span>}</summary>
      <p className="mt-3 font-mono">{p.tx}</p>
      <p className="mt-2">Observed {p.raw} raw · Allocated {p.allocated} raw · Unallocated {String(BigInt(p.raw)-BigInt(p.allocated))} raw · {p.parts} allocation{p.parts===1?"":"s"}</p>
    </details>)}
    {limit<rows.length && <button className="pt-3 text-sm text-teal-300" onClick={()=>setLimit(n=>n+20)}>Show more payments</button>}
  </div>;
}

function DemoBanner() {
  return <p className="rounded-xl border border-amber-400/50 bg-amber-400/10 p-4 text-sm font-bold text-amber-100"
    data-testid="demo-banner">{demoNotice}</p>;
}

function Result({value}:{value:Comparison}){
  const {report:r,difference:d}=value;
  const asset=r.update.data?.asset??r.early.data?.asset;
  return <section data-testid="revision" className="space-y-5 pb-8">
    {r.version==="synthetic-revision/1" && <DemoBanner/>}
    <div className="rounded-2xl border border-teal-300/25 bg-teal-400/5 p-5 sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="inline-flex gap-2 items-center text-xs text-teal-200"><ShieldCheck size={16}/> Export checksum matched · {r.chain===1?"Ethereum":"Polygon"}</span>
        <span className={"rounded-md px-2.5 py-1 text-xs uppercase tracking-wider "+tint(r.status)}>{r.status}</span>
      </div>
      <p className="mt-3 text-sm text-slate-300">{notice}</p>
      <h2 className="mt-4 text-2xl font-semibold" data-testid="payment-change">{d ? (d.added.length?d.added.length+" newly observed payment"+(d.added.length===1?"":"s"):"No new payments observed") : "No comparable payment baseline"}</h2>
      <p className="mt-2 text-sm text-slate-300">{!d?"A held observation without accounting cannot serve as a zero baseline.":!d.added.length?"The selected trace stayed unchanged in payment count. Other activity may exist.":"Only distinct payments in the added ledger interval count as new."}</p>
      {d && <div className="mt-4 flex flex-wrap gap-x-6 gap-y-2 text-sm">
        <span>{r.update.data?.events?d.changed.length+" earlier event checks changed":"Event comparison unavailable"}</span>
        {r.chain===1 && <span>Additional fees · {amount(d.fees.toString(),true)}</span>}
        {r.status!=="reconciled" && <span className="text-amber-200">Accounting comparison only · review held</span>}
      </div>}
    </div>
    <div className="flex flex-wrap justify-between gap-2 text-sm text-slate-300">
      <span className="font-mono">{asset??"No checked asset"}</span>
      <span>{r.chain===1?"Native payments · raw amounts in wei":"Direct token debits · raw units · native fees excluded"}</span>
    </div>
    <div className="grid gap-4 lg:grid-cols-2">
      <Panel caption="Earlier" o={r.early} retrieval={r.basis==="retrieval"}/>
      <Panel caption="Updated" o={r.update} retrieval={r.basis==="retrieval"}/>
    </div>
    {d && d.changed.length>0 && <section><h3 className="font-semibold">Updated evidence on earlier events</h3><Rows rows={d.changed}/></section>}
    {d && d.added.length>0 && <section><h3 className="font-semibold">New payment evidence</h3><Rows rows={d.added.map(payment=>({payment}))}/></section>}
    {r.update.data && r.update.data.payments.length>0 && <details><summary className="cursor-pointer text-sm text-teal-200">All payments through the update</summary><Rows rows={r.update.data.payments.map(payment=>({payment}))}/></details>}
    <details className="border-y border-slate-800 py-4 text-sm">
      <summary className="cursor-pointer">Packet and observation checksums</summary>
      <dl className="mt-3 text-xs"><Stat label="Manifest" value={r.manifest}/>
        {[r.early,r.update].map((o,i)=><div key={o.pin}><Stat label={i?"Updated snapshot":"Earlier snapshot"} value={o.pin}/>
          {o.data && <Stat label="Evidence" value={o.data.evidence}/>}</div>)}
      </dl>
    </details>
    <div className="space-y-2 text-sm text-slate-400">

      <p>Traced funds leave first. Shared payments count once. Event agreement cannot prove the origin of funds. Never add the two observations.</p>
      <p>This view checks a local export. It does not recheck providers or measure live alert speed. A service label describes a destination only.</p>
    </div>
  </section>;
}

export default function RevisionView({bytes,demo}:{bytes:ArrayBuffer;demo:boolean}) {
  const [pin,setPin]=useState("");
  const [error,setError]=useState(false);
  const [busy,setBusy]=useState(false);
  const [value,setValue]=useState<Comparison|null>(null);
  if(value)return <Result value={value}/>;
  return <form className="rounded-2xl border border-slate-700 bg-slate-900 p-6" onSubmit={async e=>{
    e.preventDefault();if(busy)return;setBusy(true);setError(false);
    try{setValue(await revision(bytes,pin.trim()));}catch{setError(true);}finally{setBusy(false);}
  }}>
    {demo && <div className="mb-4"><DemoBanner/></div>}
    <label className="flex items-center gap-2 font-semibold" htmlFor="export-pin"><LockKeyhole size={18}/> Export SHA-256</label>
    <p className="mt-2 text-sm text-slate-400">{demo ? "Use the export checksum printed by demo.py." : "Use the checksum printed by revision_view.py from a trusted packet."} It stays in this tab.</p>
    <input id="export-pin" type="text" value={pin} disabled={busy} maxLength={66} autoComplete="off" spellCheck={false} autoCapitalize="none"
      onChange={e=>setPin(e.target.value)} className="mt-4 w-full rounded-lg border border-slate-600 bg-slate-950 p-3 font-mono text-base"/>
    <button type="submit" disabled={busy || !pin.trim()} className="mt-4 flex items-center gap-2 rounded-lg bg-teal-300 px-4 py-3 font-semibold text-slate-950 disabled:opacity-50">
      {busy?<CheckCircle2 size={17}/>:<ArrowRight size={17}/>} Verify and compare</button>
    {error && <p role="alert" className="mt-4 text-amber-200">Checksum mismatch or invalid revision. Verify the trusted export and use localhost or HTTPS.</p>}
  </form>;
}
