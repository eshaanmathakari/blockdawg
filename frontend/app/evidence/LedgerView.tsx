import {useState} from "react";
import {states, type Ledger} from "./ledger";

const titles = {balances:"Wallet balances",internal:"Internal ETH",tokens:"Token logs"};
const labels = ["Matched","Missing","Conflicting","Not checked"];
const colors = ["text-teal-300","text-amber-300","text-rose-300","text-slate-300"];

export default function LedgerView({review:r}:{review:Ledger}) {
  const [pick,setPick]=useState<[number,number]>([0,0]);
  const [page,setPage]=useState(0);
  const [i,j]=pick;
  const section=r.sections[i];
  const rows=section.rows.filter(row=>row.state===states[j]);
  const start=page*20;
  return <section className="space-y-5">
    <p className="text-amber-300">First pass, unreviewed, may contain errors.</p>
    <div className="border-y border-slate-800 py-4">
      <strong className="text-xl capitalize">{r.status}</strong>
      <p className="text-sm text-slate-300">Ethereum · through block {r.cutoff} · {r.providerIssues} provider issues</p>
    </div>
    <p className="text-sm text-slate-300">These checks come from a local file. Matching balances can hide missing history.
      Agreement on a movement proves neither ownership nor where the original funds ended up.</p>
    <div className="grid gap-3 md:grid-cols-3">{r.sections.map((s,k)=>
      <div key={s.group} className="p-4 border border-slate-700 rounded-xl bg-slate-900">
        <h2 className="font-semibold mb-2">{titles[s.group]}</h2>
        {s.counts.map((n,l)=><button type="button" key={l} aria-pressed={i===k && j===l}
          aria-label={titles[s.group]+" "+labels[l]+" "+n}
          className={"flex justify-between w-full rounded px-2 py-2 hover:bg-slate-800 aria-pressed:bg-slate-800 "+colors[l]}
          onClick={()=>{setPick([k,l]);setPage(0)}}>{labels[l]}<span className="tabular-nums">{n}</span></button>)}
      </div>)}</div>
    <p className="text-sm text-slate-400">Missing means required evidence was unavailable. Not checked means the event was outside the requested sample. Counts cover observed records only.</p>
    <h2 className="font-semibold">{titles[section.group]} · {labels[j]} ({rows.length})</h2>
    <div className="divide-y divide-slate-800">{rows.slice(start,start+20).map(row=>
      <div key={row.id} className="py-3"><p className="font-mono text-xs">{row.id}</p><p className="text-sm text-slate-400 mt-1">{row.detail}</p></div>)}</div>
    {rows.length>20 && <div className="flex gap-4 justify-between pb-8">
      <button className="disabled:opacity-40" disabled={!page} onClick={()=>setPage(page-1)}>Previous</button>
      <span>{start+1}–{Math.min(rows.length,start+20)} of {rows.length}</span>
      <button className="disabled:opacity-40" disabled={start+20>=rows.length} onClick={()=>setPage(page+1)}>Next</button>
    </div>}
  </section>;
}
