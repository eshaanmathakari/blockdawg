"use client";

import {useState, type ReactNode} from "react";
import {ArrowRight, ArrowUpRight, ChevronLeft, ChevronRight, Layers, ShieldAlert} from "lucide-react";
import {decimal, warning, traceSummary, returnSummary, continuationSummary, type DatedSummary, type IncidentReport} from "./incident";

const short=(s:string)=>s.length<18?s:s.slice(0,9)+"…"+s.slice(-6);
const button="rounded-lg border border-slate-700 px-3 py-2 text-sm hover:border-teal-400 focus-visible:ring-2 focus-visible:ring-teal-300 disabled:opacity-40";
const muted="text-xs leading-5 text-slate-400";
const mono="font-mono text-xs leading-5 [overflow-wrap:anywhere]";
const box="min-w-0 rounded-xl border border-slate-800 bg-slate-900/50";
const explanations=new Map([
  ["holding","No traced debit from this lot by the cutoff."],
  ["residual balance","Part of the credit remained after allocated payments and fees."],
  ["below aggregate floor","The cumulative amount was below the expansion threshold."],
  ["history incomplete","The available account history could not be reconciled."],
  ["hop limit","The path reached the configured depth limit."],
  ["unresolved contract","Contract activity was outside the supported transfer model."],
  ["service, unlabelled","Activity exceeded the history threshold."],
  ["direct scope ends","Review ended after one token transfer. Later activity and service labels were not checked."]
]);

function Pages<T>({items,render,unit,size=8}:{items:T[];render:(x:T,i:number)=>ReactNode;unit:string;size?:number}){
  const [page,setPage]=useState(0);
  const end=Math.max(0,Math.ceil(items.length/size)-1),n=Math.min(page,end);
  if(!items.length)return <p className="text-sm py-4 text-slate-400">No {unit} in this selection.</p>;
  return <>
    {items.length>size && <div className="flex flex-wrap items-center justify-between gap-2 py-3">
      <span className={muted}>{n*size+1}–{Math.min((n+1)*size,items.length)} of {items.length} {unit}</span>
      <div className="flex gap-1">
        <button aria-label={"Previous "+unit} className={button} disabled={!n} onClick={()=>setPage(n-1)}><ChevronLeft size={17}/></button>
        <button aria-label={"Next "+unit} className={button} disabled={n===end} onClick={()=>setPage(n+1)}><ChevronRight size={17}/></button>
      </div>
    </div>}
    {items.slice(n*size,(n+1)*size).map((item,i)=><div key={n*size+i}>{render(item,n*size+i)}</div>)}
  </>;
}

function Tier({value}:{value:string}){
  return <span className={"text-xs font-medium rounded px-2 py-1 "+(value==="Confirmed"?
    "text-teal-200 bg-teal-400/10":"text-amber-200 bg-amber-400/10")}>{value}</span>;
}

type Group=IncidentReport["groups"][number];
function Payments({group,link,amount}:{group:Group;link:(tx:string)=>ReactNode;amount:(n:string,k:string)=>ReactNode}){
  const [filter,choose]=useState("All");
  const [query,search]=useState("");
  const selected=group.payments.filter(x=>(filter==="All"||filter===x.tier||
    (filter==="Shared"&&new Set(x.parts.map(p=>p.origin)).size>1)) && x.tx.includes(query.toLowerCase()));
  return <div className="px-4 pb-3">
    <div className="flex flex-wrap gap-3 items-center border-t border-slate-800 pt-4">
      <input aria-label="Find transaction hash" maxLength={66} placeholder="Find transaction hash" value={query}
        onChange={e=>search(e.target.value.trim())} className={button+" min-w-0 flex-1 bg-slate-950"}/>
      <select aria-label="Payment filter" value={filter} onChange={e=>choose(e.target.value)} className={button+" bg-slate-950"}>
        <option value="All">All payments</option><option>Shared</option><option>Confirmed</option><option>Probable</option>
      </select>
    </div>
    <p className={muted+" mt-2"}>One observed movement per transaction location. A shared payment includes several credits.</p>
    <Pages key={filter+query} items={selected} unit="payments" render={p=>
      <details className="border-t border-slate-800 py-3">
        <summary className="cursor-pointer text-sm">
          <span className={mono+" text-sky-300"}>{short(p.tx)}</span> · {p.location} · <Tier value={p.tier}/>
          {new Set(p.parts.map(x=>x.origin)).size>1&&<span className="text-violet-300 ml-2">Shared</span>}
          <span className="block mt-2">{amount(String(p.total),group.asset)}</span>
        </summary>
        <div className="mt-3 rounded-lg bg-slate-950 p-3 text-sm space-y-2">
          {link(p.tx)}
          <p className={muted}>Block {p.block} · Observed {String(p.capacity)} raw · Unallocated {String(p.capacity-p.total)} raw</p>
          <Pages items={p.parts} unit="allocations" render={x=><div className="border-t border-slate-800 pt-2">
            <span className="text-teal-200">Credit {x.origin}</span> · Hop {x.hop} · {x.amount} raw
            <p className={muted}>Original basis {x.basis} raw {short(x.basisAsset)}</p>
            {x.swap&&<p className={muted}>Same-transaction output {x.swap}</p>}
          </div>}/>
        </div>
      </details>}/>
  </div>;
}

export default function IncidentView({report:r,summary}:{report:IncidentReport;summary?:DatedSummary}){
  const [precision,setPrecision]=useState(new Map<string,number>());
  const [tab,choose]=useState("Payments");
  const [picked,pick]=useState(0);
  const [opened,open]=useState(0);
  const [groupQuery,search]=useState("");
  const current=r.assets[picked];
  const groups=r.groups.filter(g=>[g.from,g.to,g.asset].some(s=>s.toLowerCase().includes(groupQuery.toLowerCase())));
  function link(tx:string){
    return <a className={mono+" text-sky-300 underline underline-offset-4"} href={"https://"+r.explorer+"/tx/"+tx}
      rel="noopener noreferrer" target="_blank">{tx}<ArrowUpRight className="inline" size={14}/></a>;
  }
  function amount(raw:string,k:string){
    const digits=k===r.native?18:precision.get(k);
    return <span className="block">
      {digits!==undefined&&<span className="block font-semibold tabular-nums">{decimal(raw,digits)} {short(k)}</span>}
      <span className={mono+" "+(digits===undefined?"text-slate-100":"text-slate-400")}>{raw} raw</span>
    </span>;
  }
  return <article className="space-y-6">
    <div className="flex flex-wrap gap-2 items-center justify-between text-sm">
      <span>{r.name} · Through block {r.cutoff} · {r.attempts} recorded requests</span>
      <span className="flex gap-2 items-center text-amber-200"><ShieldAlert size={16}/>{warning}</span>
    </div>
    {summary?<ServicePanel s={summary} asset={current}/>:<section className={box+" p-5 space-y-4"}>
      <div className="flex flex-wrap items-center gap-3 justify-between">
        <h2 className="flex items-center gap-2 font-semibold"><Layers size={18} className="text-teal-300"/> Original asset totals</h2>
        {r.assets.length>1&&<select aria-label="Original asset" value={picked} className={button+" max-w-full bg-slate-950"}
          onChange={e=>pick(Number(e.target.value))}>{r.assets.map((a,i)=><option key={a.asset} value={i}>{a.asset}</option>)}</select>}
      </div>
      <div className={mono+" text-teal-200"}>{current.asset}</div>
      {current.asset!==r.native&&<div className="flex flex-wrap items-center gap-3">
        <label className="text-sm">Token decimals <select aria-label="Token decimals" className={button+" bg-slate-950"}
          value={precision.get(current.asset)??""} onChange={e=>{
            const next=new Map(precision);
            if(e.target.value==="")next.delete(current.asset);else next.set(current.asset,Number(e.target.value));
            setPrecision(next);
          }}>
          <option value="">Raw only</option>{Array.from({length:37},(_,n)=><option key={n}>{n}</option>)}
        </select></label>
        <span className={muted}>Display setting only. Token precision is absent from the file.</span>
      </div>}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {([["Principal",current.principal],["Labelled endings",current.labelled],["Other endings",current.other],["Fees",current.fees]]).map(([key,v])=>
          <div key={key} className="min-w-0 border-t border-slate-700 pt-3">
            <p className={muted+" mb-1"}>{key}</p>{amount(v,current.asset)}
          </div>)}
      </div>
      <p className="text-sm text-teal-200">{current.share}% of this principal at trace-labelled endings</p>
      <p className={muted}>Fees and endings reconcile to principal in original units. Dated service evidence is unavailable in this standalone trace. Open summary.json for reviewed destinations. Activity below includes all assets. Amounts at different hops overlap.</p>
    </section>}
    <div className="flex flex-wrap items-center gap-3 text-sm">
      <Tier value="Confirmed"/> {r.confirmed} <Tier value="Probable"/> {r.payments-r.confirmed}
      <span className="text-slate-300">{r.hashes} payment {r.hashes===1?"hash":"hashes"} · {r.shared} shared {r.shared===1?"payment":"payments"}</span>
    </div>
    <p className={muted}>Tiers describe reported movement evidence. Confirmed uses multiple providers. Probable uses one provider or a paired conversion. This viewer checks file consistency locally and does not verify the ledger.</p>
    <nav aria-label="Incident details" className="flex flex-wrap gap-2">
      {[["Payments",r.payments],["Credits",r.credits.length],["Endings",r.balances.length],["Coverage",r.issues.length]].map(([title,n])=>
        <button key={title} className={button+" aria-pressed:bg-teal-300 aria-pressed:text-slate-950 aria-pressed:font-semibold"}
          aria-pressed={tab===title} onClick={()=>choose(String(title))}>{title} · {n}</button>)}
    </nav>
    {tab==="Payments"&&<section className="space-y-3">
      <div className="flex items-center flex-wrap justify-between gap-2">
        <h2 className="font-semibold">Grouped transfers · {groups.length}</h2>
        <input className={button+" min-w-0 max-w-full bg-slate-900"} aria-label="Filter groups" placeholder="Address or asset"
          maxLength={66} value={groupQuery} onChange={e=>{search(e.target.value.trim());open(0);}}/>
      </div>
      <Pages key={groupQuery} items={groups} unit="groups" render={(g,i)=><section className={box}>
        <button className="w-full p-4 text-left space-y-2 cursor-pointer" aria-expanded={opened===i} onClick={()=>open(opened===i?-1:i)}>
          <span className="flex flex-wrap gap-2 items-center text-sm">
            <span className="text-slate-400">Hop {[...g.hops].join(", ")}</span>
            <span className={mono}>{short(g.from)}</span><ArrowRight size={16} className="text-teal-300"/><span className={mono}>{short(g.to)}</span>
          </span>
          <span className="block text-sm">{g.payments.length} {g.payments.length===1?"payment":"payments"} · {g.hashes.size} {g.hashes.size===1?"hash":"hashes"} · {short(g.asset)}</span>
          {amount(String(g.total),g.asset)}
          <span className={muted+" block text-teal-300"}>{opened===i?"Hide transactions":"Show transactions"}</span>
        </button>
        {opened===i&&<>
          <div className={mono+" px-4 pb-3 text-slate-300"}>From {g.from}<br/>To {g.to}<br/>Asset {g.asset}</div>
          <Payments link={link} amount={amount} group={g}/>
        </>}
      </section>}/>
    </section>}
    {tab==="Credits"&&<section className="space-y-3">
      <h2 className="font-semibold">Seed transactions</h2>
      <Pages items={r.credits} unit="credits" render={x=><div className={box+" p-4 space-y-2"}>
        <h3 className="text-sm text-teal-200">Credit {x.origin} · Block {x.block} · {x.location}</h3>
        {amount(String(x.raw),x.asset)}
        {link(x.tx)}
        <p className={mono}>Asset {x.asset}<br/>From {x.from}<br/>To {x.to}</p>
        <p className={muted}>Fees {x.fees} raw · RPC {x.location} · Index {x.indexLocation} · {x.support}</p>
        <p className={muted}>{x.source}</p>
      </div>}/>
    </section>}
    {tab==="Endings"&&<section className="space-y-3">
      <h2 className="font-semibold">Balances at cutoff</h2>
      <p className={muted}>Grouped by address, current asset, original asset and stop reason. The report leaves later activity unresolved.</p>
      <Pages items={r.balances} unit="balances" render={x=><div className={box+" p-4 space-y-2"}>
        {summary?.byAddress.has(x.address)&&<p className="text-teal-200">Dated category · {summary.byAddress.get(x.address)}</p>}
        <p className={x.source?"text-teal-200":"text-amber-200"}>{summary?"Trace stop · ":""}{x.reason}</p>
        <div className={mono}>{x.address}</div>
        {amount(String(x.raw),x.asset)}
        <p className={muted}>Asset {x.asset}<br/>Original basis {x.basis} raw {x.basisAsset} · Credits {x.origins.join(", ")}</p>
        {x.source?<a className="text-sm underline text-sky-300" href={x.source} target="_blank" rel="noopener noreferrer">Label source</a>:
          <p className="text-sm text-slate-300">{explanations.get(x.reason)}</p>}
      </div>}/>
    </section>}
    {tab==="Coverage"&&<section className={box+" p-4 space-y-3 text-sm"}>
      <h2 className="font-semibold">Method and limits</h2>
      <p>{r.scope}</p><p>{r.method}</p>
      <p className={muted}>Counts cover payment movements only. Supplemental terminal checks and internal pool events are outside these totals.</p>
      <Pages items={r.issues} unit="recorded issues" render={x=><p className="text-amber-200">{x}</p>}/>
    </section>}
  </article>;
}

export function SummaryFile({bytes,isReturn,continuation}:{bytes:ArrayBuffer;isReturn:boolean;continuation?:boolean}){
  const [pin,setPin]=useState("");
  const [error,setError]=useState(false);
  const [busy,setBusy]=useState(false);
  const [value,setValue]=useState<Awaited<ReturnType<typeof traceSummary>>|null>(null);
  const [returns,setReturns]=useState<Awaited<ReturnType<typeof returnSummary>>|null>(null);
  const [review,setReview]=useState<Continuation|null>(null);
  if(review)return <ContinuationPanel result={review}/>;
  if(returns)return <ReturnPanel data={returns}/>;
  if(value)return <IncidentView {...value}/>;
  return <form className={box+" p-6 space-y-4"} onSubmit={async e=>{
    e.preventDefault();
    if(busy)return;
    setBusy(true);setError(false);
    try{
      if(continuation)setReview(await continuationSummary(bytes,pin.trim()));
      else if(isReturn)setReturns(await returnSummary(bytes,pin.trim()));
      else setValue(await traceSummary(bytes,pin.trim()));
    }
    catch{setError(true);}
    finally{setBusy(false);}
  }}>
    <label className="font-semibold" htmlFor="summary-pin">Summary SHA-256</label>
    <p className="text-sm text-slate-300">Enter the summaryPin from the trusted CLI run. The check stays on this device.</p>
    <input id="summary-pin" disabled={busy} maxLength={66} autoComplete="off" spellCheck={false} autoCapitalize="none"
      className={button+" block bg-slate-950 font-mono w-full"} value={pin} onChange={e=>setPin(e.target.value)}/>
    <button disabled={busy||!pin.trim()} className={button+" bg-teal-300 text-slate-950 font-semibold"}>Verify summary</button>
    {error&&<p role="alert" className="text-amber-300">Checksum mismatch or inconsistent summary. Check the file and pin on localhost or HTTPS.</p>}
  </form>;
}

function ServicePanel({s,asset}:{s:DatedSummary;asset:IncidentReport["assets"][number]}){
  const title=s.state==="eligible"?"Dated service destinations":s.state==="withheld"?"Service credit withheld":
    s.state==="unavailable"?"Dated evidence unavailable":"No eligible dated destinations";
  const fmt=(v:string)=>decimal(v,18)+" ETH";
  return <section className={box+" p-5 space-y-4 [overflow-wrap:anywhere]"} data-testid="service-panel">
    <div className="flex flex-wrap gap-3 items-center justify-between">
      <h2 className="text-lg font-semibold">{title}</h2>
      <span className={"rounded-md px-3 py-1 text-sm font-semibold "+(s.review==="reconciled"?"bg-teal-300/10 text-teal-200":"bg-amber-300/10 text-amber-200")}>
        Review · {s.review}</span>
    </div>
    <div className="text-sm text-slate-300 space-y-1">
      <p>Information as of {s.asOf} · Ledger through {s.through}</p>
      <p>Accounting reconciled · Indexes {s.indexes} · {s.conflicts} conflicts · {s.excluded} excluded destinations</p>
      {(s.mixed||s.unrelated)&&<p className="text-amber-200">{s.mixed?"Mixed balances flagged. ":""}{s.unrelated?"Unrelated credits observed.":""}</p>}
    </div>
    <p className="text-sm"><strong className="text-2xl text-teal-200 tabular-nums">{s.share}</strong> credited to sourced categories</p>
    <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
      {([["Selected principal",asset.principal],["Allocated fees",asset.fees],["Credited",s.credited],["Unclassified",s.unclassified]]).map(([key,v])=>
        <div key={key} className="min-w-0 border-t border-slate-700 pt-3">
          <dt className={muted}>{key}</dt><dd className="font-semibold tabular-nums">{fmt(v)}</dd><dd className={mono+" text-slate-400"}>{v} wei</dd>
        </div>)}
    </dl>
    {s.claims.length>0&&<>
      <div className="flex flex-wrap gap-3">{[...s.categories].map(([k,v])=>
        <span className="text-sm text-teal-200 bg-teal-300/10 rounded-md px-3 py-2" key={k}>{k} · {fmt(String(v))}</span>)}</div>
      <p className="text-sm">{fmt(s.confirmed)} on Confirmed final payments. Any remaining credit uses Probable payments.</p>
      <details><summary className="cursor-pointer text-sm">Dated sources · {s.claims.length}</summary>
        <Pages items={s.claims} unit="destinations" render={c=><div className="border-t border-slate-800 py-3 space-y-1">
          <p>{c.kind} · {fmt(c.amount)}</p><p className={mono}>{c.address}</p>
          {c.sources.map((v,i)=><p key={i} className={muted}>{i?"Category":"Address"} observed {v.seen} · {v.url}</p>)}
        </div>}/>
      </details>
    </>}
    <p className={muted}>Fees consume principal separately. Traced funds leave first. Actual service coverage is unknown, even with zero credited. Destination categories do not prove service use, identity or coin provenance.</p>
  </section>;
}

function ReturnPanel({data:d}:{data:Awaited<ReturnType<typeof returnSummary>>}){
  const title=d.state==="unavailable"?"Return evidence unavailable":d.state==="withheld"?"Return credit withheld":
    d.state==="no-match"?"No qualifying return payment":"Documented return destination";
  const hits=d.payments.filter(p=>p.to===d.dest);
  return <section className={box+" p-5 space-y-5 [overflow-wrap:anywhere]"} data-testid="return-panel">
    <p className="text-amber-200 text-sm">{warning}</p>
    <div className="flex flex-wrap justify-between gap-2">
      <h2 className="text-xl font-semibold">{title}</h2>
      <span className="text-sm text-amber-200">Packet · {d.review} / latest observation · {d.observation}</span>
    </div>
    <p className="text-sm">Polygon · raw token units <span className={mono}>{d.asset}</span><br/>
      Ledger through {d.through} · block {d.block}<br/>Information as of {d.asOf}</p>
    <p><strong className="text-2xl text-teal-200">{d.share??"Unknown"}</strong> of selected principal credited to returns</p>
    <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
      {([["Selected principal",d.principal],["Gross to destination",d.gross],["Outside selection",d.overage],
        ["Return credit",d.credited],["Allocated token fees",d.fees],["Other or unresolved",d.remaining],
        ["Service credit",d.assessed?d.service:"Unassessed"]]).map(([key,v])=>
        <div key={key} className="min-w-0 border-t border-slate-700 pt-3">
          <dt className={muted}>{key}</dt><dd className="font-mono">{v??"Unknown"}</dd>
        </div>)}
    </dl>
    {d.dest&&<div className="space-y-2">
      <h3 className="font-semibold">Reviewed destination · {hits.length} of {d.payments.length} payments</h3>
      <p className={mono}>{d.dest}</p>
      {d.citations.map(c=><div className="text-sm" key={c.source}>Published {c.published} · reviewed {c.reviewed}
        <p>Blocks {c.first}–{c.last}</p><p className={muted}>{c.source}</p></div>)}
      <Pages items={hits} unit="payments" render={p=><div className="py-3 border-t border-slate-700 text-sm">
        <a className={mono+" text-teal-200 underline"} target="_blank" rel="noreferrer noopener"
          href={"https://polygonscan.com/tx/"+p.tx}>{p.tx}</a>
        <p>{p.blockTime} · Log {p.log} · event {p.evidence} · allocation {p.confidence}</p>
        <p>Gross {p.raw} · allocated {p.amount}</p>
      </div>}/>
    </div>}
    <p className={muted}>Traced funds leave first. Return credit stays separate from service coverage. Native fees are outside this token selection.
      A documented destination does not establish control, coin provenance or actual recovery.</p>
  </section>;
}

type Continuation=Awaited<ReturnType<typeof continuationSummary>>;
function ContinuationPanel({result}:{result:Continuation}){
  const d=result.data;
  const link=(e:{href:string;tx:string;log:number})=>
    <a className={mono+" text-teal-300 underline underline-offset-4"} title={e.tx}
       href={e.href} rel="noreferrer noopener" target="_blank">{short(e.tx)} · log {e.log} ↗</a>;
  const metric=(name:string,value:bigint)=><div className={box+" p-4"}>
    <dt className={muted}>{name}</dt><dd className={mono+" mt-1 text-sm"}>{String(value)}</dd></div>;
  return <section data-testid="continuation-panel" className="space-y-5 [overflow-wrap:anywhere]">
    <header className={box+" p-5 space-y-2"}>
      <div className="text-amber-200 text-sm">{warning}</div>
      <h2 className="text-xl font-semibold">Token continuation · {d?.status??"held"}</h2>
      {d?<><p>{d.network} · Blocks {d.seed.block}–{d.cutoff} · {d.asOf}</p>
        <p className={mono}>Token · {d.asset}</p>
        <p className="text-sm">Seed · {link(d.seed)} · {d.seedTier} movement</p></>:
        <p className="text-amber-200">{result.reason==="missing"?"Missing evidence":"Conflicting or invalid evidence"}. Amounts unavailable.</p>}
      <details className={muted}><summary className="cursor-pointer">Checkpoint and source report</summary>
        <p className={mono}>Input SHA-256 · {result.checkpoint.packet}</p>
        <p className={mono}>Report SHA-256 · {result.checkpoint.report}</p>
        {d&&<p className={mono}>Cutoff hash · {d.blockHash}</p>}
      </details>
    </header>
    {d&&<>
      <div>
        <h3 className="font-semibold">Selected principal · raw token units</h3>
        <dl className="grid gap-2 mt-3 lg:grid-cols-3">
          {metric("Seed credit",d.seed.raw)}{metric("Allocated through hop 2",d.allocated)}
          {metric("No checked continuation",d.seed.raw-d.allocated)}
        </dl>
        <p className="mt-3 text-sm text-slate-300">Opening balances and terminal share unknown. Traced credits leave first in order.
          Allocations are provisional even for Confirmed payments. Unallocated amounts can include unsupported paths.</p>
      </div>
      <div>
        <h3 className="font-semibold">Observed activity · overlapping totals</h3>
        <dl className="grid gap-2 mt-3 sm:grid-cols-2 lg:grid-cols-3">
          {metric("Gross seed-wallet debits",d.gross)}{metric("Other seed-wallet credits",d.other)}
          {metric("Principal in reviewed branches",d.reviewed)}
          {metric("Direct sends at hop 2 · gross",d.observed)}
          {metric("Seed outside reviewed branches",d.seed.raw-d.reviewed)}
          {metric("Direct hop 2 fees · "+d.native+" wei",d.fees)}
        </dl>
        <p className={muted+" mt-3"}>{d.network==="Ethereum"?"Two history indexes compared for selected wallets.":"One history index. Onward allocations withheld."} Receipts support individual movements. History may be incomplete. Excluded debits are outside direct-send totals.</p>
      </div>
      <h3 className="font-semibold">Credits and later payments · {d.branches.length} branches</h3>
      {d.branches.map(b=><article className={box+" p-5 space-y-3 text-sm"} key={b.wallet}>
        <div className="flex items-start gap-3 flex-wrap justify-between">
          <h4 className={mono}>{b.wallet}</h4>
          <span className={b.state==="checked"?"text-teal-300":"text-amber-200"}>
            {b.state==="reviewed-stop"?"Review stop":b.state==="checked"?"Allocation checked":
              b.state==="single-index"?"Single index":"Unsupported branch"}</span>
        </div>
        <p>Other indexed credits excluded · <span className={mono}>{String(b.other)}</span></p>
        {b.credits.map((c,i)=><div key={c.key} className="border-t border-slate-800 pt-3">
          Credit {i+1} · {link(c)} · {c.tier} movement
          <p className={mono}>Gross {String(c.raw)} · Assigned {String(c.assigned)} · Unextended {String(c.remaining)}</p>
        </div>)}
        {b.payments.map(p=><div key={p.key} className="border-t border-slate-800 pt-3">
          Direct payment · {link(p)} · {p.tier} movement
          <p className={mono}>To {p.recipient}</p>
          <p className={mono}>Gross {String(p.raw)} · Allocated {String(p.used)} · Fee {String(p.fee)} {d.native} wei</p>
          {p.claims.map(c=><p className={muted} key={c.key}>Credit {1+b.credits.findIndex(x=>x.key===c.key)} contributed {String(c.amount)} under FIFO</p>)}
        </div>)}
        {b.excluded.length>0&&<details><summary className="cursor-pointer text-amber-200">Excluded debits · {b.excluded.length}</summary>
          {b.excluded.map(e=><p key={e.key} className={mono}>{link(e)} · {String(e.raw)}</p>)}
        </details>}
      </article>)}
    </>}
  </section>;
}
