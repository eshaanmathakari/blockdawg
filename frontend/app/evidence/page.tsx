"use client";

import Link from "next/link";
import ArenaView from "./ArenaView";
import {maxBytes,verify,type Artifact} from "./dual";
import demo from "./synthetic-demo.json";
import LedgerView from "./LedgerView";
import {ledger, type Ledger} from "./ledger";
import RevisionView from "./RevisionView";
import {maxRevision} from "./revision";
import IncidentView, {SummaryFile} from "./IncidentView";
import {incident, type IncidentReport} from "./incident";
import FirstPass, {validTrace, type Trace} from "./FirstPass";
import { useState, useEffect } from "react";
import Ajv from "ajv";
import { ArrowUpRight, FileJson, Fingerprint, ShieldCheck } from "lucide-react";
import schema from "./report.schema.json";

type Movement = {
  id: string; tx: string; block: number; position: number; location: string;
  asset: string; source: string; target: string; raw: string; relation: string;
  link: string; sources: string[]; blockHash: string;
};
type Report = {
  case: string; mode: string; status: string; scope: { focus: string };
  audit?: { start: number; end: number; lastCompleteBlock: number | null; firstUnverified: number | null;
    blocks: {block: number; transactions: number; receipts: number; logs: number; tokenTransfers: number; candidates: number}[];
    openingWei: string | null; closingWei: string | null; calls: number; maxCalls: number;
    attribution: { verifiedSendBounds: {lowerWei: string; upperWei: string}; reconciled: boolean } };
  history?: {start: number; afterPosition: number; end: number; lastCompleteBlock: number | null;
    candidates: number; verifiedTransactions: number;
    uncheckedCreditTransactions: number; uncheckedSendTransactions: number; token: string | null; tokenSentRaw: string;
    tokenCreditsRaw: string; indexThrough: Record<string, number | null>};
  ledger: Movement[]; excluded: Movement[]; issues: string[]; boundaries: string[];
  totals: Record<string, string>; pagination: string; captureSha256: string;
  cutoff: { block: number; position: number | null } | null;
  fees: { tx: string; payer: string; wei: string; outerWei: string }[];
  sources: Record<string, unknown>; rejected: { tx: string; reason: string }[];
};

const validate = new Ajv().compile(schema);
const short = (s: string) => s.slice(0, 8) + "…" + s.slice(-6);
function eth(raw: string) {
  const n = raw.padStart(19, "0");
  const fraction = n.slice(-18).replace(/0+$/, "");
  return n.slice(0, -18).replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (fraction ? "." + fraction : "");
}

function Rows({ rows }: { rows: Movement[] }) {
  return <div className="divide-y divide-slate-800">
    {rows.map(m => <article key={m.id} className="py-5">
      <div className="flex flex-wrap justify-between gap-3 items-baseline">
        <p className="font-mono text-xs text-slate-400">
          {m.block} / {m.position} · {m.location}
        </p>
        <a className="inline-flex items-center gap-1 text-sky-300 text-sm underline underline-offset-4"
          href={m.link} target="_blank" rel="noreferrer">Transaction {short(m.tx)} <ArrowUpRight size={14}/></a>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2">
        <span className="font-mono">{short(m.source)} → {short(m.target)}</span>
        <strong>{m.asset === "ETH" ? eth(m.raw) + " ETH" : m.raw + " token units"}</strong>
        <span className="text-xs uppercase tracking-wider text-teal-300">{m.relation}</span>
      </div>
      <details className="mt-2 text-sm text-slate-400">
        <summary className="cursor-pointer w-fit">Raw amounts and evidence</summary>
        <dl className="font-mono mt-3 space-y-1 text-xs leading-5">
          {Object.entries({ ID: m.id, From: m.source, To: m.target, Asset: m.asset, Raw: m.raw,
            Block: m.blockHash, Sources: m.sources.join(", ") }).map(([name, value]) =>
            <div className="sm:flex" key={name}><dt className="sm:w-20 shrink-0">{name}</dt>
              <dd className="text-slate-200">{value}</dd></div>)}
        </dl>
      </details>
    </article>)}
  </div>;
}

export default function Evidence() {
  const [summary,setSummary]=useState<{bytes:ArrayBuffer;isReturn:boolean;continuation?:boolean}|null>(null);
  const [checks,setChecks]=useState<Ledger|null>(null);
  const [pair,setPair]=useState<{bytes:ArrayBuffer; demo:boolean}|null>(null);
  const [joint,setJoint]=useState<IncidentReport|null>(null);
  const [assets,setAssets] = useState<Trace[]>([]);
  const [trace,setTrace] = useState<Trace|null>(null);
  const [data, setData] = useState<Report | null>(null);
  const [artifact,setArtifact]=useState<Artifact|null>(null);
  const [error, setError] = useState("");
  useEffect(()=>{
    if(new URLSearchParams(location.search).get("demo")!=="1")return;
    let active=true;
    verify(demo).then(v=>{if(active && location.search)setArtifact(v)}).catch(()=>{if(active && location.search)setError("Demo verification failed.")});
    return ()=>{active=false};
  },[]);
  const [loading, setLoading] = useState(false);

  async function open(file: File) {
    setSummary(null);
    setChecks(null);
    setPair(null);
    setJoint(null);
    setData(null);
    setTrace(null);
    setAssets([]);
    setError("");
    setArtifact(null);
    if(location.search)history.replaceState(null,"",location.pathname);
    setLoading(true);
    let worker:Worker|undefined;
    try {
      if(file.size>maxBytes){setError("File exceeds the 96 MB limit.");return}
      const result=await new Promise<{error?:string;artifact?:Artifact;bytes:ArrayBuffer;input:Record<string,unknown>}>((resolve,reject)=>{
        worker=new Worker(new URL("./verify.worker.ts",import.meta.url));
        worker.onmessage=event=>resolve(event.data);
        worker.onerror=()=>reject(Error());
        worker.onmessageerror=()=>reject(Error());
        worker.postMessage(file);
      });
      if(result.error){setError(result.error);return}
      if(result.artifact){setArtifact(result.artifact);return}
      const {input,bytes}=result;
      if(input?.version==="continuation-summary/1"){setSummary({bytes,isReturn:false,continuation:true});return;}
      if(input?.version==="trace-summary/1" || input?.version==="return-summary/1"){setSummary({bytes,isReturn:input.version==="return-summary/1"});return;}
      if(input?.version==="ethereum-ledger/1"){
        setChecks(ledger(input));
        return;
      }
      if(input?.version==="revision-view/1" || input?.version==="synthetic-revision/1"){
        if(bytes.byteLength>maxRevision)throw Error();
        setPair({bytes,demo:input.version==="synthetic-revision/1"});
        return;
      }
      if(input?.version==="incident-credits/1"){
        setJoint(incident(input));
        return;
      }
      if (input?.version==="first-pass-multi-1") {
        const traces=input.traces as Trace[];
        if(!Array.isArray(traces)||traces.length<2||
          traces.some(t=>!validTrace(t)||t.chainId!==input.chainId||t.cutoff!==input.cutoff||
            t.seed.to!==input.recipient||t.seed.block!==input.block||
            t.callAccounting.total!==(input.callAccounting as {total:number}).total)||
          new Set(traces.map(t=>t.seed.asset.toLowerCase())).size!==traces.length) throw Error();
        setAssets(traces);
        setTrace(traces[0]);
        return;
      }
      if (input?.version==="first-pass-1") {
        const single=input as Trace;
        if(!validTrace(single)) throw Error();
        setTrace(single);
        return;
      }
      const r = input as Report;
      if (!validate(r)) throw Error();
      const ids = new Set<string>();
      for (const m of [...r.ledger, ...r.excluded]) {
        if (ids.has(m.id) || m.id !== "1:" + m.tx + ":" + m.location ||
          m.link !== "https://etherscan.io/tx/" + m.tx ||
          m.sources.some(k => !Object.hasOwn(r.sources, k))) throw Error();
        ids.add(m.id);
      }
      setData(r);
    } catch {
      setError("Unable to read this local evidence JSON. Check the format and file limits.");
    } finally {
      worker?.terminate();
      setLoading(false);
    }
  }

  return <main className="min-h-screen bg-slate-950 text-slate-100 px-5 py-8 sm:p-12 [overflow-wrap:anywhere]">
    <div className="mx-auto max-w-6xl">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="flex items-center gap-2 font-bold text-lg">
          <Link prefetch={false} href="/" className="flex items-center gap-2"><Fingerprint className="text-teal-300"/> BlockDawg</Link>
          <span className="ml-2 border-l border-slate-700 pl-4 font-normal text-slate-400">Evidence</span>
        </div>
        <span className="flex items-center gap-2 text-sm text-slate-300"><ShieldCheck size={16}/> Private · Local file</span>
      </header>
      <section className="py-8 flex flex-wrap items-center justify-between gap-5">
        <div>
          <p className="text-xs font-medium tracking-widest text-teal-300 uppercase">{pair ? "Pinned historical review" : joint ? "Multi-credit report" : trace ? "Historical trace · First pass" : "Private evidence · EVM"}</p>
          <h1 className="text-3xl font-semibold mt-2">{artifact ? (artifact.kind==="dual"?"FIFO vs Haircut":artifact.kind==="arena"?"Arena scorecard":"Incident scorecard") : summary ? "Historical trace summary" : checks ? "Historical ledger checks" : pair ? "Compare observations" : joint ? "Incident · "+joint.credits.length+" credits" : trace ? "Fund flow · "+trace.summary.hops+" hops" : data?.case ?? "Review a fund-flow report"}</h1>
          <p className="mt-2 text-sm text-slate-400">Local JSON only · No upload · Offline SHA-256 checks for Arena files.</p>
        </div>
        <label className="flex gap-2 items-center py-3 px-4 rounded-lg font-semibold bg-teal-300 text-slate-950 cursor-pointer focus-within:ring-2 ring-white">
          <FileJson size={18}/> {loading ? "Verifying…" : data || trace || joint || pair || checks || summary || artifact ? "Change report" : "Open report"}
          <input type="file" accept=".json" className="sr-only" disabled={loading}
            onChange={e => { const file = e.target.files?.[0]; e.target.value = ""; if (file) void open(file); }}/>
        </label>
      </section>
      {error && <p role="alert" className="text-amber-300 mb-4">{error}</p>}
      {loading && <p role="status">Checking the file locally…</p>}
      {artifact && <ArenaView data={artifact}/>}
      {!loading && !artifact && !data && !joint && !checks && !summary && !pair && !trace &&
        <section className="bg-slate-900 border border-slate-700 p-6 rounded-xl text-slate-300 space-y-3">
          <h2 className="text-white font-semibold text-lg">Open a dual trace or scorecard</h2>
          <p>Choose a dual-trace-report/1, real-hack-scorecard/1 or arena-scorecard/1 JSON up to 96 MB. Use up to 100,000 edges per method.</p>
          <p>Earlier reports, summaries, incident packets and ledger checks use their existing checks and 40 MB limit. Revision exports are limited to 8 MB.</p>
          <a href="/evidence?demo=1" className="inline-block text-teal-300 underline">Explore the synthetic demo →</a>
        </section>}
      {summary && <SummaryFile {...summary}/>}
      {checks && <LedgerView review={checks}/>}
      {pair && <RevisionView {...pair}/>}
      {joint && <IncidentView report={joint}/>}
      {assets.length>0 && trace && <section className="mb-6 space-y-3">
        <h2 className="font-semibold">Selected assets · {assets.length}</h2>
        <p className="text-sm text-slate-300">Each percentage uses one original credit. All assets share a single request count.</p>
        <div className="grid gap-3 md:grid-cols-2">
          {assets.map(item=><button type="button" key={item.seed.asset}
            className="min-w-0 text-left rounded-lg border border-slate-700 p-4 text-sm hover:border-teal-400 aria-pressed:border-teal-300 aria-pressed:bg-slate-900"
            aria-pressed={item===trace} onClick={()=>setTrace(item)}>
            <span className="block font-mono break-all text-xs">{item.seed.asset}</span>
            <span className="mt-2 block text-slate-200">{item.seed.raw} raw units</span>
            <span className="block mt-1 text-teal-300">{item.summary.labelledShare} to labelled terminals</span>
          </button>)}
        </div>
        <p data-testid="seed-location" className="text-slate-300 text-sm">Seed {trace.seed.location} · {trace.seed.confidence} · {trace.seed.to}</p>
      </section>}
      {trace && <FirstPass key={trace.seed.asset} t={trace}/>}
      {data && <>
        <section className="border-y border-slate-800 py-5 space-y-3 text-sm">
          <div className="flex gap-4 items-center flex-wrap">
            <strong className={data.status === "held" ? "text-amber-300" : "text-teal-300"}>{data.status}</strong>
            <span>{data.mode === "saved-bybit" ? "Saved regression" : data.history ? "One-hop history" : data.audit ? "Canonical blocks" : "Public RPC capture"}</span>
            <span>{data.history || data.audit ? "Requested cutoff" : "Inclusive cutoff"} {data.cutoff ? data.cutoff.block + " / " + (data.cutoff.position ?? "block end") : "unknown"}</span>
          </div>
          <p className="font-mono text-slate-300">Account {data.scope.focus}</p>
          {data.issues.filter(x => !data.history || !x.endsWith(" missing page") ||
            !data.issues.some(y => y !== x && y.startsWith(x.split(" ")[0] + " "))).map(x => <p className="text-amber-300" key={x}>{x}</p>)}
          {data.audit && <div className="rounded-lg border border-slate-700 p-4 space-y-3">
            <div className="flex flex-wrap justify-between gap-2 text-slate-300">
              <strong>Last complete scoped block · {data.audit.lastCompleteBlock ?? "Unknown"}</strong>
              <span>{data.audit.calls} of {data.audit.maxCalls} public reads</span>
            </div>
            {data.audit.firstUnverified !== null && <p className="text-amber-300">First unverified block · {data.audit.firstUnverified}</p>}
            <p>Possible contribution of the earlier ETH seed to verified sends</p>
            <p className="text-2xl font-mono text-teal-300">
              {eth(data.audit.attribution.verifiedSendBounds.lowerWei)} to {eth(data.audit.attribution.verifiedSendBounds.upperWei)} ETH
            </p>
            <p className="text-amber-300">No positive amount is established. Internal flows and intervening history are unverified.</p>
            <details><summary className="cursor-pointer">Block checks and balances</summary>
              <p className="pt-2">Opening · {data.audit.openingWei ? eth(data.audit.openingWei) + " ETH" : "Unknown"}</p>
              <p>Closing · {data.audit.closingWei ? eth(data.audit.closingWei) + " ETH" : "Unknown"}</p>
              <p>Balance arithmetic · {data.audit.attribution.reconciled ? "Reconciled" : "Unresolved"}</p>
              {data.audit.blocks.map(x => <p key={x.block} className="pt-2 text-slate-300">{x.block} · {x.transactions} transactions · {x.receipts} receipts · {x.logs} logs · {x.tokenTransfers} selected token events · {x.candidates} account matches</p>)}
            </details>
          </div>}
          {data.history && <div className="rounded-lg border border-slate-700 p-4 space-y-2">
            <strong>Last complete block · {data.history.lastCompleteBlock ?? "Unknown"}</strong>
            <p>After {data.history.start} / {data.history.afterPosition} · {data.history.verifiedTransactions} of {data.history.candidates} candidate transactions verified</p>
            {data.rejected.length > 0 && <p className="text-amber-300">Unchecked transactions · Possible credits {data.history.uncheckedCreditTransactions} · Possible sends {data.history.uncheckedSendTransactions}</p>}
            <p>Only checked movements and fees are counted. Zero means none verified in this subset.</p>
            {data.history.token && <p className="font-mono text-xs">Token {data.history.token} · {data.history.tokenSentRaw} raw sent · {data.history.tokenCreditsRaw} raw credited</p>}
            <details><summary className="cursor-pointer">Index coverage and withheld transactions</summary>
              {Object.entries(data.history.indexThrough).map(([k, v]) => <p key={k}>{k} · {v ?? "Unknown"}</p>)}
              {data.rejected.map(x => <p key={x.tx} className="font-mono text-xs">{x.tx} · {x.reason}</p>)}
            </details>
          </div>}
          <p>{data.boundaries[0]}</p><p>{data.boundaries[1]}</p>
        </section>
        <section className={data.history || data.audit ? "grid md:grid-cols-3 gap-3 my-6" : "grid sm:grid-cols-2 gap-3 my-6"}>
          {Object.entries(data.history || data.audit ?
            { sendsWei: "Verified sends", feeWei: "Verified fees", otherCreditsWei: "Verified other credits" } :
            { seedWei: "Seed credits", sendsWei: "Observed sends", otherCreditsWei: "Other credits", feeWei: "Fees paid" }).map(([k, label]) =>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4" key={k}>
              <p className="text-slate-400 text-sm">{label} · ETH</p>
              <div className="mt-2 text-xl font-mono">{data.ledger.length || data.fees.length ? eth(data.totals[k]) : "Unknown"}</div>
            </div>)}
        </section>
        <h2 className="font-semibold text-xl">Included movements · {data.ledger.length}</h2>
        <p className="text-sm text-slate-400 mt-1">{data.history || data.audit ? "These sends show account activity. The source of the funds remains unknown." : "Totals reflect this account only. Context movements may show the same funds twice."}</p>
        <Rows rows={data.ledger}/>
        {data.excluded.length > 0 && <section className="border-t border-slate-700 pt-5">
          <h2 className="text-amber-300 font-semibold">Outside cutoff · excluded from totals</h2>
          <Rows rows={data.excluded}/>
        </section>}
        <section className="border-t border-slate-800 py-5 text-sm text-slate-300 space-y-2">
          <h2 className="text-base font-semibold text-white">Scope and source records</h2>
          <p>{data.pagination}</p>
          {data.boundaries.slice(2).map(x => <p key={x}>{x}</p>)}
          <p className="font-mono text-xs">Capture SHA-256 {data.captureSha256}</p>
          <details><summary className="cursor-pointer">Transaction fees and sources</summary>
            <pre className="text-xs whitespace-pre-wrap mt-3">{JSON.stringify({fees:data.fees, sources:data.sources}, null, 2)}</pre>
          </details>
        </section>
      </>}
    </div>
  </main>;
}
