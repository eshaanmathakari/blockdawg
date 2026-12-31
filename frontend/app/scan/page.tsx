"use client";
import Link from "next/link";
import { useEffect, useState, Suspense } from "react";
import { ArrowRight, Download, FileSearch, ShieldAlert } from "lucide-react";
import { useSearchParams } from "next/navigation";

function TraceContext() {
  const params = useSearchParams();
  const target = params.get("address") || "";
  const network = params.get("chain") || "";
  if (!/^0x[0-9a-f]{40}$/i.test(target) || !["1","42161","8453","137","56"].includes(network)) return null;
  return <aside className="mt-5 break-all rounded-xl border border-cyan-900 p-4 text-sm">
    <p>Trace selection · Chain {network}</p>
    <p className="my-2 font-mono text-xs">{target}</p>
    <p className="mb-2 text-slate-400">The offline reports below use separate demo addresses.</p>
    <Link className="text-cyan-300" href={`/trace?address=${target}&chain=${network}`}>Return to trace inputs →</Link>
  </aside>;
}
const api = "/api/v2/observatory/scan";
type Preset = { id: string; title: string };
type Report = {
  target?: { chain_id?: number; address?: string };
  mode?: string;
  provenance?: unknown;
  provenance_class?: string;
  findings?: unknown[];
  coverage_gaps?: unknown[];
  [key: string]: unknown;
};
export default function ScanStudio() {
  const [presets, setPresets] = useState<Preset[]>([]),
    [selected, setSelected] = useState(""),
    [jobs, setJobs] = useState<{ job_id: string; status: string }[]>([]),
    [report, setReport] = useState<Report | null>(null),
    [reportId, setReportId] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const refresh = () =>
    fetch(`${api}/jobs`)
      .then((r) => r.json())
      .then((x) => setJobs(x.jobs || []))
      .catch(() => {});
  useEffect(() => {
    fetch(`${api}/presets`)
      .then((r) => r.json())
      .then((x) => {
        const p = x.presets || [];
        setPresets(p);
        setSelected(p[0]?.id || "");
      })
      .catch(() => setError("Scan presets are unavailable."));
    refresh();
  }, []);
  async function start() {
    setBusy(true);
    setError("");
    try {
      const r = await fetch(`${api}/jobs`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ mode: "preset", preset_id: selected }),
      });
      const x = await r.json();
      if (!r.ok) throw Error(x.detail || "Could not create report");
      const id = x.job_id;
      setReportId(id);
      for (let i = 0; i < 24; i++) {
        const q = await fetch(`${api}/jobs/${id}`);
        const data = await q.json();
        if (q.ok && data.status === "completed") {
          setReport(data.report);
          break;
        }
        await new Promise((res) => setTimeout(res, 1000));
      }
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  const address = report?.target?.address,
    chain = report?.target?.chain_id;
  return (
    <main className="min-h-screen bg-[#070b12] text-slate-100">
      <header className="border-b border-slate-800 bg-[#080d15]">
        <div className="mx-auto flex max-w-6xl justify-between px-5 py-4">
          <Link href="/" className="text-sm text-slate-400">
            ← Observatory
          </Link>
          <Link href="/trace" className="text-xs text-cyan-300">
            Trace Studio <ArrowRight size={13} className="inline" />
          </Link>
        </div>
      </header>
      <section className="mx-auto max-w-6xl px-5 py-10">
        <div className="flex items-center gap-2 text-xs uppercase tracking-[.2em] text-cyan-300">
          <FileSearch size={15} /> Evidence review
        </div>
        <h1 className="mt-3 text-4xl font-semibold">Scan reports</h1>
        <p className="mt-3 max-w-2xl text-sm leading-6 text-slate-400">
          Create a local evidence report from a review preset. Reports describe
          coverage and provenance. Each report lists unavailable checks.
        </p>
        <Suspense fallback={null}><TraceContext /></Suspense>
        <div className="mt-8 grid gap-5 lg:grid-cols-[.8fr_1.2fr]">
          <section className="rounded-2xl border border-slate-800 bg-[#0b111b] p-5">
            <h2 className="font-medium">Choose a review preset</h2>
            <div className="mt-4 space-y-2">
              {presets.map((p) => (
                <button
                  key={p.id}
                  onClick={() => setSelected(p.id)}
                  className={`w-full rounded-xl border p-3 text-left text-sm ${selected === p.id ? "border-cyan-400/60 bg-cyan-400/10" : "border-slate-800"}`}
                >
                  {p.title}
                </button>
              ))}
            </div>
            {!presets.length && (
              <p className="mt-3 text-xs text-slate-500">
                Loading available presets…
              </p>
            )}
            <button
              disabled={!selected || busy}
              onClick={() => void start()}
              className="mt-5 w-full rounded-xl bg-cyan-300 px-4 py-3 text-sm font-semibold text-[#071019] disabled:opacity-50"
            >
              {busy ? "Preparing report…" : "Build evidence report"}
            </button>
            {error && (
              <p role="alert" className="mt-3 text-xs text-rose-300">
                {error}
              </p>
            )}
          </section>
          <section className="rounded-2xl border border-slate-800 bg-[#0b111b] p-5">
            <div className="flex items-start gap-3">
              <ShieldAlert className="mt-1 text-amber-300" />
              <div>
                <h2 className="font-medium">Evidence boundary</h2>
                <p className="mt-2 text-xs leading-5 text-slate-400">
                  Synthetic scenario provenance is labeled. Findings are not
                  inferred; gaps indicate checks unavailable in this report.
                </p>
              </div>
            </div>
            {report && (
              <div className="mt-5 rounded-xl border border-slate-700 bg-[#080d15] p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="text-xs uppercase tracking-widest text-slate-500">
                      Latest report
                    </p>
                    <p className="mt-1 font-mono text-xs">
                      {String(report.mode || "review")} ·{" "}
                      {String(report.provenance_class || "provenance recorded")}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {["json", "sarif", "md", "html"].map((f) => (
                      <a
                        key={f}
                        href={`${api}/jobs/${reportId}/export?format=${f}`}
                        className="flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-[10px] uppercase text-cyan-200"
                      >
                        <Download size={11} />
                        {f}
                      </a>
                    ))}
                  </div>
                </div>
                <p className="mt-4 text-sm">
                  {Array.isArray(report.findings) ? report.findings.length : 0}{" "}
                  findings ·{" "}
                  {Array.isArray(report.coverage_gaps)
                    ? report.coverage_gaps.length
                    : 0}{" "}
                  coverage gaps
                </p>
                {address && (
                  <Link
                    className="mt-3 inline-block text-xs text-cyan-300"
                    href={`/trace?address=${encodeURIComponent(address)}&chain=${chain || ""}`}
                  >
                    Open related trace inputs →
                  </Link>
                )}
              </div>
            )}
            <div className="mt-5 border-t border-slate-800 pt-4">
              <h3 className="text-xs uppercase tracking-widest text-slate-500">
                Recent reports
              </h3>
              {jobs.map((j) => (
                <Link
                  key={j.job_id}
                  href={`/scan/${j.job_id}`}
                  className="flex w-full justify-between py-2 text-xs text-cyan-200"
                >
                  <span>{j.job_id.slice(0, 12)}</span>
                  <span className="text-slate-500">{j.status}</span>
                </Link>
              ))}
            </div>
          </section>
        </div>
      </section>
    </main>
  );
}
