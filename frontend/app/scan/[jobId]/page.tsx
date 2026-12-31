"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
const api = "/api/v2/observatory/scan";
export default function ScanReport({
  params,
}: {
  params: Promise<{ jobId: string }>;
}) {
  type ScanData = {
    status?: string;
    report?: {
      provenance_class?: string;
      findings?: unknown[];
      coverage_gaps?: unknown[];
      target?: { address?: string; chain_id?: number };
      [key: string]: unknown;
    };
    detail?: string;
  };
  const [id, setId] = useState(""),
    [data, setData] = useState<ScanData | null>(null),
    [error, setError] = useState("");
  useEffect(() => {
    void params.then((p) => setId(p.jobId));
  }, [params]);
  useEffect(() => {
    if (!id) return;
    fetch(`${api}/jobs/${id}`)
      .then(async (r) => {
        const x = await r.json();
        if (!r.ok) throw Error(x.detail || "Report unavailable");
        setData(x);
      })
      .catch((e) => setError(String(e)));
  }, [id]);
  const report = data?.report;
  return (
    <main className="min-h-screen bg-[#070b12] text-slate-100">
      <header className="border-b border-slate-800 px-5 py-4">
        <div className="mx-auto flex max-w-5xl justify-between">
          <Link href="/scan" className="text-sm text-slate-400">
            ← Scan reports
          </Link>
          <Link href="/trace" className="text-xs text-cyan-300">
            Trace Studio
          </Link>
        </div>
      </header>
      <section className="mx-auto max-w-5xl px-5 py-10">
        <p className="text-xs uppercase tracking-widest text-cyan-300">
          Evidence report
        </p>
        <h1 className="mt-2 text-3xl font-semibold">{id || "Loading…"}</h1>
        {error && (
          <p role="alert" className="mt-5 text-rose-300">
            {error}
          </p>
        )}
        {report && (
          <>
            <p className="mt-3 text-sm text-slate-400">
              {data.status} · {report.provenance_class || "provenance recorded"}{" "}
              · {report.findings?.length || 0} findings
            </p>
            <div className="mt-5 flex flex-wrap gap-2">
              {["json", "sarif", "md", "html"].map((f) => (
                <a
                  className="rounded border border-slate-700 px-3 py-2 text-xs text-cyan-200"
                  href={`${api}/jobs/${id}/export?format=${f}`}
                  key={f}
                >
                  Export {f.toUpperCase()}
                </a>
              ))}
            </div>
            {report.target?.address && (
              <Link
                className="mt-5 block text-sm text-cyan-300"
                href={`/trace?address=${encodeURIComponent(report.target.address)}&chain=${report.target.chain_id || ""}`}
              >
                Trace target inputs →
              </Link>
            )}
            <section className="mt-7 rounded-xl border border-slate-800 bg-[#0b111b] p-5">
              <h2 className="font-medium">Coverage gaps</h2>
              {report.coverage_gaps?.length ? (
                <ul className="mt-3 list-disc space-y-2 pl-5 text-sm text-amber-200">
                  {report.coverage_gaps.map((g: unknown, i: number) => (
                    <li key={i}>
                      {typeof g === "string" ? g : JSON.stringify(g)}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 text-sm text-slate-500">
                  No gaps reported in this response.
                </p>
              )}
            </section>
            <pre className="mt-5 overflow-auto rounded-xl border border-slate-800 bg-[#0b111b] p-4 text-xs text-slate-300">
              {JSON.stringify(report, null, 2)}
            </pre>
          </>
        )}
      </section>
    </main>
  );
}
