"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ArrowRight, Activity, ShieldCheck } from "lucide-react";
const base = "/api/v2/observatory/trace";
type Preset = { preset_id: string; title: string; description: string };
export default function TraceHome() {
  const [presets, setPresets] = useState<Preset[]>([]),
    [mode, setMode] = useState<"preset" | "live">("preset"),
    [preset, setPreset] = useState("bridge"),
    [chain, setChain] = useState("1"),
    [asset, setAsset] = useState(""),
    [hash, setHash] = useState(""),
    [through, setThrough] = useState(""),
    [jobs, setJobs] = useState<
      Array<{
        job_id: string;
        status: string;
        request: { mode: string; preset_id?: string; chain_id: number };
      }>
    >([]),
    [hops, setHops] = useState("8"),
    [budget, setBudget] = useState("100"),
    [loading, setLoading] = useState(false),
    [error, setError] = useState("");
  const [scorecard, setScorecard] = useState<Record<string, unknown> | null>(
    null,
  );
  useEffect(() => {
    const q = new URLSearchParams(location.search);
    if (q.get("address")) {
      setMode("live");
      setHash(q.get("address") || "");
    }
    if (q.get("chain")) setChain(q.get("chain") || "1");
  }, []);
  useEffect(() => {
    fetch(base + "/jobs")
      .then((r) => (r.ok ? r.json() : null))
      .then((x) => setJobs(x?.jobs?.slice(0, 5) || []))
      .catch(() => setJobs([]));
    fetch(base + "/field-scorecard")
      .then((r) => (r.ok ? r.json() : null))
      .then((x) => setScorecard(x))
      .catch(() => {});
    fetch(`${base}/presets`)
      .then((r) => r.json())
      .then((x) => setPresets(x.presets || []))
      .catch(() =>
        setPresets([
          {
            preset_id: "bridge",
            title: "Cross-chain bridge",
            description: "Trace a bridge hop into a CEX deposit",
          },
          {
            preset_id: "divergence",
            title: "Accounting divergence",
            description: "Compare FIFO and proportional haircut paths",
          },
          {
            preset_id: "loop",
            title: "Loopback route",
            description: "Follow a round trip and peel chain",
          },
        ]),
      );
  }, []);
  async function start(choice?: string) {
    setLoading(true);
    setError("");
    try {
      const payload: Record<string, unknown> = {
        mode,
        chain_id: Number(chain),
        asset: mode === "live" ? asset.trim() || undefined : undefined,
        max_hops: Number(hops),
        max_budget: Number(budget),
      };
      if (mode === "preset") payload.preset_id = choice || preset;
      else {
        const seed = hash.trim();
        if (/^0x[0-9a-f]{64}$/i.test(seed)) payload.tx_hash = seed;
        else if (/^0x[0-9a-f]{40}$/i.test(seed)) payload.address = seed;
        else
          throw Error(
            "Enter a 32-byte transaction hash or 20-byte wallet address.",
          );
        if (through) payload.through_block = Number(through);
      }
      const r = await fetch(`${base}/jobs`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const j = await r.json();
      if (!r.ok) throw Error(j.detail || "Could not start investigation");
      location.href = `/trace/${j.job_id}`;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }
  return (
    <main className="min-h-screen bg-[#070b12] text-slate-100">
      <header className="border-b border-slate-800/80 bg-[#080d15]">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-4">
          <Link href="/" className="text-sm text-slate-400 hover:text-white">
            ← Observatory
          </Link>
          <div className="flex items-center gap-2 text-xs text-emerald-300">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            LOCAL INVESTIGATION WORKSPACE
          </div>
        </div>
      </header>
      <section className="mx-auto max-w-7xl px-5 pb-16 pt-10">
        <div className="mb-8 max-w-3xl">
          <div className="mb-4 flex items-center gap-2 text-xs font-semibold uppercase tracking-[.22em] text-cyan-300">
            <Activity size={14} /> Trace Studio{" "}
            <span className="rounded border border-slate-700 px-2 py-1 text-[10px] tracking-normal text-slate-400">
              BlockDawg v0.6
            </span>
          </div>
          <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">
            Follow the funds.
            <br />
            <span className="text-slate-500">Keep the evidence exact.</span>
          </h1>
          <p className="mt-4 max-w-2xl text-sm leading-6 text-slate-400">
            Build a reproducible flow graph across chains, inspect accounting
            paths, and preserve a pinned evidence packet for review.
          </p>
        </div>
        <div className="grid gap-5 lg:grid-cols-[1.2fr_.8fr]">
          <section className="rounded-2xl border border-slate-800 bg-[#0b111b] p-5 sm:p-7">
            <div className="mb-6 flex items-center justify-between">
              <div>
                <p className="text-xs uppercase tracking-widest text-slate-500">
                  New investigation
                </p>
                <h2 className="mt-1 text-xl font-semibold">Configure trace</h2>
              </div>
              <ShieldCheck className="text-cyan-300" />
            </div>
            <div className="mb-5 grid grid-cols-2 rounded-xl border border-slate-800 bg-[#080d15] p-1">
              <button
                onClick={() => setMode("preset")}
                className={`rounded-lg py-2 text-sm ${mode === "preset" ? "bg-cyan-400/15 text-cyan-200" : "text-slate-500"}`}
              >
                Scenario
              </button>
              <button
                onClick={() => setMode("live")}
                className={`rounded-lg py-2 text-sm ${mode === "live" ? "bg-cyan-400/15 text-cyan-200" : "text-slate-500"}`}
              >
                Wallet / tx hash
              </button>
            </div>
            {mode === "preset" ? (
              <div className="grid gap-2 sm:grid-cols-3">
                {(presets.length
                  ? presets
                  : [
                      {
                        preset_id: "bridge",
                        title: "Bridge route",
                        description: "Cross-chain flow",
                      },
                      {
                        preset_id: "divergence",
                        title: "Divergence",
                        description: "FIFO vs Haircut",
                      },
                      {
                        preset_id: "loop",
                        title: "Loopback",
                        description: "Round-trip path",
                      },
                    ]
                ).map((p) => (
                  <button
                    key={p.preset_id}
                    disabled={loading}
                    onClick={() => {
                      setPreset(p.preset_id);
                      void start(p.preset_id);
                    }}
                    className={`rounded-xl border p-3 text-left ${preset === p.preset_id ? "border-cyan-400/60 bg-cyan-400/[.07]" : "border-slate-800 bg-[#080d15] hover:border-slate-600"}`}
                  >
                    <b className="block text-sm">{p.title}</b>
                    <span className="mt-1 block text-xs leading-5 text-slate-500">
                      {p.description}
                    </span>
                  </button>
                ))}
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="text-xs text-slate-500 sm:col-span-2">
                  Transaction hash or wallet address
                  <input
                    value={hash}
                    onChange={(e) => setHash(e.target.value)}
                    placeholder="0x…"
                    className="dag-input mt-1"
                  />
                </label>
                <label className="text-xs text-slate-500 sm:col-span-2">
                  Through block (optional)
                  <input
                    type="number"
                    min="1"
                    value={through}
                    onChange={(e) => setThrough(e.target.value)}
                    placeholder="Latest available block"
                    className="dag-input mt-1"
                  />
                </label>
                <p className="text-[11px] text-slate-600 sm:col-span-2">
                  Wallet mode traces the first observed inbound credit. Coverage
                  depends on the indexer. Use a transaction hash to select a
                  specific credit.
                </p>
              </div>
            )}
            <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
              <label className="text-xs text-slate-500">
                Start chain
                <select
                  value={chain}
                  onChange={(e) => setChain(e.target.value)}
                  className="dag-input mt-1"
                >
                  <option value="1">Ethereum</option>
                  <option value="42161">Arbitrum</option>
                  <option value="8453">Base</option>
                  <option value="137">Polygon</option>
                  <option value="56">BNB Chain</option>
                </select>
              </label>
              <label className="text-xs text-slate-500">
                Asset
                <input
                  value={asset}
                  onChange={(e) => setAsset(e.target.value)}
                  placeholder="Native or ERC-20 address"
                  className="dag-input mt-1"
                />
              </label>
              <label className="text-xs text-slate-500">
                Hop limit
                <input
                  type="number"
                  min="1"
                  max="12"
                  value={hops}
                  onChange={(e) => setHops(e.target.value)}
                  className="dag-input mt-1"
                />
              </label>
              <label className="text-xs text-slate-500">
                Request budget
                <input
                  type="number"
                  min="1"
                  max="500"
                  value={budget}
                  onChange={(e) => setBudget(e.target.value)}
                  className="dag-input mt-1"
                />
              </label>
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              {[25, 100, 250, 500].map((n) => (
                <button
                  key={n}
                  onClick={() => setBudget(String(n))}
                  className={`rounded-md border px-2 py-1 text-[10px] ${Number(budget) === n ? "border-cyan-500/50 text-cyan-200" : "border-slate-800 text-slate-500"}`}
                >
                  {n} calls
                </button>
              ))}
            </div>
            {error && (
              <p role="alert" className="mt-4 text-xs text-rose-300">
                {error}
              </p>
            )}
            <button
              disabled={loading}
              onClick={() => void start()}
              className="mt-6 flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-300 px-4 py-3 text-sm font-semibold text-[#071019] hover:bg-cyan-200 disabled:opacity-50"
            >
              {loading ? "Starting trace…" : "Launch investigation"}
              <ArrowRight size={16} />
            </button>
            <p className="mt-3 text-center text-[10px] text-slate-600">
              Exact base units · deterministic replay · no guilt inference
            </p>
          </section>
          <aside className="space-y-4">
            {scorecard && (
              <section className="rounded-2xl border border-slate-800 bg-[#0b111b] p-5">
                <p className="text-xs uppercase tracking-widest text-slate-500">
                  Field replay scorecard
                </p>
                <p className="mt-2 text-sm font-medium">
                  {String(scorecard.provenance_class || "Provenance recorded")}
                </p>
                <p className="mt-2 text-xs text-slate-400">
                  {Array.isArray(scorecard.cases) ? scorecard.cases.length : 0}{" "}
                  cases · synthetic transfer histories
                </p>
                <details className="my-3 text-xs text-slate-300">
                  <summary className="cursor-pointer text-cyan-300">Inspect replay results</summary>
                  {Array.isArray(scorecard.cases) && scorecard.cases.map((row) => (
                    <div key={row.id} className="mt-3 border-t border-slate-800 pt-2">
                      <p>{row.title}</p>
                      <p className="mt-1 text-slate-400">FIFO {row.fifo_conserved ? "✓" : "failed"} · Haircut {row.haircut_conserved ? "✓" : "failed"} · Replay {row.reproducible ? "✓" : "failed"}</p>
                    </div>
                  ))}
                </details>
                <a
                  className="mt-3 inline-block text-[11px] text-cyan-300"
                  href="/api/v2/observatory/trace/field-scorecard"
                >
                  View scorecard JSON →
                </a>
              </section>
            )}
            {jobs.length > 0 && (
              <section className="rounded-2xl border border-slate-800 bg-[#0b111b] p-5">
                <h3 className="mb-3 text-sm font-medium">
                  Recent investigations
                </h3>
                {jobs.map((j) => (
                  <Link
                    key={j.job_id}
                    href={"/trace/" + j.job_id}
                    className="flex flex-wrap justify-between gap-2 py-2 text-xs text-cyan-300"
                  >
                    <span>
                      {j.request.preset_id || j.request.mode} ·{" "}
                      {j.job_id.slice(0, 8)}
                    </span>
                    <span className="text-slate-400">{j.status}</span>
                  </Link>
                ))}
              </section>
            )}
            <div className="rounded-2xl border border-slate-800 bg-[#0b111b] p-5">
              <p className="text-xs uppercase tracking-widest text-slate-500">
                Methodology
              </p>
              <h3 className="mt-2 font-medium">Two allocation conventions</h3>
              <p className="mt-2 text-xs leading-5 text-slate-400">
                FIFO tracks first-in-first-out allocations. Haircut distributes
                pro-rata. Their delta is FIFO minus Haircut; neither establishes
                ownership or coin provenance.
              </p>
              <div className="mt-4 flex gap-2">
                <span className="rounded-md bg-emerald-400/10 px-2 py-1 text-[10px] text-emerald-300">
                  FIFO
                </span>
                <span className="rounded-md bg-violet-400/10 px-2 py-1 text-[10px] text-violet-300">
                  HAIRCUT
                </span>
                <span className="rounded-md bg-amber-400/10 px-2 py-1 text-[10px] text-amber-300">
                  GAPS
                </span>
              </div>
            </div>
            <div className="rounded-2xl border border-slate-800 bg-gradient-to-br from-[#10202a] to-[#0b111b] p-5">
              <p className="text-xs text-cyan-300">TRACE WORKFLOW</p>
              <div className="mt-4 space-y-3 text-xs text-slate-400">
                {[
                  "Choose a seed or scenario",
                  "Review chain lanes and path evidence",
                  "Expand frontiers and annotate nodes",
                  "Freeze a SHA-256 pinned packet",
                ].map((x, i) => (
                  <div key={x} className="flex gap-3">
                    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-slate-700 text-[10px]">
                      0{i + 1}
                    </span>
                    {x}
                  </div>
                ))}
              </div>
            </div>
          </aside>
        </div>
      </section>
    </main>
  );
}
