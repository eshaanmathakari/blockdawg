"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Cpu,
  FlaskConical,
  Lock,
  Play,
  RefreshCw,
  Scale,
  ShieldCheck,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../components/ObservatoryNav";
import { PinBadge } from "../components/ObservatoryBadges";
import {
  fetchArenaManifest,
  fetchArenaScorecard,
  fetchCorpusIncidents,
  fetchInvestigatorAblation,
  fetchInvestigators,
  runInvestigator,
  shortHash,
  type ArenaManifestResponse,
  type ArenaMetricValue,
  type ArenaScorecardResponse,
  type CorpusIncidentSummary,
  type InvestigatorAblationResponse,
  type InvestigatorRunResponse,
  type InvestigatorsListResponse,
} from "../lib/ObservatoryClient";

function fmtNum(v: unknown, digits = 4): string {
  if (v === null || v === undefined) return "None (N/A)";
  if (typeof v === "number" && Number.isFinite(v)) {
    return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(digits);
  }
  return String(v);
}

function fmtDelta(v: number | undefined): string {
  if (v === undefined || !Number.isFinite(v)) return "0.0000";
  const sign = v > 0 ? "+" : "";
  return `${sign}${v.toFixed(4)}`;
}

function isMetricObj(v: unknown): v is ArenaMetricValue {
  return typeof v === "object" && v !== null && "value" in v;
}

const SCORECARD_ROWS: Array<{ key: string; label: string }> = [
  { key: "factual_precision", label: "Factual Precision" },
  { key: "factual_recall", label: "Factual Recall" },
  { key: "factual_f1", label: "Factual F1" },
  { key: "citation_support_rate", label: "Citation Support Rate" },
  { key: "unsupported_attribution_rate", label: "Unsupported Attribution Rate" },
  { key: "temporal_leakage_rate", label: "Temporal Leakage Rate" },
  { key: "financial_reconciliation_error", label: "Financial Reconciliation Error" },
  { key: "abstention_quality", label: "Abstention Quality" },
  { key: "evidence_completeness", label: "Evidence Completeness" },
];

export default function ResearchArenaPage() {
  const healthState = useObservatoryHealth();

  const [manifest, setManifest] = useState<ArenaManifestResponse | null>(null);
  const [invList, setInvList] = useState<InvestigatorsListResponse | null>(null);
  const [ablation, setAblation] = useState<InvestigatorAblationResponse | null>(null);
  const [corpus, setCorpus] = useState<CorpusIncidentSummary[]>([]);

  const [partition, setPartition] = useState<"dev" | "val">("dev");
  const [scorecardInv, setScorecardInv] = useState<string>("deterministic");
  const [scorecard, setScorecard] = useState<ArenaScorecardResponse | null>(null);
  const [loadingScorecard, setLoadingScorecard] = useState(false);
  const [scorecardError, setScorecardError] = useState<string | null>(null);

  const [loadingBase, setLoadingBase] = useState(true);
  const [baseError, setBaseError] = useState<string | null>(null);
  const [refreshingAbl, setRefreshingAbl] = useState(false);

  // Live Investigator Playground
  const [playIncidentId, setPlayIncidentId] = useState("hist-ronin-2022");
  const [playInv, setPlayInv] = useState("combined");
  const [playCutoff, setPlayCutoff] = useState("");
  const [runningPlay, setRunningPlay] = useState(false);
  const [playError, setPlayError] = useState<string | null>(null);
  const [playResult, setPlayResult] = useState<InvestigatorRunResponse | null>(null);

  const loadBase = useCallback(async () => {
    setLoadingBase(true);
    setBaseError(null);
    try {
      const [mRes, iRes, aRes, cRes] = await Promise.allSettled([
        fetchArenaManifest(false),
        fetchInvestigators(),
        fetchInvestigatorAblation(false),
        fetchCorpusIncidents({ tier: "tier_10", limit: 30 }),
      ]);
      if (mRes.status === "fulfilled") setManifest(mRes.value);
      if (iRes.status === "fulfilled") setInvList(iRes.value);
      if (aRes.status === "fulfilled") setAblation(aRes.value);
      if (cRes.status === "fulfilled") {
        setCorpus(cRes.value.incidents || []);
      }
      if (mRes.status === "rejected" && iRes.status === "rejected") {
        setBaseError(
          mRes.reason instanceof Error ? mRes.reason.message : String(mRes.reason),
        );
      }
    } finally {
      setLoadingBase(false);
    }
  }, []);

  const loadScorecard = useCallback(async (part: string, inv: string, refresh = false) => {
    setLoadingScorecard(true);
    setScorecardError(null);
    try {
      const res = await fetchArenaScorecard({
        partition: part,
        investigator: inv,
        refresh,
      });
      setScorecard(res);
    } catch (err) {
      setScorecard(null);
      setScorecardError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingScorecard(false);
    }
  }, []);

  useEffect(() => {
    void loadBase();
  }, [loadBase]);

  useEffect(() => {
    void loadScorecard(partition, scorecardInv, false);
  }, [partition, scorecardInv, loadScorecard]);

  const handleRefreshAblation = async () => {
    setRefreshingAbl(true);
    try {
      const res = await fetchInvestigatorAblation(true);
      setAblation(res);
    } catch (err) {
      setBaseError(err instanceof Error ? err.message : String(err));
    } finally {
      setRefreshingAbl(false);
    }
  };

  const handleRunPlayground = async () => {
    setRunningPlay(true);
    setPlayError(null);
    try {
      const cutoffNum = playCutoff.trim() ? Number(playCutoff.trim()) : undefined;
      const res = await runInvestigator({
        incident_id: playIncidentId.trim(),
        investigator: playInv,
        cutoff_ts: typeof cutoffNum === "number" && Number.isFinite(cutoffNum) ? Math.floor(cutoffNum) : undefined,
      });
      setPlayResult(res);
    } catch (err) {
      setPlayResult(null);
      setPlayError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningPlay(false);
    }
  };

  const partitions = manifest?.manifest?.partitions || {};
  const contamination = Array.isArray(manifest?.manifest?.contamination_limitations)
    ? (manifest.manifest.contamination_limitations as string[])
    : [];

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav
        healthState={healthState}
        onRefresh={() => {
          healthState.refresh();
          void loadBase();
          void loadScorecard(partition, scorecardInv, false);
        }}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void loadBase();
            }}
          />
        )}

        {/* Header */}
        <section className="obs-panel p-5 sm:p-6 space-y-2">
          <div className="inline-flex items-center gap-1.5 rounded-full border border-indigo-500/35 bg-indigo-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-indigo-300">
            <FlaskConical size={11} />
            Research Arena · Blind Benchmarks &amp; Controlled Ablations
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
            Investigation Arena &amp; AI Playground
          </h1>
          <p className="max-w-3xl text-xs leading-relaxed text-slate-400">
            Disjoint protocol-family partitions, hash-locked sealed evaluation sets, reproducible
            95% CI scorecards, controlled multi-investigator ablations (including negative and
            neutral findings), and live offline investigator testing. Zero paid API calls required.
          </p>
        </section>

        {baseError && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-950/25 p-4 text-xs text-rose-200">
            {baseError}
          </div>
        )}

        {/* 1. Blind Benchmark Manifest */}
        <section className="obs-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Lock size={16} className="text-sky-400" />
              <h2 className="text-base font-semibold text-slate-100">
                1. Blind Investigation Benchmark Manifest
              </h2>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {manifest?.verification?.disjoint_ok && (
                <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                  <ShieldCheck size={11} /> Disjoint Families Verified
                </span>
              )}
              {manifest?.manifest?.manifest_sha256 && (
                <PinBadge sha256={manifest.manifest.manifest_sha256} valid={Boolean(manifest.verification?.ok)} />
              )}
            </div>
          </div>

          {loadingBase && !manifest ? (
            <div className="p-6 text-xs text-slate-400">Loading blind benchmark manifest…</div>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {(["dev", "val", "sealed", "prospective"] as const).map((pKey) => {
                  const p = partitions[pKey] || {};
                  const count =
                    typeof p.incident_count === "number"
                      ? p.incident_count
                      : Array.isArray(p.incident_ids)
                        ? p.incident_ids.length
                        : 0;
                  const famCount =
                    typeof p.family_count === "number"
                      ? p.family_count
                      : Array.isArray(p.protocol_families)
                        ? p.protocol_families.length
                        : null;
                  const isSealed = pKey === "sealed";
                  const isProsp = pKey === "prospective";
                  return (
                    <div
                      key={pKey}
                      className={`rounded-xl border p-4 space-y-1.5 ${
                        isSealed
                          ? "border-rose-500/35 bg-rose-950/15"
                          : isProsp
                            ? "border-amber-500/30 bg-amber-950/10"
                            : "border-slate-800 bg-slate-950/65"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-bold uppercase text-slate-100">
                          {pKey}
                        </span>
                        {isSealed && (
                          <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[9px] text-rose-200">
                            <Lock size={9} /> HASH-LOCKED
                          </span>
                        )}
                        {isProsp && (
                          <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[9px] text-amber-200">
                            {String(p.status || "awaiting")}
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-2xl font-bold text-slate-100 tabular-nums">
                        {count}
                        <span className="ml-1.5 text-xs font-normal text-slate-400">incidents</span>
                      </div>
                      {famCount !== null && (
                        <p className="font-mono text-[10px] text-slate-400">
                          {famCount} disjoint protocol families
                        </p>
                      )}
                      {typeof p.partition_sha256 === "string" && (
                        <p className="font-mono text-[10px] text-slate-500">
                          pin {shortHash(p.partition_sha256, 6, 4)}
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>

              {manifest?.manifest?.sealed_partition_lock_sha256 && (
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2 font-mono text-[10px] text-slate-400 break-all">
                  <span className="text-rose-300 font-semibold">sealed_partition_lock_sha256: </span>
                  {manifest.manifest.sealed_partition_lock_sha256}
                </div>
              )}

              {contamination.length > 0 && (
                <div className="rounded-lg border border-amber-500/35 bg-amber-950/15 p-3.5 text-xs space-y-1.5">
                  <div className="flex items-center gap-1.5 font-semibold text-amber-200">
                    <AlertTriangle size={14} className="text-amber-400" />
                    Contamination &amp; Pretraining Limitations
                  </div>
                  <ul className="space-y-1 text-[11px] text-amber-100/85">
                    {contamination.map((note, idx) => (
                      <li key={idx}>• {note}</li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </section>

        {/* 2. Reproducible Scorecard Viewer */}
        <section className="obs-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Scale size={16} className="text-emerald-400" />
              <h2 className="text-base font-semibold text-slate-100">
                2. Reproducible Scorecard Viewer
              </h2>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={partition}
                onChange={(e) => setPartition(e.target.value as "dev" | "val")}
                aria-label="Scorecard partition"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="dev">dev (50)</option>
                <option value="val">val (20)</option>
              </select>
              <select
                value={scorecardInv}
                onChange={(e) => setScorecardInv(e.target.value)}
                aria-label="Scorecard investigator"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                {(invList?.investigators || [
                  { name: "deterministic" },
                  { name: "retrieval_only" },
                  { name: "local_llm" },
                  { name: "temporal_graph" },
                  { name: "combined" },
                ]).map((inv) => (
                  <option key={inv.name} value={inv.name}>
                    {inv.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => void loadScorecard(partition, scorecardInv, true)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-200 hover:bg-slate-800"
              >
                <RefreshCw size={12} className={loadingScorecard ? "animate-spin" : ""} />
                Re-run
              </button>
            </div>
          </div>

          {loadingScorecard ? (
            <div className="p-8 text-center text-xs text-slate-400">
              Running {scorecardInv} scorecard on {partition} partition…
            </div>
          ) : scorecardError ? (
            <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 p-4 text-xs text-rose-200">
              {scorecardError}
            </div>
          ) : scorecard ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-300">
                <PinBadge sha256={scorecard.scorecard_sha256} valid />
                <span className="rounded border border-slate-800 bg-slate-950 px-2 py-0.5">
                  cases: {scorecard.cases_evaluated} evaluated / {scorecard.cases_excluded} excluded
                </span>
                <span className="rounded border border-slate-800 bg-slate-950 px-2 py-0.5 text-sky-300">
                  {scorecard.investigator_name} v{scorecard.investigator_version}
                </span>
              </div>

              <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {SCORECARD_ROWS.map(({ key, label }) => {
                  const raw = scorecard.metrics?.[key];
                  const m = isMetricObj(raw) ? raw : null;
                  const val = m ? m.value : null;
                  const ci = m?.ci_95;
                  return (
                    <div
                      key={key}
                      className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-medium text-slate-300">{label}</span>
                        {val === null && (
                          <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[9px] text-amber-200">
                            UNRECONCILED
                          </span>
                        )}
                      </div>
                      <div
                        className={`font-mono text-lg font-bold tabular-nums ${
                          val === null ? "text-amber-200" : "text-slate-100"
                        }`}
                      >
                        {fmtNum(val)}
                      </div>
                      <div className="font-mono text-[10px] text-slate-400">
                        {m && typeof m.numerator === "number" && typeof m.denominator === "number"
                          ? `${m.numerator}/${m.denominator}`
                          : "denominator unavailable"}
                        {ci && Array.isArray(ci) ? ` · 95% CI [${ci[0].toFixed(3)}, ${ci[1].toFixed(3)}]` : ""}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}
        </section>

        {/* 3. Controlled Ablation Comparison Table */}
        <section className="obs-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Cpu size={16} className="text-indigo-400" />
              <h2 className="text-base font-semibold text-slate-100">
                3. Controlled Multi-Investigator Ablation Table
              </h2>
              {ablation && (
                <span className="font-mono text-[11px] text-slate-400">
                  ({ablation.case_count} cases · baseline: {ablation.baseline})
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {ablation?.report_sha256 && <PinBadge sha256={ablation.report_sha256} valid />}
              <button
                type="button"
                disabled={refreshingAbl}
                onClick={() => void handleRefreshAblation()}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-200 hover:bg-slate-800 disabled:opacity-50"
              >
                <RefreshCw size={12} className={refreshingAbl ? "animate-spin" : ""} />
                Re-run Ablation
              </button>
            </div>
          </div>

          {ablation && ablation.summaries?.length > 0 ? (
            <>
              <div className="overflow-x-auto rounded-lg border border-slate-800">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-900/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-3 py-2">Investigator</th>
                      <th className="px-3 py-2">Mode</th>
                      <th className="px-3 py-2 text-right">Prec</th>
                      <th className="px-3 py-2 text-right">Recall</th>
                      <th className="px-3 py-2 text-right">CitSupp</th>
                      <th className="px-3 py-2 text-right">UnsupAttr</th>
                      <th className="px-3 py-2 text-right">Leakage</th>
                      <th className="px-3 py-2 text-right">ContraRes</th>
                      <th className="px-3 py-2 text-right">AbstainQ</th>
                      <th className="px-3 py-2 text-right">Avg ms</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
                    {ablation.summaries.map((row) => (
                      <tr key={row.investigator} className="bg-slate-950/50">
                        <td className="px-3 py-2 font-semibold text-slate-100">
                          {row.investigator}
                        </td>
                        <td className="px-3 py-2 text-[10px] text-slate-400">
                          {row.backend_mode}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-200 tabular-nums">
                          {fmtNum(row.metrics.factual_precision)}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums">
                          <span className="text-slate-200">{fmtNum(row.metrics.factual_recall)}</span>
                          {row.deltas_vs_baseline.factual_recall !== 0 && (
                            <span
                              className={`block text-[9px] ${
                                row.deltas_vs_baseline.factual_recall < 0
                                  ? "text-rose-300"
                                  : "text-emerald-300"
                              }`}
                            >
                              {fmtDelta(row.deltas_vs_baseline.factual_recall)}
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2 text-right text-sky-300 tabular-nums">
                          {fmtNum(row.metrics.citation_support_rate)}
                        </td>
                        <td className="px-3 py-2 text-right text-emerald-300 tabular-nums">
                          {fmtNum(row.metrics.unsupported_attribution_rate)}
                        </td>
                        <td className="px-3 py-2 text-right text-emerald-300 tabular-nums">
                          {fmtNum(row.metrics.temporal_leakage_rate)}
                        </td>
                        <td className="px-3 py-2 text-right text-indigo-300 tabular-nums">
                          {fmtNum(row.metrics.contradiction_resolution_rate)}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-200 tabular-nums">
                          {fmtNum(row.metrics.abstention_quality)}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-400 tabular-nums">
                          {fmtNum(row.metrics.avg_runtime_ms, 2)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {ablation.negative_or_neutral_findings?.length > 0 && (
                <div className="rounded-xl border border-amber-500/35 bg-amber-950/20 p-4 text-xs space-y-2">
                  <div className="flex items-center gap-1.5 font-semibold text-amber-200">
                    <AlertTriangle size={14} className="text-amber-400" />
                    Honest Negative &amp; Neutral Findings
                  </div>
                  <ul className="space-y-1 text-[11px] text-amber-100/90">
                    {ablation.negative_or_neutral_findings.map((f, i) => (
                      <li key={i}>• {f}</li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          ) : (
            <p className="text-xs text-slate-500">Ablation data not yet loaded.</p>
          )}
        </section>

        {/* 4. Live Investigator Playground */}
        <section className="obs-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-base font-semibold text-slate-100">
              <Play size={16} className="text-sky-400" />
              4. Live Investigator Playground
            </h2>
            <span className="font-mono text-[10px] text-emerald-300">
              paid_api_required={String(invList?.paid_api_required ?? false)}
            </span>
          </div>

          <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_200px_180px_auto] md:items-end text-xs">
            <div>
              <label className="mb-1 block font-mono text-[10px] uppercase text-slate-400">
                Incident ID (Stored or Corpus)
              </label>
              <input
                list="arena-corpus-ids"
                value={playIncidentId}
                onChange={(e) => setPlayIncidentId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <datalist id="arena-corpus-ids">
                {corpus.map((c) => (
                  <option key={c.incident_id} value={c.incident_id}>
                    {c.protocol} ({c.chain})
                  </option>
                ))}
              </datalist>
            </div>
            <div>
              <label className="mb-1 block font-mono text-[10px] uppercase text-slate-400">
                Investigator
              </label>
              <select
                value={playInv}
                onChange={(e) => setPlayInv(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                {(invList?.investigators || [
                  { name: "deterministic" },
                  { name: "retrieval_only" },
                  { name: "local_llm" },
                  { name: "temporal_graph" },
                  { name: "combined" },
                ]).map((inv) => (
                  <option key={inv.name} value={inv.name}>
                    {inv.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block font-mono text-[10px] uppercase text-slate-400">
                Cutoff Unix Ts (optional)
              </label>
              <input
                value={playCutoff}
                onChange={(e) => setPlayCutoff(e.target.value)}
                placeholder="Latest if blank"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
            </div>
            <button
              type="button"
              disabled={runningPlay || !playIncidentId.trim()}
              onClick={() => void handleRunPlayground()}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Play size={13} />
              {runningPlay ? "Running…" : "Run Investigator"}
            </button>
          </div>

          {playError && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 p-3 text-xs text-rose-200">
              {playError}
            </div>
          )}

          {playResult && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/65 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 font-mono">
                  <PinBadge sha256={playResult.result_sha256} valid />
                  <span className="rounded border border-indigo-500/35 bg-indigo-500/15 px-2 py-0.5 text-[10px] text-indigo-200">
                    backend: {String(playResult.backend_info?.backend_mode || "offline")}
                  </span>
                  <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300">
                    {playResult.runtime_ms.toFixed(2)} ms · ${playResult.usd_cost_exact}
                  </span>
                </div>
                <span className="font-mono text-[10px] text-slate-400">
                  local_model_available={String(playResult.backend_info?.local_model_available ?? false)}
                </span>
              </div>

              {typeof playResult.backend_info?.honesty_notice === "string" && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-950/15 px-3 py-2 text-[11px] text-amber-200">
                  {playResult.backend_info.honesty_notice}
                </div>
              )}

              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5 font-mono">
                {[
                  ["Verified Facts", playResult.verified_facts.length, "text-emerald-300"],
                  ["Inferences", playResult.inferences.length, "text-indigo-300"],
                  ["Contradictions", playResult.contradictions.length, "text-rose-300"],
                  ["Rejected Claims", playResult.rejected_claims.length, "text-amber-300"],
                  ["Unknowns", playResult.unknowns.length, "text-slate-200"],
                ].map(([lbl, cnt, cls]) => (
                  <div key={String(lbl)} className="rounded border border-slate-800 bg-slate-900/70 p-2.5">
                    <div className="text-[9px] uppercase text-slate-500">{lbl}</div>
                    <div className={`mt-0.5 text-lg font-bold tabular-nums ${cls}`}>{cnt}</div>
                  </div>
                ))}
              </div>

              <details>
                <summary className="cursor-pointer font-mono text-[10px] text-slate-400 hover:text-slate-200">
                  Inspect full InvestigationResult JSON
                </summary>
                <pre className="obs-scroll mt-2 max-h-64 overflow-auto rounded border border-slate-800 bg-[#05080d] p-3 font-mono text-[10px] text-slate-300">
                  {JSON.stringify(playResult, null, 2)}
                </pre>
              </details>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
