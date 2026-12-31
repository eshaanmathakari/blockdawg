"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  BarChart3,
  CheckCircle2,
  Database,
  FileCheck2,
  Filter,
  GitBranch,
  History,
  RefreshCw,
  ScanSearch,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "./components/ObservatoryNav";
import {
  CoverageBadge,
  PinBadge,
  ProvenanceBadge,
  StatusBadge,
  VectorTag,
} from "./components/ObservatoryBadges";
import {
  fetchBenchmarks,
  fetchCorpusIncidents,
  fetchCoverageSummary,
  fetchIncidents,
  fetchObservationStatus,
  fetchTaxonomy,
  formatExactUsd,
  formatUtcTimestamp,
  formatVectorLabel,
  seedDemoCorpus,
  type BenchmarksResponse,
  type CorpusIncidentSummary,
  type CoverageAuditResponse,
  type IncidentRecord,
  type ObservationStatusResponse,
  type VectorDefinition,
} from "./lib/ObservatoryClient";

function pickNumber(obj: Record<string, unknown> | null | undefined, keys: string[]): number | null {
  if (!obj) return null;
  for (const k of keys) {
    const val = obj[k];
    if (typeof val === "number" && Number.isFinite(val)) return val;
  }
  return null;
}

function formatPct(val: number | null): string {
  if (val === null) return "—";
  const normalized = val > 1 ? val : val * 100;
  return `${normalized.toFixed(1)}%`;
}

export default function ObservatoryHomePage() {
  const healthState = useObservatoryHealth();

  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [corpusIncidents, setCorpusIncidents] = useState<CorpusIncidentSummary[]>([]);
  const [corpusTotal, setCorpusTotal] = useState<number>(0);
  const [corpusSynthetic, setCorpusSynthetic] = useState<number>(0);
  const [obsStatus, setObsStatus] = useState<ObservationStatusResponse | null>(null);
  const [feedTab, setFeedTab] = useState<"observatory" | "corpus">("observatory");
  const [taxonomy, setTaxonomy] = useState<VectorDefinition[]>([]);
  const [coverage, setCoverage] = useState<CoverageAuditResponse | null>(null);
  const [benchmarks, setBenchmarks] = useState<BenchmarksResponse | null>(null);

  const [loadingFeed, setLoadingFeed] = useState(true);
  const [loadingCorpus, setLoadingCorpus] = useState(false);
  const [feedError, setFeedError] = useState<string | null>(null);
  const [seeding, setSeeding] = useState(false);
  const [seedMessage, setSeedMessage] = useState<string | null>(null);

  // Filters
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [chainFilter, setChainFilter] = useState("");
  const [vectorFilter, setVectorFilter] = useState("");
  const [provenanceFilter, setProvenanceFilter] = useState("");

  const loadMetadata = useCallback(async () => {
    try {
      const [taxRes, covRes, benchRes, obsRes] = await Promise.allSettled([
        fetchTaxonomy(),
        fetchCoverageSummary(),
        fetchBenchmarks(false),
        fetchObservationStatus(),
      ]);
      if (taxRes.status === "fulfilled") setTaxonomy(taxRes.value.vectors || []);
      if (covRes.status === "fulfilled") setCoverage(covRes.value);
      if (benchRes.status === "fulfilled") setBenchmarks(benchRes.value);
      if (obsRes.status === "fulfilled") setObsStatus(obsRes.value);
    } catch {
      // Handled per-request above
    }
  }, []);

  const loadIncidents = useCallback(async () => {
    setLoadingFeed(true);
    setFeedError(null);
    try {
      const res = await fetchIncidents({
        status: statusFilter || undefined,
        chain: chainFilter || undefined,
        vector: vectorFilter || undefined,
        provenance: provenanceFilter || undefined,
        q: query.trim() || undefined,
      });
      setIncidents(res.incidents || []);
    } catch (err) {
      setIncidents([]);
      setFeedError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingFeed(false);
    }
  }, [statusFilter, chainFilter, vectorFilter, provenanceFilter, query]);

  const loadCorpus = useCallback(async () => {
    setLoadingCorpus(true);
    try {
      const res = await fetchCorpusIncidents({
        chain: chainFilter || undefined,
        vector: vectorFilter || undefined,
        q: query.trim() || undefined,
        limit: 100,
      });
      setCorpusIncidents(res.incidents || []);
      setCorpusTotal(res.total_corpus_incidents ?? res.count ?? 0);
      setCorpusSynthetic(res.synthetic_incidents ?? 0);
    } catch {
      setCorpusIncidents([]);
    } finally {
      setLoadingCorpus(false);
    }
  }, [chainFilter, vectorFilter, query]);

  useEffect(() => {
    void loadMetadata();
  }, [loadMetadata]);

  useEffect(() => {
    const t = setTimeout(() => {
      void loadIncidents();
      void loadCorpus();
    }, 150);
    return () => clearTimeout(t);
  }, [loadIncidents, loadCorpus]);

  const refreshAll = () => {
    healthState.refresh();
    void loadMetadata();
    void loadIncidents();
    void loadCorpus();
  };

  const resetFilters = () => {
    setQuery("");
    setStatusFilter("");
    setChainFilter("");
    setVectorFilter("");
    setProvenanceFilter("");
  };

  const hasFilters = Boolean(
    query.trim() || statusFilter || chainFilter || vectorFilter || provenanceFilter,
  );

  // Extract live honest benchmark headline numbers without fabricating missing fields
  const benchSnapshot = useMemo(() => {
    if (!benchmarks) return null;
    const wd = benchmarks.watchdog as Record<string, unknown> | undefined;
    const wdMetrics = (wd?.metrics || wd?.generalization || wd?.replay || wd) as
      | Record<string, unknown>
      | undefined;
    const sc = benchmarks.scanner as Record<string, unknown> | undefined;
    const inv = benchmarks.investigator as Record<string, unknown> | undefined;

    const scHold = (sc?.out_of_sample_holdout || sc?.holdout || sc) as
      | Record<string, unknown>
      | undefined;

    const wdRecall = pickNumber(wdMetrics, [
      "generalization_recall",
      "overall_attack_recall",
      "unseen_recall",
      "recall",
      "detection_rate",
    ]);
    const wdFpr = pickNumber(wdMetrics, ["false_positive_rate", "fpr", "fp_rate"]);
    const scHoldF1 = pickNumber(scHold, ["f1", "f1_score"]);
    const invConflicts = pickNumber(inv, [
      "conflicts_caught_total",
      "conflicts_caught",
      "conflict_catch_rate",
    ]);
    const preExploit = pickNumber(wdMetrics, [
      "historical_pre_exploit_detected_count",
      "pre_exploit_early_warnings",
      "early_warning_count",
    ]);

    return {
      wdRecall,
      wdFpr,
      scHoldF1,
      invConflicts,
      preExploit,
      wdThresholdParity:
        typeof wd?.threshold_parity_verified === "boolean"
          ? wd.threshold_parity_verified
          : null,
    };
  }, [benchmarks]);

  const chains = useMemo(() => {
    const base = ["ethereum", "arbitrum", "optimism", "base", "polygon", "bsc", "solana"];
    const found = new Set(base);
    incidents.forEach((i) => {
      if (i.chain) found.add(i.chain.toLowerCase());
    });
    return Array.from(found).sort();
  }, [incidents]);

  const isOffline = healthState.status === "offline";

  const handleSeedDemo = async () => {
    setSeeding(true);
    setSeedMessage(null);
    try {
      const res = await seedDemoCorpus();
      setSeedMessage(
        `Loaded ${res.seeded} demonstration record(s) (historical reconstructions & synthetic fixtures — excluded from live operational metrics).`,
      );
      refreshAll();
    } catch (err) {
      setSeedMessage(`Failed to load demonstration corpus: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSeeding(false);
    }
  };

  const opCount = coverage?.operational_incidents ?? null;
  const demoCount = coverage?.demonstration_incidents ?? null;
  const synthCount = coverage?.synthetic_incidents ?? null;
  const opCov = coverage?.operational_coverage ?? null;
  const demoCov = coverage?.demonstration_coverage ?? null;

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav healthState={healthState} onRefresh={refreshAll} />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {isOffline && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={refreshAll}
          />
        )}

        {seedMessage && (
          <div className="rounded-xl border border-cyan-500/35 bg-cyan-950/25 px-4 py-2.5 text-xs text-cyan-200">
            {seedMessage}
          </div>
        )}

        {/* Hero Intelligence Banner */}
        <section className="obs-panel relative overflow-hidden p-5 sm:p-7">
          <div className="pointer-events-none absolute -right-24 -top-24 h-64 w-64 rounded-full bg-sky-500/10 blur-3xl" />
          <div className="relative grid gap-6 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)] lg:items-center">
            <div className="space-y-4">
              <div className="inline-flex items-center gap-2 rounded-full border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-sky-300">
                <Database size={12} />
                Live SQLite Incident Corpus · SHA-256 Content-Pinned
              </div>
              <h1 className="text-3xl font-bold tracking-tight text-slate-50 sm:text-4xl">
                BlockDawg Security Observatory
              </h1>
              <p className="max-w-2xl text-sm leading-relaxed text-slate-300">
                Inspect <strong className="text-slate-100">operational evidence</strong> separately
                from <strong className="text-slate-100">historical reconstructions</strong> and{" "}
                <strong className="text-slate-100">synthetic fixtures</strong>. Every record tracks
                explicit coverage gaps and enforces strict <code className="font-mono text-sky-300">as_of</code>{" "}
                temporal anti-leakage.
              </p>
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Link href="/trace" className="rounded-lg border border-cyan-600 bg-cyan-950/60 px-4 py-2 text-sm font-medium text-cyan-200 hover:bg-cyan-900">
                  Trace in DAG ↗
                </Link>
                <Link href="/scan" className="rounded-lg border border-slate-700 bg-slate-900/60 px-4 py-2 text-sm font-medium text-slate-200 hover:border-cyan-700">
                  Evidence reports ↗
                </Link>
                <Link
                  href="/analyze"
                  className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-sky-400"
                >
                  <ScanSearch size={16} />
                  Test Unknown Contract / Tx Bundle
                </Link>
                <Link
                  href="/benchmark"
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900/80 px-4 py-2 text-sm font-medium text-slate-200 transition hover:border-slate-500 hover:bg-slate-800"
                >
                  <BarChart3 size={16} />
                  Honest Benchmarks
                </Link>
                <Link
                  href="/evidence"
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-2 text-sm font-medium text-slate-300 transition hover:border-slate-600 hover:text-slate-100"
                >
                  <FileCheck2 size={16} />
                  Offline SHA-256 Verifier
                </Link>
              </div>
            </div>

            {/* Live Provenance-Separated Coverage & Operational KPIs */}
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-emerald-300/90">
                  Operational Incidents
                </div>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-bold text-emerald-300 tabular-nums">
                    {opCount !== null ? opCount : "—"}
                  </span>
                  <span className="font-mono text-[10px] text-slate-400">
                    live / confirmed
                  </span>
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                  {opCov
                    ? `complete ${opCov.complete_count} · partial ${opCov.partial_count} · unavail ${opCov.unavailable_count}`
                    : "Excluded from synthetic"}
                </div>
              </div>
              <div className="rounded-xl border border-purple-500/25 bg-purple-950/15 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-purple-300/90">
                  Demo / Non-Operational
                </div>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-bold text-purple-200 tabular-nums">
                    {demoCount !== null ? demoCount : coverage ? coverage.total_incidents : "—"}
                  </span>
                  {synthCount !== null && (
                    <span className="font-mono text-[10px] text-purple-300/80">
                      ({synthCount} synth)
                    </span>
                  )}
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                  {demoCov
                    ? `complete ${demoCov.complete_count} · partial ${demoCov.partial_count} · unavail ${demoCov.unavailable_count}`
                    : "Never mixed into live KPIs"}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                  Fault Injection
                </div>
                <div className="mt-1 flex items-center gap-1.5 text-sm font-semibold">
                  {coverage ? (
                    coverage.fault_injection_verified ? (
                      <>
                        <CheckCircle2 size={15} className="text-emerald-400" />
                        <span className="text-emerald-300">Verified</span>
                      </>
                    ) : (
                      <span className="text-amber-300">Unverified</span>
                    )
                  ) : (
                    <span className="text-slate-500">—</span>
                  )}
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                  {coverage ? `${coverage.open_gaps?.length ?? 0} total gap(s)` : "Waiting for backend"}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                  Scanner Holdout F1
                </div>
                <div className="mt-1 text-2xl font-bold text-sky-300 tabular-nums">
                  {benchSnapshot?.scHoldF1 !== null && benchSnapshot?.scHoldF1 !== undefined
                    ? formatPct(benchSnapshot.scHoldF1)
                    : "—"}
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                  {benchmarks ? "Synthetic holdout suite" : "Requires backend"}
                </div>
              </div>
            </div>
          </div>

          {benchmarks && (
            <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3.5 text-[11px] text-slate-400">
              <div className="flex flex-wrap items-center gap-4 font-mono">
                <span>
                  Watchdog recall:{" "}
                  <strong className="text-slate-200">{formatPct(benchSnapshot?.wdRecall ?? null)}</strong>
                </span>
                <span>
                  FP rate:{" "}
                  <strong className="text-slate-200">{formatPct(benchSnapshot?.wdFpr ?? null)}</strong>
                </span>
                {benchSnapshot?.wdThresholdParity !== null &&
                  benchSnapshot?.wdThresholdParity !== undefined && (
                    <span className={benchSnapshot.wdThresholdParity ? "text-emerald-300" : "text-rose-300"}>
                      threshold_parity={String(benchSnapshot.wdThresholdParity)}
                    </span>
                  )}
                <span className="text-slate-500">
                  Eval: {formatUtcTimestamp(benchmarks.generated_at)}
                </span>
              </div>
              <Link
                href="/benchmark"
                className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
              >
                Full honest audit <ArrowRight size={12} />
              </Link>
            </div>
          )}
        </section>

        {/* Observation & Service Health Strip */}
        {obsStatus && (
          <section className="obs-panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-200">
                <Activity size={14} className="text-teal-400" />
                Observation &amp; Service Health
                <span className="font-mono text-[10px] font-normal text-slate-500">
                  {obsStatus.schema_version}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-300 tabular-nums">
                <span>
                  runs: <strong className="text-slate-100">{obsStatus.run_count}</strong>
                </span>
                <span>
                  blocks:{" "}
                  <strong className="text-emerald-300">{obsStatus.blocks_observed}</strong>/
                  {obsStatus.blocks_attempted}
                </span>
                <span>
                  p50/p95:{" "}
                  <strong className="text-sky-300">
                    {obsStatus.p50_latency_ms !== null ? `${obsStatus.p50_latency_ms.toFixed(1)}` : "—"} /{" "}
                    {obsStatus.p95_latency_ms !== null ? `${obsStatus.p95_latency_ms.toFixed(1)}ms` : "—"}
                  </strong>
                </span>
                <span>
                  envelopes:{" "}
                  <strong className="text-indigo-300">{obsStatus.stored_evidence_envelopes}</strong>
                </span>
                <span>
                  reorgs:{" "}
                  <strong className={obsStatus.reorgs_detected > 0 ? "text-amber-300" : "text-slate-300"}>
                    {obsStatus.reorgs_detected}
                  </strong>
                </span>
              </div>
            </div>
          </section>
        )}

        {/* Filter Toolbar */}
        <section className="obs-panel p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-3">
              <div className="inline-flex rounded-lg border border-slate-700/80 bg-slate-950/70 p-0.5">
                <button
                  type="button"
                  onClick={() => setFeedTab("observatory")}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1 text-xs font-medium transition ${
                    feedTab === "observatory"
                      ? "bg-sky-500/20 text-sky-200"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  <Filter size={12} />
                  Observatory Feed
                  <span className="font-mono text-[10px] tabular-nums">
                    ({loadingFeed ? "…" : incidents.length})
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => setFeedTab("corpus")}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1 text-xs font-medium transition ${
                    feedTab === "corpus"
                      ? "bg-cyan-500/20 text-cyan-200"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  <History size={12} />
                  Documented Corpus
                  <span className="font-mono text-[10px] tabular-nums">
                    ({corpusTotal || corpusIncidents.length} real · {corpusSynthetic} synth)
                  </span>
                </button>
              </div>
            </div>
            <div className="flex items-center gap-2">
              {hasFilters && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                >
                  <X size={12} />
                  Clear Filters
                </button>
              )}
              <button
                type="button"
                onClick={refreshAll}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
              >
                <RefreshCw size={12} className={loadingFeed || loadingCorpus ? "animate-spin" : ""} />
                Refresh
              </button>
            </div>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-6">
            <div className="relative lg:col-span-2">
              <Search
                size={14}
                className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
              />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search protocol, title, ID, hash, vector…"
                aria-label="Search incidents"
                className="w-full rounded-lg border border-slate-700/90 bg-slate-950/80 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <select
              value={provenanceFilter}
              onChange={(e) => setProvenanceFilter(e.target.value)}
              aria-label="Filter by provenance"
              className="rounded-lg border border-slate-700/90 bg-slate-950/80 px-2.5 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
            >
              <option value="">All Provenance</option>
              <optgroup label="Operational">
                <option value="live_observed">Live Observed</option>
                <option value="independently_confirmed">Independently Confirmed</option>
              </optgroup>
              <optgroup label="Demonstration / Unverified">
                <option value="historical_verified">Historical Verified</option>
                <option value="historical_reconstruction">Historical Reconstruction</option>
                <option value="synthetic_fixture">Synthetic Fixture</option>
                <option value="user_submitted_unverified">User-Submitted (Unverified)</option>
              </optgroup>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by status"
              className="rounded-lg border border-slate-700/90 bg-slate-950/80 px-2.5 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
            >
              <option value="">All Statuses</option>
              <option value="confirmed">Confirmed</option>
              <option value="investigating">Investigating</option>
              <option value="disputed">Disputed</option>
              <option value="monitoring">Monitoring</option>
              <option value="mitigated">Mitigated</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>

            <select
              value={chainFilter}
              onChange={(e) => setChainFilter(e.target.value)}
              aria-label="Filter by chain"
              className="rounded-lg border border-slate-700/90 bg-slate-950/80 px-2.5 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
            >
              <option value="">All Chains</option>
              {chains.map((c) => (
                <option key={c} value={c}>
                  {c.charAt(0).toUpperCase() + c.slice(1)}
                </option>
              ))}
            </select>

            <select
              value={vectorFilter}
              onChange={(e) => setVectorFilter(e.target.value)}
              aria-label="Filter by attack vector"
              className="rounded-lg border border-slate-700/90 bg-slate-950/80 px-2.5 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
            >
              <option value="">All Attack Vectors</option>
              {taxonomy.map((v) => (
                <option key={v.vector_id} value={v.vector_id}>
                  {formatVectorLabel(v)}
                </option>
              ))}
            </select>
          </div>
        </section>

        {/* Incident Feed Grid OR 100-Incident Documented Historical Corpus */}
        {feedTab === "corpus" ? (
          loadingCorpus ? (
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {[0, 1, 2, 3, 4, 5].map((i) => (
                <div key={i} className="obs-panel h-40 animate-pulse p-5">
                  <div className="h-4 w-2/3 rounded bg-slate-800" />
                  <div className="mt-3 h-3 w-1/2 rounded bg-slate-800/80" />
                </div>
              ))}
            </div>
          ) : corpusIncidents.length === 0 ? (
            <div className="obs-panel p-10 text-center text-sm text-slate-400">
              No documented corpus incidents match your filters.
            </div>
          ) : (
            <div className="space-y-3">
              <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/20 px-4 py-2 text-xs text-cyan-200 flex flex-wrap items-center justify-between gap-2">
                <span>
                  Documented Historical Corpus: <strong>{corpusTotal || corpusIncidents.length}</strong> real exploits ·{" "}
                  <strong>{corpusSynthetic}</strong> synthetic fixtures (strictly separated from live operational metrics).
                </span>
                <span className="font-mono text-[10px] text-cyan-300/80">
                  Click any record to replay in Time Machine
                </span>
              </div>
              <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                {corpusIncidents.map((c) => (
                  <Link
                    key={c.incident_id}
                    href={`/time-machine?incident=${encodeURIComponent(c.incident_id)}`}
                    className="obs-panel group flex flex-col justify-between gap-3 p-4 transition hover:border-cyan-500/45 hover:bg-[#111b2a]"
                  >
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <ProvenanceBadge provenance={c.provenance} />
                        {c.tier && (
                          <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            {c.tier}
                          </span>
                        )}
                      </div>
                      <h3 className="text-sm font-semibold leading-snug text-slate-100 group-hover:text-cyan-200 transition">
                        {c.title}
                      </h3>
                      <p className="text-xs text-slate-400">
                        {c.protocol} · <span className="uppercase font-mono text-[11px]">{c.chain}</span>
                        {c.protocol_family ? ` · ${c.protocol_family}` : ""}
                      </p>
                    </div>
                    <div className="flex items-center justify-between border-t border-slate-800/80 pt-2.5 text-[11px]">
                      <code className="font-mono text-slate-500">{c.incident_id}</code>
                      <span className="inline-flex items-center gap-1 font-medium text-cyan-400">
                        Replay <ArrowRight size={12} />
                      </span>
                    </div>
                  </Link>
                ))}
              </div>
            </div>
          )
        ) : loadingFeed ? (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {[0, 1, 2, 3, 4, 5].map((i) => (
              <div
                key={i}
                className="obs-panel h-56 animate-pulse p-5"
              >
                <div className="h-4 w-2/3 rounded bg-slate-800" />
                <div className="mt-3 h-3 w-1/3 rounded bg-slate-800/80" />
                <div className="mt-6 grid grid-cols-3 gap-2">
                  <div className="h-10 rounded bg-slate-800/70" />
                  <div className="h-10 rounded bg-slate-800/70" />
                  <div className="h-10 rounded bg-slate-800/70" />
                </div>
              </div>
            ))}
          </div>
        ) : feedError ? (
          <div className="obs-panel border-rose-500/35 p-8 text-center">
            <p className="text-sm font-semibold text-rose-300">
              Unable to load incident feed from backend
            </p>
            <p className="mt-1 font-mono text-xs text-slate-400">{feedError}</p>
            <button
              type="button"
              onClick={refreshAll}
              className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700"
            >
              <RefreshCw size={13} />
              Retry
            </button>
          </div>
        ) : incidents.length === 0 ? (
          <div className="obs-panel p-10 text-center space-y-4">
            {hasFilters ? (
              <>
                <p className="text-sm font-medium text-slate-300">
                  No incidents match your current filters.
                </p>
                <button
                  type="button"
                  onClick={resetFilters}
                  className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-300 hover:bg-sky-500/25"
                >
                  Reset filters
                </button>
              </>
            ) : (
              <>
                <div className="space-y-1">
                  <p className="text-base font-semibold text-slate-100">
                    Database is Empty (Production Default)
                  </p>
                  <p className="mx-auto max-w-xl text-xs leading-relaxed text-slate-400">
                    BlockDawg Observatory starts empty so demonstration fixtures are never mistaken
                    for live operational incidents. You can run your own analysis or explicitly load
                    the labeled demonstration corpus (<code className="font-mono text-slate-300">historical_reconstruction</code>{" "}
                    &amp; <code className="font-mono text-slate-300">synthetic_fixture</code>).
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-3">
                  <button
                    type="button"
                    disabled={seeding}
                    onClick={() => void handleSeedDemo()}
                    className="inline-flex items-center gap-2 rounded-lg border border-purple-500/40 bg-purple-500/15 px-4 py-2 text-xs font-semibold text-purple-200 transition hover:bg-purple-500/25 disabled:opacity-50"
                  >
                    <Database size={14} />
                    {seeding ? "Loading Demonstration Corpus…" : "Load Demonstration Corpus"}
                  </button>
                  <Link
                    href="/analyze"
                    className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
                  >
                    <ScanSearch size={14} />
                    Analyze Unknown Contract / Tx
                  </Link>
                </div>
              </>
            )}
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {incidents.map((inc) => (
              <Link
                key={inc.incident_id}
                href={`/incidents/${encodeURIComponent(inc.incident_id)}`}
                className="obs-panel group flex flex-col justify-between gap-4 p-5 transition hover:border-sky-500/45 hover:bg-[#121a29]"
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StatusBadge status={inc.status} />
                      <ProvenanceBadge provenance={inc.provenance} />
                    </div>
                    <CoverageBadge
                      status={inc.coverage?.status}
                      blocksObserved={inc.coverage?.blocks_observed}
                      blocksAttempted={inc.coverage?.blocks_attempted}
                      compact
                    />
                  </div>

                  <div>
                    <h2 className="text-base font-semibold leading-snug text-slate-100 group-hover:text-sky-200 transition">
                      {inc.title}
                    </h2>
                    <p className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-slate-400">
                      <span className="font-medium text-slate-200">{inc.protocol}</span>
                      <span className="text-slate-600">·</span>
                      <span className="uppercase font-mono text-[11px]">{inc.chain}</span>
                      <span className="text-slate-600">·</span>
                      <span className="whitespace-nowrap font-mono text-[11px]">
                        {formatUtcTimestamp(inc.first_observed_at)}
                      </span>
                    </p>
                  </div>

                  {/* Exact Financial Impact Row */}
                  <div className="grid grid-cols-3 gap-2 rounded-lg border border-slate-800/90 bg-slate-950/65 p-2.5">
                    <div>
                      <div className="font-mono text-[9px] uppercase tracking-wider text-slate-500">
                        Confirmed Loss
                      </div>
                      <div className="mt-0.5 font-mono text-xs font-semibold text-rose-300 tabular-nums truncate">
                        {formatExactUsd(inc.financial_impact?.confirmed_loss_usd_exact, {
                          hideZeroCents: true,
                        })}
                      </div>
                    </div>
                    <div>
                      <div className="font-mono text-[9px] uppercase tracking-wider text-slate-500">
                        Uncertain
                      </div>
                      <div className="mt-0.5 font-mono text-xs font-semibold text-amber-300 tabular-nums truncate">
                        {formatExactUsd(inc.financial_impact?.uncertain_exposure_usd_exact, {
                          hideZeroCents: true,
                        })}
                      </div>
                    </div>
                    <div>
                      <div className="font-mono text-[9px] uppercase tracking-wider text-slate-500">
                        Recovered
                      </div>
                      <div className="mt-0.5 font-mono text-xs font-semibold text-emerald-300 tabular-nums truncate">
                        {formatExactUsd(inc.financial_impact?.recovered_usd_exact, {
                          hideZeroCents: true,
                        })}
                      </div>
                    </div>
                  </div>

                  {/* Attack Vectors */}
                  <div className="flex flex-wrap gap-1.5">
                    {(inc.attack_vectors || []).slice(0, 3).map((v) => (
                      <VectorTag
                        key={v.vector_id}
                        vectorId={v.vector_id}
                        label={v.label}
                        confidence={v.confidence}
                        primary={v.primary}
                        fullLabel
                      />
                    ))}
                  </div>
                </div>

                {/* Card Footer */}
                <div className="flex items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
                  <div className="flex items-center gap-2">
                    <PinBadge sha256={inc.record_sha256} />
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-400 tabular-nums">
                      <GitBranch size={11} />
                      {inc.revisions?.length || 1} rev
                    </span>
                  </div>
                  <span className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 group-hover:translate-x-0.5 transition">
                    Inspect <ArrowRight size={13} />
                  </span>
                </div>
              </Link>
            ))}
          </div>
        )}

        {/* Quick CTA Cards */}
        <section className="grid gap-4 md:grid-cols-2">
          <Link
            href="/analyze"
            className="obs-panel group flex items-center justify-between gap-4 p-5 transition hover:border-sky-500/45"
          >
            <div className="space-y-1">
              <div className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-sky-400">
                <ScanSearch size={13} />
                Drop-In Defense Console
              </div>
              <h3 className="text-base font-semibold text-slate-100">
                Test Unknown Contract, Bytecode, or Tx Bundle
              </h3>
              <p className="text-xs text-slate-400">
                Run live Watchdog triage, semantic Solidity scanning, or exact FIFO vs Haircut
                dual-accounting — and promote findings straight into the SQLite Observatory.
              </p>
            </div>
            <ArrowRight
              size={20}
              className="shrink-0 text-slate-500 transition group-hover:translate-x-1 group-hover:text-sky-400"
            />
          </Link>

          <Link
            href="/evidence"
            className="obs-panel group flex items-center justify-between gap-4 p-5 transition hover:border-emerald-500/45"
          >
            <div className="space-y-1">
              <div className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-emerald-400">
                <ShieldCheck size={13} />
                Client-Side Verification
              </div>
              <h3 className="text-base font-semibold text-slate-100">
                Offline SHA-256 Dual-Accounting Verifier
              </h3>
              <p className="text-xs text-slate-400">
                Independently verify historical dual-trace artifacts, revision diffs, and
                exact conservation math entirely in your browser with zero backend calls.
              </p>
            </div>
            <ArrowRight
              size={20}
              className="shrink-0 text-slate-500 transition group-hover:translate-x-1 group-hover:text-emerald-400"
            />
          </Link>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-4 text-center text-xs text-slate-500">
        BlockDawg Observatory · Exact-decimal accounting, time-bounded graphs, and explicit abstentions.
      </footer>
    </div>
  );
}
