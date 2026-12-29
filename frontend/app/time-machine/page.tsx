"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Coins,
  GitCompareArrows,
  HelpCircle,
  History,
  MessageSquareWarning,
  Pause,
  Play,
  RefreshCw,
  Scale,
  SkipBack,
  SkipForward,
  Sparkles,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../components/ObservatoryNav";
import {
  CoverageBadge,
  PinBadge,
  ProvenanceBadge,
  StatusBadge,
} from "../components/ObservatoryBadges";
import TemporalGraphPanel from "../components/TemporalGraphPanel";
import {
  fetchCorpusIncidents,
  fetchIncidents,
  fetchTimeMachineCompare,
  fetchTimeMachineReplay,
  fetchTimeMachineSnapshots,
  formatExactUsd,
  formatIntervalOffset,
  formatUtcTimestamp,
  shortHash,
  type CorpusIncidentSummary,
  type IncidentGraphResponse,
  type IncidentRecord,
  type TimeMachineCompareResponse,
  type TimeMachineSnapshot,
} from "../lib/ObservatoryClient";

type BriefTab = "facts" | "inferences" | "conflicts" | "unknowns";

interface SelectableIncident {
  incident_id: string;
  label: string;
  protocol: string;
  chain: string;
  provenance: string;
  source: "store" | "corpus";
}

function formatClock(ts: number | null | undefined, emptyText: string): string {
  if (typeof ts !== "number" || !Number.isFinite(ts)) return emptyText;
  return formatUtcTimestamp(ts);
}

function TimeMachineInner() {
  const searchParams = useSearchParams();
  const initialIncidentParam = searchParams.get("incident") || "";
  const healthState = useObservatoryHealth();

  const [storedIncidents, setStoredIncidents] = useState<IncidentRecord[]>([]);
  const [corpusIncidents, setCorpusIncidents] = useState<CorpusIncidentSummary[]>([]);
  const [catalogLoading, setCatalogLoading] = useState(true);
  const [catalogError, setCatalogError] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState<string>(initialIncidentParam);
  const [snapshots, setSnapshots] = useState<TimeMachineSnapshot[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [customReplay, setCustomReplay] = useState<TimeMachineSnapshot | null>(null);
  const [customTsInput, setCustomTsInput] = useState<string>("");
  const [playing, setPlaying] = useState(false);

  const [loadingSnaps, setLoadingSnaps] = useState(false);
  const [snapError, setSnapError] = useState<string | null>(null);

  const [briefTab, setBriefTab] = useState<BriefTab>("facts");

  // Snapshot Comparator state
  const [fromIdx, setFromIdx] = useState<number>(0);
  const [toIdx, setToIdx] = useState<number>(0);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [compareResult, setCompareResult] = useState<TimeMachineCompareResponse | null>(null);

  const loadCatalog = useCallback(async () => {
    setCatalogLoading(true);
    setCatalogError(null);
    try {
      const [storeRes, corpusRes] = await Promise.allSettled([
        fetchIncidents(),
        fetchCorpusIncidents({ tier: "tier_10", limit: 50 }),
      ]);
      const storeList = storeRes.status === "fulfilled" ? storeRes.value.incidents || [] : [];
      const corpusList = corpusRes.status === "fulfilled" ? corpusRes.value.incidents || [] : [];
      setStoredIncidents(storeList);
      setCorpusIncidents(corpusList);

      if (storeList.length === 0 && corpusList.length === 0) {
        if (storeRes.status === "rejected" && corpusRes.status === "rejected") {
          setCatalogError(
            storeRes.reason instanceof Error ? storeRes.reason.message : String(storeRes.reason),
          );
        }
        return;
      }

      setSelectedId((prev) => {
        if (prev) return prev;
        const preferred = corpusList.find((c) => c.incident_id === "hist-ronin-2022");
        if (preferred) return preferred.incident_id;
        return corpusList[0]?.incident_id || storeList[0]?.incident_id || "";
      });
    } finally {
      setCatalogLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog]);

  const loadSnapshots = useCallback(async (incidentId: string) => {
    if (!incidentId) return;
    setLoadingSnaps(true);
    setSnapError(null);
    setCustomReplay(null);
    setCompareResult(null);
    setCompareError(null);
    setPlaying(false);
    try {
      const res = await fetchTimeMachineSnapshots(incidentId);
      const ordered = [...(res.snapshots || [])].sort((a, b) => a.cutoff_ts - b.cutoff_ts);
      setSnapshots(ordered);
      setSelectedIndex(0);
      setFromIdx(0);
      setToIdx(Math.max(0, ordered.length - 1));
      if (ordered.length > 0) {
        setCustomTsInput(String(ordered[0].cutoff_ts));
      }
    } catch (err) {
      setSnapshots([]);
      setSnapError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingSnaps(false);
    }
  }, []);

  useEffect(() => {
    if (selectedId) {
      void loadSnapshots(selectedId);
    }
  }, [selectedId, loadSnapshots]);

  useEffect(() => {
    if (!playing || snapshots.length <= 1) return;
    const timer = setInterval(() => {
      setCustomReplay(null);
      setSelectedIndex((prev) => {
        const next = prev + 1;
        if (next >= snapshots.length) {
          setPlaying(false);
          return prev;
        }
        return next;
      });
    }, 1250);
    return () => clearInterval(timer);
  }, [playing, snapshots.length]);

  const selectableCorpus: SelectableIncident[] = useMemo(
    () =>
      corpusIncidents.map((c) => ({
        incident_id: c.incident_id,
        label: c.title,
        protocol: c.protocol,
        chain: c.chain,
        provenance: c.provenance,
        source: "corpus",
      })),
    [corpusIncidents],
  );

  const selectableStore: SelectableIncident[] = useMemo(() => {
    const corpusIds = new Set(corpusIncidents.map((c) => c.incident_id));
    return storedIncidents
      .filter((s) => !corpusIds.has(s.incident_id))
      .map((s) => ({
        incident_id: s.incident_id,
        label: s.title,
        protocol: s.protocol,
        chain: s.chain,
        provenance: s.provenance,
        source: "store",
      }));
  }, [storedIncidents, corpusIncidents]);

  const activeSnapshot: TimeMachineSnapshot | null = useMemo(() => {
    if (customReplay) return customReplay;
    return snapshots[selectedIndex] || null;
  }, [customReplay, snapshots, selectedIndex]);

  const baseTs = snapshots[0]?.cutoff_ts ?? 0;

  const graphPayload: IncidentGraphResponse | null = useMemo(() => {
    if (!activeSnapshot) return null;
    return {
      incident_id: activeSnapshot.incident_id,
      as_of_ts: activeSnapshot.cutoff_ts,
      timeline_timestamps: [activeSnapshot.cutoff_ts],
      revision_milestones: activeSnapshot.revisions || [],
      snapshot: activeSnapshot.knowledge_graph,
      similar_incidents: activeSnapshot.similar_incidents || [],
    };
  }, [activeSnapshot]);

  const handleRunCustomReplay = async () => {
    if (!selectedId) return;
    const parsed = Number(customTsInput.trim());
    if (!Number.isFinite(parsed) || parsed <= 0) {
      setSnapError("Enter a valid positive Unix timestamp in seconds.");
      return;
    }
    setLoadingSnaps(true);
    setSnapError(null);
    setPlaying(false);
    try {
      const snap = await fetchTimeMachineReplay(selectedId, Math.floor(parsed));
      setCustomReplay(snap);
    } catch (err) {
      setSnapError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingSnaps(false);
    }
  };

  const handleCompare = async () => {
    if (!selectedId || !snapshots[fromIdx] || !snapshots[toIdx]) return;
    setComparing(true);
    setCompareError(null);
    try {
      const res = await fetchTimeMachineCompare(
        selectedId,
        snapshots[fromIdx].cutoff_ts,
        snapshots[toIdx].cutoff_ts,
      );
      setCompareResult(res);
    } catch (err) {
      setCompareError(err instanceof Error ? err.message : String(err));
    } finally {
      setComparing(false);
    }
  };

  const brief = activeSnapshot?.investigation_brief;
  const conflictCount =
    (brief?.conflicting_claims?.length || 0) + (brief?.unsupported_claims?.length || 0);
  const diff = compareResult?.diff;

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav
        healthState={healthState}
        onRefresh={() => {
          healthState.refresh();
          void loadCatalog();
          if (selectedId) void loadSnapshots(selectedId);
        }}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void loadCatalog();
            }}
          />
        )}

        {/* Header & Incident Selector */}
        <section className="obs-panel p-5 sm:p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                <History size={11} />
                Blockchain Time Machine · 3-Clock Anti-Leakage Replay
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
                Chronological Incident Replay
              </h1>
              <p className="max-w-3xl text-xs leading-relaxed text-slate-400">
                Scrub across exact point-in-time snapshots enforcing three independent clocks (
                <code className="font-mono text-slate-200">event_time</code>,{" "}
                <code className="font-mono text-slate-200">observation_time</code>,{" "}
                <code className="font-mono text-slate-200">publication_time</code>). Retrospective
                articles and items without verifiable publication timestamps are strictly withheld.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                void loadCatalog();
                if (selectedId) void loadSnapshots(selectedId);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              <RefreshCw size={12} className={catalogLoading || loadingSnaps ? "animate-spin" : ""} />
              Reload Snapshots
            </button>
          </div>

          <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_auto] md:items-end">
            <div>
              <label
                htmlFor="tm-incident-select"
                className="mb-1.5 block font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Select Incident (Documented Corpus or Stored Observatory Record)
              </label>
              <select
                id="tm-incident-select"
                value={selectedId}
                onChange={(e) => setSelectedId(e.target.value)}
                disabled={catalogLoading || (selectableCorpus.length === 0 && selectableStore.length === 0)}
                className="w-full rounded-lg border border-slate-700/90 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
              >
                {selectableCorpus.length > 0 && (
                  <optgroup label="Documented Historical Corpus (tier_10)">
                    {selectableCorpus.map((c) => (
                      <option key={c.incident_id} value={c.incident_id}>
                        {c.protocol} ({c.chain}) — {c.label} [{c.incident_id}]
                      </option>
                    ))}
                  </optgroup>
                )}
                {selectableStore.length > 0 && (
                  <optgroup label="Stored Observatory Incidents (SQLite)">
                    {selectableStore.map((s) => (
                      <option key={s.incident_id} value={s.incident_id}>
                        {s.protocol} ({s.chain}) — {s.label} [{s.incident_id}]
                      </option>
                    ))}
                  </optgroup>
                )}
              </select>
            </div>

            {activeSnapshot && (
              <div className="flex flex-wrap items-center gap-2">
                <ProvenanceBadge provenance={activeSnapshot.provenance} />
                <StatusBadge status={activeSnapshot.status} />
                <CoverageBadge
                  status={activeSnapshot.evidence_availability_progression?.coverage_status}
                  compact
                />
                <PinBadge sha256={activeSnapshot.snapshot_sha256} valid />
              </div>
            )}
          </div>

          {catalogError && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 px-3 py-2 text-xs text-rose-200">
              Unable to load incident catalog: {catalogError}
            </div>
          )}
        </section>

        {/* Chronological Scrubber & Interval Stepper */}
        {loadingSnaps && snapshots.length === 0 ? (
          <div className="obs-panel p-12 text-center text-sm text-slate-400">
            <RefreshCw size={20} className="mx-auto mb-3 animate-spin text-cyan-400" />
            Generating deterministic interval snapshots for {selectedId}…
          </div>
        ) : snapError && !activeSnapshot ? (
          <div className="obs-panel border-rose-500/40 p-8 text-sm text-rose-300">
            Failed to load Time Machine snapshots: {snapError}
          </div>
        ) : activeSnapshot ? (
          <>
            <section className="obs-panel p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <Clock size={16} className="text-cyan-400" />
                  <span className="text-sm font-semibold text-slate-100">
                    Cutoff Snapshot:{" "}
                    <code className="font-mono text-cyan-300">
                      {formatUtcTimestamp(activeSnapshot.cutoff_iso || activeSnapshot.cutoff_ts)}
                    </code>
                  </span>
                  <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300 tabular-nums">
                    {formatIntervalOffset(activeSnapshot.cutoff_ts - baseTs)}
                  </span>
                  {customReplay && (
                    <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-200">
                      Custom Unix Cutoff
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={customTsInput}
                    onChange={(e) => setCustomTsInput(e.target.value)}
                    aria-label="Custom Unix cutoff timestamp"
                    placeholder="Unix seconds..."
                    className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => void handleRunCustomReplay()}
                    className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25"
                  >
                    Replay Exact Ts
                  </button>
                  {customReplay && (
                    <button
                      type="button"
                      onClick={() => setCustomReplay(null)}
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                    >
                      Back to Slider
                    </button>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => {
                      setPlaying(false);
                      setCustomReplay(null);
                      setSelectedIndex(0);
                    }}
                    disabled={selectedIndex <= 0 && !customReplay}
                    className="rounded border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-35"
                    title="Jump to T+0"
                  >
                    <SkipBack size={13} />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      if (playing) {
                        setPlaying(false);
                      } else {
                        setCustomReplay(null);
                        if (selectedIndex >= snapshots.length - 1) setSelectedIndex(0);
                        setPlaying(true);
                      }
                    }}
                    disabled={snapshots.length <= 1}
                    className="rounded border border-cyan-500/40 bg-cyan-500/15 p-1.5 text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-35"
                    title={playing ? "Pause chronological replay" : "Play chronological replay"}
                  >
                    {playing ? <Pause size={13} /> : <Play size={13} />}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPlaying(false);
                      setCustomReplay(null);
                      setSelectedIndex(Math.max(0, snapshots.length - 1));
                    }}
                    disabled={selectedIndex >= snapshots.length - 1 && !customReplay}
                    className="rounded border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-35"
                    title="Jump to final snapshot"
                  >
                    <SkipForward size={13} />
                  </button>
                </div>

                <input
                  type="range"
                  aria-label="Time Machine chronological scrubber"
                  min={0}
                  max={Math.max(0, snapshots.length - 1)}
                  step={1}
                  value={selectedIndex}
                  onChange={(e) => {
                    setPlaying(false);
                    setCustomReplay(null);
                    setSelectedIndex(Number(e.target.value));
                  }}
                  className="h-2 flex-1 cursor-pointer appearance-none rounded-lg bg-slate-800 accent-cyan-400"
                />

                <span className="font-mono text-xs text-slate-300 tabular-nums">
                  {selectedIndex + 1}/{snapshots.length}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {snapshots.map((snap, idx) => {
                  const isActive = !customReplay && idx === selectedIndex;
                  const lbl = formatIntervalOffset(snap.cutoff_ts - baseTs);
                  return (
                    <button
                      key={`${snap.cutoff_ts}-${idx}`}
                      type="button"
                      onClick={() => {
                        setPlaying(false);
                        setCustomReplay(null);
                        setSelectedIndex(idx);
                        setCustomTsInput(String(snap.cutoff_ts));
                      }}
                      title={formatUtcTimestamp(snap.cutoff_iso || snap.cutoff_ts)}
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                        isActive
                          ? "border-cyan-400/70 bg-cyan-500/20 text-cyan-100"
                          : "border-slate-700/80 bg-slate-950/70 text-slate-400 hover:border-slate-500 hover:text-slate-200"
                      }`}
                    >
                      {lbl}
                    </button>
                  );
                })}
              </div>

              {snapError && (
                <p className="text-xs text-rose-300">{snapError}</p>
              )}
            </section>

            {/* Evidence Progression & Financial Reconciliation KPIs */}
            <div className="grid gap-4 lg:grid-cols-2">
              <section className="obs-panel p-5 space-y-3">
                <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  <Sparkles size={14} className="text-cyan-400" />
                  Evidence Availability Progression (&le; T)
                </h2>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                    <div className="font-mono text-[9px] uppercase text-slate-500">Total Visible</div>
                    <div className="mt-1 font-mono text-xl font-bold text-slate-100 tabular-nums">
                      {activeSnapshot.evidence_availability_progression?.available_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/15 p-3">
                    <div className="font-mono text-[9px] uppercase text-emerald-300/80">Primary On-Chain</div>
                    <div className="mt-1 font-mono text-xl font-bold text-emerald-300 tabular-nums">
                      {activeSnapshot.evidence_availability_progression?.primary_onchain_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg border border-sky-500/25 bg-sky-950/15 p-3">
                    <div className="font-mono text-[9px] uppercase text-sky-300/80">Disclosures</div>
                    <div className="mt-1 font-mono text-xl font-bold text-sky-300 tabular-nums">
                      {activeSnapshot.evidence_availability_progression?.disclosure_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg border border-amber-500/25 bg-amber-950/15 p-3">
                    <div className="font-mono text-[9px] uppercase text-amber-300/80">Claims</div>
                    <div className="mt-1 font-mono text-xl font-bold text-amber-300 tabular-nums">
                      {activeSnapshot.evidence_availability_progression?.claims_count ?? 0}
                    </div>
                  </div>
                </div>
              </section>

              <section className="obs-panel p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                    <Coins size={14} className="text-emerald-400" />
                    Financial Reconciliation (&le; T)
                  </h2>
                  <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                    {activeSnapshot.financial_reconciliation?.reconciliation_status || "unknown"}
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                    <div className="font-mono text-[9px] uppercase text-slate-500">Confirmed Loss</div>
                    <div className="mt-1 font-mono text-xs font-bold text-rose-300 tabular-nums truncate">
                      {formatExactUsd(activeSnapshot.financial_reconciliation?.confirmed_loss_usd_exact, {
                        hideZeroCents: true,
                      })}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                    <div className="font-mono text-[9px] uppercase text-slate-500">Uncertain</div>
                    <div className="mt-1 font-mono text-xs font-bold text-amber-300 tabular-nums truncate">
                      {formatExactUsd(activeSnapshot.financial_reconciliation?.uncertain_exposure_usd_exact, {
                        hideZeroCents: true,
                      })}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                    <div className="font-mono text-[9px] uppercase text-slate-500">Recovered</div>
                    <div className="mt-1 font-mono text-xs font-bold text-emerald-300 tabular-nums truncate">
                      {formatExactUsd(activeSnapshot.financial_reconciliation?.recovered_usd_exact, {
                        hideZeroCents: true,
                      })}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                    <div className="font-mono text-[9px] uppercase text-slate-500">Net Loss</div>
                    <div className="mt-1 font-mono text-xs font-bold text-slate-100 tabular-nums truncate">
                      {formatExactUsd(activeSnapshot.financial_reconciliation?.net_loss_usd_exact, {
                        hideZeroCents: true,
                      })}
                    </div>
                  </div>
                </div>
              </section>
            </div>

            {/* 3-Clock Provenance Table */}
            <section className="obs-panel p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <Clock size={15} className="text-cyan-400" />
                  Three-Clock Evidence Provenance Table ({activeSnapshot.available_evidence.length} visible)
                </h2>
                <span className="font-mono text-[10px] text-slate-400">
                  Null publication_time is NEVER inferred from observation_time
                </span>
              </div>

              {activeSnapshot.available_evidence.length === 0 ? (
                <p className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-xs text-slate-400">
                  No evidence items were observable at or before{" "}
                  <code className="font-mono text-slate-200">{activeSnapshot.cutoff_iso}</code>.
                  Retrospective articles and later on-chain records are strictly withheld.
                </p>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Evidence</th>
                        <th className="px-3 py-2">Type</th>
                        <th className="px-3 py-2">Event Time</th>
                        <th className="px-3 py-2">Observation Time</th>
                        <th className="px-3 py-2">Publication Time</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80 text-[11px]">
                      {activeSnapshot.available_evidence.map((ev) => (
                        <tr key={ev.evidence_id} className="bg-slate-950/50 align-top">
                          <td className="px-3 py-2.5 space-y-0.5 max-w-[360px]">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
                                {ev.evidence_id}
                              </code>
                              <span className="font-mono text-[10px] text-slate-500">{ev.kind}</span>
                            </div>
                            <p className="text-slate-200 leading-snug">{ev.summary}</p>
                            <p className="font-mono text-[10px] text-slate-500 break-all">{ev.source}</p>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[10px] text-slate-300 whitespace-nowrap">
                            {ev.fact_type}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[10px] text-slate-300 whitespace-nowrap">
                            {formatClock(ev.event_time, "Unavailable")}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[10px] text-emerald-300 whitespace-nowrap">
                            {formatClock(ev.observation_time, "Unavailable")}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[10px] whitespace-nowrap">
                            {ev.publication_time ? (
                              <span className="text-sky-300">{formatUtcTimestamp(ev.publication_time)}</span>
                            ) : (
                              <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-amber-200">
                                Unverified / Withheld
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {/* Claims, Conflicts & Recovery Updates */}
            <div className="grid gap-4 lg:grid-cols-3">
              <section className="obs-panel p-4 space-y-2.5">
                <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                  Claim History ({activeSnapshot.claim_history.length})
                </h3>
                {activeSnapshot.claim_history.length === 0 ? (
                  <p className="text-xs text-slate-500">No external claims published &le; T.</p>
                ) : (
                  <div className="space-y-2">
                    {activeSnapshot.claim_history.map((c) => (
                      <div
                        key={c.evidence_id}
                        className="rounded-lg border border-slate-800 bg-slate-950/65 p-2.5 text-xs space-y-1"
                      >
                        <code className="font-mono text-[10px] text-amber-300">{c.evidence_id}</code>
                        <p className="text-slate-200">{c.summary}</p>
                        {c.claimed_loss_usd_exact && (
                          <p className="font-mono text-[10px] text-rose-300">
                            Claimed loss: {formatExactUsd(c.claimed_loss_usd_exact)}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="obs-panel p-4 space-y-2.5">
                <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-rose-300">
                  Source Conflicts ({activeSnapshot.source_conflicts.length})
                </h3>
                {activeSnapshot.source_conflicts.length === 0 ? (
                  <p className="text-xs text-slate-500">No active conflicts detected &le; T.</p>
                ) : (
                  <div className="space-y-2">
                    {activeSnapshot.source_conflicts.map((cnf) => (
                      <div
                        key={cnf.conflict_id}
                        className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-2.5 text-xs space-y-1"
                      >
                        <code className="font-mono text-[10px] text-rose-300">
                          {cnf.conflict_id} · {cnf.field}
                        </code>
                        <p className="text-rose-100">{cnf.explanation}</p>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="obs-panel p-4 space-y-2.5">
                <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
                  Recovery Updates ({activeSnapshot.recovery_updates.length})
                </h3>
                {activeSnapshot.recovery_updates.length === 0 ? (
                  <p className="text-xs text-slate-500">No recovery events observed &le; T.</p>
                ) : (
                  <div className="space-y-2">
                    {activeSnapshot.recovery_updates.map((r) => (
                      <div
                        key={r.evidence_id}
                        className="rounded-lg border border-emerald-500/25 bg-emerald-950/15 p-2.5 text-xs space-y-1"
                      >
                        <code className="font-mono text-[10px] text-emerald-300">{r.evidence_id}</code>
                        <p className="text-slate-200">{r.summary}</p>
                        {r.recovered_usd_exact && (
                          <p className="font-mono text-[10px] text-emerald-300">
                            Recovered: {formatExactUsd(r.recovered_usd_exact)}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>

            {/* Embedded Synchronized Temporal Knowledge Graph */}
            <TemporalGraphPanel
              incidentId={activeSnapshot.incident_id}
              initialGraph={graphPayload}
              refreshKey={customReplay ? activeSnapshot.cutoff_ts : selectedIndex}
            />

            {/* Synchronized Investigator Brief at T */}
            {brief && (
              <section className="obs-panel overflow-hidden">
                <div className="border-b border-slate-800/90 bg-slate-900/60 px-5 py-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <Scale size={16} className="text-indigo-400" />
                    <h2 className="text-sm font-semibold text-slate-100">
                      Investigator Brief As Of {formatUtcTimestamp(activeSnapshot.cutoff_ts)}
                    </h2>
                    <span className="font-mono text-[10px] text-slate-500">
                      pin {shortHash(brief.brief_sha256, 6, 4)}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {[
                      { id: "facts" as BriefTab, label: "Verified Facts", count: brief.verified_facts?.length || 0, icon: CheckCircle2 },
                      { id: "inferences" as BriefTab, label: "Inferences", count: brief.inferences?.length || 0, icon: Sparkles },
                      { id: "conflicts" as BriefTab, label: "Conflicts & Unsupported", count: conflictCount, icon: MessageSquareWarning },
                      { id: "unknowns" as BriefTab, label: "Unknowns", count: brief.explicit_unknowns?.length || 0, icon: HelpCircle },
                    ].map(({ id, label, count, icon: Icon }) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setBriefTab(id)}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                          briefTab === id
                            ? "border-cyan-500/45 bg-cyan-500/15 text-cyan-200"
                            : "border-slate-800 bg-slate-950/60 text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        <Icon size={12} />
                        {label} ({count})
                      </button>
                    ))}
                  </div>
                </div>
                <div className="p-5 space-y-2.5 text-xs">
                  {briefTab === "facts" &&
                    (brief.verified_facts?.length ? (
                      brief.verified_facts.map((f) => (
                        <div key={f.fact_id} className="rounded-lg border border-emerald-500/20 bg-emerald-950/10 p-3">
                          <code className="font-mono text-[10px] text-emerald-300">{f.fact_id}</code>
                          <p className="mt-1 text-slate-200">{f.statement}</p>
                        </div>
                      ))
                    ) : (
                      <p className="text-slate-500">No verified primary facts visible at this cutoff.</p>
                    ))}
                  {briefTab === "inferences" &&
                    (brief.inferences?.length ? (
                      brief.inferences.map((inf) => (
                        <div key={inf.inference_id} className="rounded-lg border border-indigo-500/20 bg-indigo-950/10 p-3">
                          <div className="flex justify-between font-mono text-[10px]">
                            <span className="text-indigo-300">{inf.inference_id}</span>
                            <span className="text-indigo-200">{Math.round(inf.confidence * 100)}%</span>
                          </div>
                          <p className="mt-1 text-slate-200">{inf.statement}</p>
                        </div>
                      ))
                    ) : (
                      <p className="text-slate-500">No inferences generated at this cutoff.</p>
                    ))}
                  {briefTab === "conflicts" &&
                    (conflictCount > 0 ? (
                      <>
                        {brief.conflicting_claims?.map((c) => (
                          <div key={c.conflict_id} className="rounded-lg border border-rose-500/30 bg-rose-950/15 p-3">
                            <code className="font-mono text-[10px] text-rose-300">{c.conflict_id}</code>
                            <p className="mt-1 text-rose-100">{c.explanation}</p>
                          </div>
                        ))}
                        {brief.unsupported_claims?.map((u) => (
                          <div key={u.evidence_id} className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-3">
                            <code className="font-mono text-[10px] text-amber-300">{u.evidence_id}</code>
                            <p className="mt-1 text-slate-200">{u.summary}</p>
                            <p className="text-[11px] text-amber-200/85">{u.reason}</p>
                          </div>
                        ))}
                      </>
                    ) : (
                      <p className="text-slate-500">No conflicts or unsupported claims visible at this cutoff.</p>
                    ))}
                  {briefTab === "unknowns" &&
                    (brief.explicit_unknowns?.length ? (
                      brief.explicit_unknowns.map((u) => (
                        <div key={u.unknown_id} className="rounded-lg border border-amber-500/25 bg-amber-950/15 p-3">
                          <code className="font-mono text-[10px] text-amber-300">
                            {u.unknown_id} · {u.category}
                          </code>
                          <p className="mt-1 text-slate-200">{u.description}</p>
                        </div>
                      ))
                    ) : (
                      <p className="text-slate-500">No explicit unknowns flagged at this cutoff.</p>
                    ))}
                </div>
              </section>
            )}

            {/* Side-by-Side Historical Snapshot Comparator */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <GitCompareArrows size={16} className="text-cyan-400" />
                  <h2 className="text-sm font-semibold text-slate-100">
                    Side-by-Side Snapshot Comparator
                  </h2>
                </div>
                {diff && <PinBadge sha256={diff.diff_sha256} valid />}
              </div>

              <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto] md:items-end text-xs">
                <div>
                  <label className="mb-1 block font-mono text-[10px] uppercase text-slate-400">
                    From Snapshot (T_A)
                  </label>
                  <select
                    value={fromIdx}
                    onChange={(e) => setFromIdx(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-[11px] text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {snapshots.map((s, i) => (
                      <option key={`a-${s.cutoff_ts}-${i}`} value={i}>
                        {formatIntervalOffset(s.cutoff_ts - baseTs)} · {formatUtcTimestamp(s.cutoff_iso)}
                      </option>
                    ))}
                  </select>
                </div>
                <ArrowRight size={16} className="hidden md:block mb-2.5 text-slate-500" />
                <div>
                  <label className="mb-1 block font-mono text-[10px] uppercase text-slate-400">
                    To Snapshot (T_B)
                  </label>
                  <select
                    value={toIdx}
                    onChange={(e) => setToIdx(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-[11px] text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {snapshots.map((s, i) => (
                      <option key={`b-${s.cutoff_ts}-${i}`} value={i}>
                        {formatIntervalOffset(s.cutoff_ts - baseTs)} · {formatUtcTimestamp(s.cutoff_iso)}
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  type="button"
                  disabled={comparing || snapshots.length === 0}
                  onClick={() => void handleCompare()}
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  <GitCompareArrows size={13} />
                  {comparing ? "Comparing…" : "Compare Snapshots"}
                </button>
              </div>

              {compareError && (
                <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 p-3 text-xs text-rose-200 flex items-center gap-2">
                  <AlertTriangle size={14} />
                  {compareError}
                </div>
              )}

              {diff && (
                <div className="space-y-4 rounded-xl border border-cyan-500/25 bg-slate-950/65 p-4 text-xs">
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                      <div className="font-mono text-[9px] uppercase text-slate-500">Status Transition</div>
                      <div className="mt-1 font-mono font-semibold text-slate-100">
                        {String(diff.status_transition?.from || "—")} &rarr;{" "}
                        <span className="text-cyan-300">{String(diff.status_transition?.to || "—")}</span>
                      </div>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                      <div className="font-mono text-[9px] uppercase text-slate-500">Evidence Added</div>
                      <div className="mt-1 font-mono text-lg font-bold text-emerald-300 tabular-nums">
                        +{diff.evidence_added_ids.length}
                      </div>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                      <div className="font-mono text-[9px] uppercase text-slate-500">Graph Nodes / Edges Added</div>
                      <div className="mt-1 font-mono text-lg font-bold text-sky-300 tabular-nums">
                        +{diff.graph_nodes_added.length} / +{diff.graph_edges_added.length}
                      </div>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                      <div className="font-mono text-[9px] uppercase text-slate-500">Conflicts (+ / -)</div>
                      <div className="mt-1 font-mono text-lg font-bold tabular-nums">
                        <span className="text-rose-300">+{diff.new_conflicts.length}</span>{" "}
                        <span className="text-slate-500">/</span>{" "}
                        <span className="text-emerald-300">-{diff.resolved_conflicts.length}</span>
                      </div>
                    </div>
                  </div>

                  {Object.keys(diff.financial_changes || {}).length > 0 && (
                    <div className="space-y-1.5">
                      <div className="font-mono text-[10px] uppercase text-slate-400">
                        Exact Financial Deltas
                      </div>
                      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                        {Object.entries(diff.financial_changes).map(([field, change]) => (
                          <div
                            key={field}
                            className="rounded border border-slate-800 bg-slate-900/60 p-2.5 font-mono text-[11px]"
                          >
                            <div className="text-[9px] uppercase text-slate-500">
                              {field.replaceAll("_", " ")}
                            </div>
                            <div className="mt-0.5 text-slate-200">
                              {formatExactUsd(change.from)} &rarr; {formatExactUsd(change.to)}
                            </div>
                            {change.delta && (
                              <div className="text-[10px] text-amber-300">
                                Δ {formatExactUsd(change.delta)}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {diff.evidence_added_ids.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[10px] uppercase text-slate-500">
                        Added Evidence:
                      </span>
                      {diff.evidence_added_ids.map((eid) => (
                        <code
                          key={eid}
                          className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200"
                        >
                          {eid}
                        </code>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </section>
          </>
        ) : null}
      </main>
    </div>
  );
}

export default function TimeMachinePage() {
  return (
    <Suspense
      fallback={
        <div className="obs-shell flex min-h-screen items-center justify-center text-sm text-slate-400">
          Loading Blockchain Time Machine…
        </div>
      }
    >
      <TimeMachineInner />
    </Suspense>
  );
}
