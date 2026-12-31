"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Coins,
  Download,
  FilePlus2,
  GitCommitHorizontal,
  HelpCircle,
  History,
  MessageSquareWarning,
  RefreshCw,
  Scale,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../../components/ObservatoryNav";
import {
  CoverageBadge,
  PinBadge,
  ProvenanceBadge,
  StatusBadge,
  VectorTag,
} from "../../components/ObservatoryBadges";
import TemporalGraphPanel from "../../components/TemporalGraphPanel";
import DefensePlaybookPanel from "../../components/DefensePlaybookPanel";
import {
  fetchIncidentDetail,
  fetchIncidentEvidenceBundle,
  fetchIncidentGraph,
  fetchIncidentInvestigation,
  formatExactUsd,
  formatUtcTimestamp,
  shortHash,
  submitIncidentClaim,
  submitIncidentEvidence,
  type FactType,
  type IncidentGraphResponse,
  type IncidentRecord,
  type IncidentStatus,
  type InvestigationBrief,
} from "../../lib/ObservatoryClient";

type InvestigatorTab = "facts" | "inferences" | "conflicts" | "unknowns";
type SubmitMode = "claim" | "evidence";

export default function IncidentDeepDivePage() {
  const params = useParams();
  const incidentId = decodeURIComponent(String(params?.id || ""));
  const healthState = useObservatoryHealth();

  const [incident, setIncident] = useState<IncidentRecord | null>(null);
  const [pinValid, setPinValid] = useState<boolean | null>(null);
  const [graph, setGraph] = useState<IncidentGraphResponse | null>(null);
  const [brief, setBrief] = useState<InvestigationBrief | null>(null);
  const [graphRefreshKey, setGraphRefreshKey] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [invTab, setInvTab] = useState<InvestigatorTab>("facts");
  const [activeAsOfTs, setActiveAsOfTs] = useState<number | null>(null);
  const [scrubbing, setScrubbing] = useState(false);

  // Live claim / evidence reconciliation form state
  const [submitMode, setSubmitMode] = useState<SubmitMode>("claim");
  const [submitting, setSubmitting] = useState(false);
  const [submitFeedback, setSubmitFeedback] = useState<{
    tone: "ok" | "warn" | "error";
    message: string;
  } | null>(null);

  const [claimSummary, setClaimSummary] = useState("");
  const [claimSource, setClaimSource] = useState("");
  const [claimFactType, setClaimFactType] = useState<FactType>("external_claim");
  const [claimedLoss, setClaimedLoss] = useState("");
  const [claimedStatus, setClaimedStatus] = useState("");
  const [claimedAttribution, setClaimedAttribution] = useState("");
  const [evidenceRefsInput, setEvidenceRefsInput] = useState("");
  const [claimActor, setClaimActor] = useState("analyst.console");

  const [evKind, setEvKind] = useState("on_chain_trace");
  const [evNewStatus, setEvNewStatus] = useState<"" | IncidentStatus>("");

  const loadAll = useCallback(async () => {
    if (!incidentId) return;
    setLoading(true);
    setError(null);
    setActiveAsOfTs(null);
    try {
      const [detailRes, graphRes, briefRes] = await Promise.all([
        fetchIncidentDetail(incidentId),
        fetchIncidentGraph(incidentId),
        fetchIncidentInvestigation(incidentId),
      ]);
      setIncident(detailRes.incident);
      setPinValid(detailRes.pin_valid);
      setGraph(graphRes);
      setBrief(briefRes);
      setGraphRefreshKey((k) => k + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  const handleAsOfChange = useCallback(
    async (ts: number | null) => {
      if (!incidentId) return;
      setActiveAsOfTs(ts);
      setScrubbing(true);
      try {
        const [detailRes, briefRes] = await Promise.all([
          fetchIncidentDetail(incidentId, ts),
          fetchIncidentInvestigation(incidentId, ts),
        ]);
        setIncident(detailRes.incident);
        setPinValid(detailRes.pin_valid);
        setBrief(briefRes);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setScrubbing(false);
      }
    },
    [incidentId],
  );

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const loadRumorPreset = () => {
    setSubmitMode("claim");
    setClaimFactType("external_claim");
    setClaimSummary("Unverified social thread claims $900M drained and attributes exploit to insiders");
    setClaimSource("social://unverified-thread/rumor-900m");
    setClaimedLoss("900000000.00");
    setClaimedStatus("confirmed");
    setClaimedAttribution("Unverified Insider Syndicate");
    setEvidenceRefsInput("");
    setSubmitFeedback(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!claimSummary.trim() || !claimSource.trim()) {
      setSubmitFeedback({
        tone: "error",
        message: "Both summary and source are required.",
      });
      return;
    }
    setSubmitting(true);
    setSubmitFeedback(null);
    try {
      if (submitMode === "claim") {
        const refs = evidenceRefsInput
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const res = await submitIncidentClaim(incidentId, {
          summary: claimSummary.trim(),
          source: claimSource.trim(),
          fact_type: claimFactType,
          claimed_loss_usd_exact: claimedLoss.trim() || undefined,
          claimed_status: claimedStatus.trim() || undefined,
          claimed_attribution: claimedAttribution.trim() || undefined,
          evidence_refs: refs.length > 0 ? refs : undefined,
          actor: claimActor.trim() || "analyst.console",
        });
        setIncident(res.incident);
        setPinValid(res.pin_valid);
        setBrief(res.brief);
        const freshGraph = await fetchIncidentGraph(incidentId);
        setGraph(freshGraph);
        setGraphRefreshKey((k) => k + 1);
        const conflicts = res.brief.conflicting_claims?.length || 0;
        const unsupported = res.brief.unsupported_claims?.length || 0;
        setInvTab(conflicts > 0 || unsupported > 0 ? "conflicts" : "facts");
        setSubmitFeedback({
          tone: conflicts > 0 || unsupported > 0 ? "warn" : "ok",
          message: `Reconciled claim into new revision. Brief now tracks ${conflicts} conflict(s) and ${unsupported} unsupported claim(s). SHA-256 pin valid: ${String(res.pin_valid)}.`,
        });
      } else {
        const res = await submitIncidentEvidence(incidentId, {
          kind: evKind.trim() || "on_chain_trace",
          fact_type: claimFactType,
          source: claimSource.trim(),
          summary: claimSummary.trim(),
          actor: claimActor.trim() || "analyst.console",
          new_status: evNewStatus || undefined,
        });
        setIncident(res.incident);
        setPinValid(res.pin_valid);
        setBrief(res.brief);
        const freshGraph = await fetchIncidentGraph(incidentId);
        setGraph(freshGraph);
        setGraphRefreshKey((k) => k + 1);
        setInvTab("facts");
        setSubmitFeedback({
          tone: "ok",
          message: `Evidence item pinned & recorded in new revision. Verified facts: ${res.brief.verified_facts.length}. Pin valid: ${String(res.pin_valid)}.`,
        });
      }
      setClaimSummary("");
      setClaimSource("");
      setClaimedLoss("");
      setClaimedStatus("");
      setClaimedAttribution("");
      setEvidenceRefsInput("");
    } catch (err) {
      setSubmitFeedback({
        tone: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const fin = incident?.financial_impact;
  const recon = brief?.accounting_reconciliation;
  const cal = brief?.calibration_summary;
  const conflictAndUnsupportedCount =
    (brief?.conflicting_claims?.length || 0) + (brief?.unsupported_claims?.length || 0);

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav
        healthState={healthState}
        onRefresh={() => {
          healthState.refresh();
          void loadAll();
        }}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void loadAll();
            }}
          />
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-100"
          >
            <ArrowLeft size={14} />
            Back to Observatory Feed
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <Link
              href={`/time-machine?incident=${encodeURIComponent(incidentId)}`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
            >
              <History size={12} />
              Open in Time Machine
            </Link>
            <Link href="/trace" className="inline-flex items-center gap-1.5 rounded-lg border border-violet-500/40 bg-violet-500/10 px-3 py-1.5 text-xs font-semibold text-violet-200 hover:bg-violet-500/20">Trace in DAG</Link>
            <button
              type="button"
              onClick={() => {
                void (async () => {
                  try {
                    const bundle = await fetchIncidentEvidenceBundle(incidentId);
                    const blob = new Blob([JSON.stringify(bundle, null, 2)], {
                      type: "application/json",
                    });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `blockdawg-evidence-bundle-${incidentId}.json`;
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    URL.revokeObjectURL(url);
                  } catch (err) {
                    setError(err instanceof Error ? err.message : String(err));
                  }
                })();
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25"
            >
              <Download size={12} />
              Download Evidence Bundle
            </button>
            <button
              type="button"
              onClick={() => void loadAll()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
              Reload Latest Record
            </button>
          </div>
        </div>

        {activeAsOfTs !== null && (
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/45 bg-amber-950/30 px-4 py-3 text-xs text-amber-100"
          >
            <div className="flex items-start gap-2.5">
              <AlertTriangle size={16} className="mt-0.5 shrink-0 text-amber-400" />
              <div>
                <p className="font-semibold text-amber-200">
                  Time-Travel Mode Active — Strictly As Of{" "}
                  <code className="font-mono text-amber-100">{formatUtcTimestamp(activeAsOfTs)}</code>
                </p>
                <p className="mt-0.5 text-amber-100/80">
                  Incident status, financial totals, coverage gaps, Investigator brief, and
                  knowledge graph ALL exclude revisions, evidence, and claims observed after this
                  timestamp (zero future leakage).
                  {scrubbing ? " Updating view…" : ""}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void loadAll()}
              className="shrink-0 rounded-lg border border-amber-400/45 bg-amber-500/20 px-3 py-1.5 text-xs font-semibold text-amber-100 hover:bg-amber-500/30"
            >
              Return to Latest
            </button>
          </div>
        )}

        {loading && !incident ? (
          <div className="obs-panel p-12 text-center text-sm text-slate-400">
            <RefreshCw size={20} className="mx-auto mb-3 animate-spin text-sky-400" />
            Loading SHA-256 pinned incident record, temporal graph, and investigation brief…
          </div>
        ) : error && !incident ? (
          <div className="obs-panel border-rose-500/40 p-8 space-y-2">
            <h1 className="text-lg font-semibold text-rose-300">Failed to load incident</h1>
            <p className="font-mono text-xs text-slate-400">{error}</p>
          </div>
        ) : incident ? (
          <>
            {/* Incident Header */}
            <section className="obs-panel p-5 sm:p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={incident.status} />
                  <ProvenanceBadge provenance={incident.provenance} />
                  <CoverageBadge
                    status={incident.coverage?.status}
                    blocksObserved={incident.coverage?.blocks_observed}
                    blocksAttempted={incident.coverage?.blocks_attempted}
                  />
                  <PinBadge sha256={incident.record_sha256} valid={pinValid} />
                </div>
                <span className="font-mono text-[11px] text-slate-400">
                  {incident.incident_id} · {incident.schema_version}
                </span>
              </div>

              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
                  {incident.title}
                </h1>
                <p className="mt-1 text-sm text-slate-400">
                  Protocol: <strong className="text-slate-200">{incident.protocol}</strong>
                  <span className="mx-2 text-slate-600">·</span>
                  Chain: <strong className="uppercase font-mono text-xs text-slate-200">{incident.chain}</strong>
                  <span className="mx-2 text-slate-600">·</span>
                  First Observed:{" "}
                  <span className="font-mono text-xs text-slate-200">
                    {formatUtcTimestamp(incident.first_observed_at)}
                  </span>
                  {incident.first_observed_block !== null &&
                    incident.first_observed_block !== undefined && (
                      <>
                        <span className="mx-2 text-slate-600">·</span>
                        Block:{" "}
                        <span className="font-mono text-xs text-slate-200 tabular-nums">
                          #{incident.first_observed_block.toLocaleString()}
                        </span>
                      </>
                    )}
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                {incident.attack_vectors.map((v) => (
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

              {/* Explicit Coverage Gap Alert */}
              {incident.coverage &&
                (incident.coverage.status !== "complete" ||
                  incident.coverage.blocks_failed > 0 ||
                  (incident.coverage.gaps?.length || 0) > 0) && (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-950/25 p-4 text-xs text-amber-100 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-semibold text-amber-300">
                        <AlertTriangle size={14} />
                        Explicit Coverage Gap Logged ({incident.coverage.status.toUpperCase()})
                      </div>
                      <span className="font-mono text-[11px] text-amber-200/80 tabular-nums">
                        {incident.coverage.blocks_observed}/{incident.coverage.blocks_attempted}{" "}
                        observed · {incident.coverage.blocks_failed} failed
                      </span>
                    </div>
                    <p className="text-amber-100/85">
                      Missing blocks or unverified external data sources prevent claiming complete
                      accounting for this record.
                    </p>
                    {incident.coverage.gaps?.length > 0 && (
                      <div className="grid gap-2 sm:grid-cols-2">
                        {incident.coverage.gaps.map((g, i) => {
                          const blk = g.block_number ?? g.block;
                          const addr = typeof g.address === "string" ? g.address : null;
                          const reason = typeof g.reason === "string" ? g.reason : "coverage_gap";
                          const detail =
                            typeof g.detail === "string"
                              ? g.detail
                              : typeof g.message === "string"
                                ? g.message
                                : null;
                          return (
                            <div
                              key={i}
                              className="rounded-md border border-amber-500/30 bg-slate-950/65 p-2.5 space-y-1"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono text-[11px] font-semibold text-amber-200">
                                  {blk !== undefined
                                    ? `Block #${Number(blk).toLocaleString()}`
                                    : addr
                                      ? shortHash(addr, 8, 6)
                                      : `Gap #${i + 1}`}
                                </span>
                                <code className="rounded border border-amber-500/30 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                                  {reason}
                                </code>
                              </div>
                              {detail && (
                                <p className="text-[11px] leading-relaxed text-amber-100/80">
                                  {detail}
                                </p>
                              )}
                              {addr && (
                                <p className="font-mono text-[10px] text-slate-400 break-all">
                                  {addr}
                                </p>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                    <details className="pt-1">
                      <summary className="cursor-pointer font-mono text-[10px] text-amber-300/80 hover:text-amber-200">
                        View Raw Coverage JSON
                      </summary>
                      <pre className="obs-scroll mt-1.5 max-h-40 overflow-auto rounded border border-slate-800 bg-slate-950/80 p-2 font-mono text-[10px] text-slate-300">
                        {JSON.stringify(incident.coverage, null, 2)}
                      </pre>
                    </details>
                  </div>
                )}
            </section>

            {/* Financial Impact & Dual-Accounting Reconciliation */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Coins size={16} className="text-emerald-400" />
                  <h2 className="text-sm font-semibold text-slate-100">
                    Financial Impact &amp; Dual-Accounting Summary
                  </h2>
                </div>
                {recon && (
                  <span
                    className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${
                      recon.status === "reconciled"
                        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                        : recon.status === "discrepancy_detected"
                          ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                          : "border-amber-500/40 bg-amber-500/15 text-amber-300"
                    }`}
                  >
                    Reconciliation: {recon.status.replaceAll("_", " ")}
                  </span>
                )}
              </div>

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    Confirmed Loss (Exact)
                  </div>
                  <div className="mt-1 font-mono text-xl font-bold text-rose-300 tabular-nums">
                    {formatExactUsd(fin?.confirmed_loss_usd_exact)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    Recovered Funds (Exact)
                  </div>
                  <div className="mt-1 font-mono text-xl font-bold text-emerald-300 tabular-nums">
                    {formatExactUsd(fin?.recovered_usd_exact)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    Net Realized Loss
                  </div>
                  <div className="mt-1 font-mono text-xl font-bold text-slate-100 tabular-nums">
                    {formatExactUsd(fin?.net_loss_usd_exact)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    Uncertain Exposure
                  </div>
                  <div className="mt-1 font-mono text-xl font-bold text-amber-300 tabular-nums">
                    {formatExactUsd(fin?.uncertain_exposure_usd_exact)}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  Conservation check:
                  <strong
                    className={
                      recon?.conservation_ok === true
                        ? "text-emerald-300"
                        : recon?.conservation_ok === false
                          ? "text-rose-300"
                          : "text-amber-300"
                    }
                  >
                    {recon?.conservation_ok === true
                      ? "PASS (exact integer balance)"
                      : recon?.conservation_ok === false
                        ? "FAILED"
                        : "Not supplied / incomplete"}
                  </strong>
                </span>
              </div>

              {fin?.accounting_conventions &&
                Object.keys(fin.accounting_conventions).length > 0 && (() => {
                  const conv = fin.accounting_conventions;
                  const fifo =
                    conv.fifo && typeof conv.fifo === "object"
                      ? (conv.fifo as Record<string, unknown>)
                      : null;
                  const haircut =
                    conv.haircut && typeof conv.haircut === "object"
                      ? (conv.haircut as Record<string, unknown>)
                      : null;
                  const scalarEntries = Object.entries(conv).filter(
                    ([k, v]) =>
                      k !== "fifo" &&
                      k !== "haircut" &&
                      k !== "conservation_ok" &&
                      (typeof v === "string" || typeof v === "number" || typeof v === "boolean"),
                  );
                  return (
                    <div className="space-y-2.5 rounded-lg border border-slate-800/90 bg-slate-950/60 p-3.5">
                      <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Accounting Conventions &amp; Method Comparison
                      </div>
                      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                        {fifo && (
                          <div className="rounded-md border border-sky-500/25 bg-sky-950/15 p-2.5 text-xs">
                            <div className="flex items-center justify-between">
                              <span className="font-mono text-[10px] font-semibold uppercase text-sky-300">
                                FIFO Method
                              </span>
                              <span
                                className={`font-mono text-[10px] ${
                                  fifo.conserved === true ? "text-emerald-300" : "text-amber-300"
                                }`}
                              >
                                {fifo.conserved === true ? "CONSERVED" : String(fifo.conserved ?? "—")}
                              </span>
                            </div>
                            {fifo.labeled_terminal_share !== undefined && (
                              <div className="mt-1 font-mono text-sm font-semibold text-slate-100 tabular-nums">
                                Share: {String(fifo.labeled_terminal_share)}
                              </div>
                            )}
                          </div>
                        )}
                        {haircut && (
                          <div className="rounded-md border border-indigo-500/25 bg-indigo-950/15 p-2.5 text-xs">
                            <div className="flex items-center justify-between">
                              <span className="font-mono text-[10px] font-semibold uppercase text-indigo-300">
                                Haircut Method
                              </span>
                              <span
                                className={`font-mono text-[10px] ${
                                  haircut.conserved === true ? "text-emerald-300" : "text-amber-300"
                                }`}
                              >
                                {haircut.conserved === true ? "CONSERVED" : String(haircut.conserved ?? "—")}
                              </span>
                            </div>
                            {haircut.labeled_terminal_share !== undefined && (
                              <div className="mt-1 font-mono text-sm font-semibold text-slate-100 tabular-nums">
                                Share: {String(haircut.labeled_terminal_share)}
                              </div>
                            )}
                          </div>
                        )}
                        {scalarEntries.map(([k, v]) => (
                          <div
                            key={k}
                            className="rounded-md border border-slate-800 bg-slate-900/60 p-2.5 text-xs"
                          >
                            <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                              {k.replaceAll("_", " ")}
                            </div>
                            <div className="mt-0.5 break-all font-mono text-slate-200">
                              {String(v)}
                            </div>
                          </div>
                        ))}
                      </div>
                      <details>
                        <summary className="cursor-pointer font-mono text-[10px] text-slate-500 hover:text-slate-300">
                          View Raw Conventions JSON
                        </summary>
                        <pre className="obs-scroll mt-1.5 max-h-40 overflow-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[10px] text-slate-300">
                          {JSON.stringify(conv, null, 2)}
                        </pre>
                      </details>
                    </div>
                  );
                })()}

              {fin?.native_amounts && fin.native_amounts.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {fin.native_amounts.map((amt, idx) => (
                    <div
                      key={idx}
                      className="rounded border border-slate-800 bg-slate-900/70 px-2.5 py-1 font-mono text-[11px] text-slate-200"
                    >
                      {amt.formatted_amount || amt.raw_amount}{" "}
                      <span className="text-sky-300">{amt.symbol || amt.asset || "UNITS"}</span>
                    </div>
                  ))}
                </div>
              )}

              {fin?.uncertainty_notes && fin.uncertainty_notes.length > 0 && (
                <ul className="space-y-1 rounded-lg border border-slate-800/90 bg-slate-950/60 p-3 text-xs text-amber-200/90">
                  {fin.uncertainty_notes.map((note, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <AlertTriangle size={13} className="mt-0.5 shrink-0 text-amber-400" />
                      <span>{note}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {/* Interactive Temporal Knowledge Graph */}
            <TemporalGraphPanel
              incidentId={incident.incident_id}
              initialGraph={graph}
              refreshKey={graphRefreshKey}
              onAsOfChange={handleAsOfChange}
            />

            {/* Evidence-Grounded Investigator Panel */}
            <section className="obs-panel overflow-hidden">
              <div className="border-b border-slate-800/90 bg-slate-900/60 px-5 py-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Scale size={16} className="text-indigo-400" />
                      <h2 className="text-sm font-semibold text-slate-100">
                        Evidence-Grounded Investigator Brief
                      </h2>
                      {brief && (
                        <span className="font-mono text-[10px] text-slate-500">
                          {brief.version} · pin {shortHash(brief.brief_sha256, 6, 4)}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">
                      Strictly separates primary verified facts, analytical inferences, conflicting
                      or unsupported claims, and explicit abstentions.
                    </p>
                  </div>
                  {cal && (
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <span className="rounded border border-slate-800 bg-slate-950 px-2 py-1 text-emerald-300">
                        citations {cal.citation_coverage_pct}%
                      </span>
                      <span
                        className={`rounded border px-2 py-1 ${
                          cal.abstention_triggered
                            ? "border-amber-500/35 bg-amber-500/10 text-amber-300"
                            : "border-slate-800 bg-slate-950 text-slate-400"
                        }`}
                      >
                        abstention={String(cal.abstention_triggered)}
                      </span>
                    </div>
                  )}
                </div>

                {/* 4 Investigator Tabs */}
                <div className="mt-4 flex flex-wrap gap-1.5">
                  {[
                    {
                      id: "facts" as InvestigatorTab,
                      label: "Verified Facts",
                      count: brief?.verified_facts?.length || 0,
                      icon: CheckCircle2,
                      activeCls: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
                    },
                    {
                      id: "inferences" as InvestigatorTab,
                      label: "Analytical Inferences",
                      count: brief?.inferences?.length || 0,
                      icon: Sparkles,
                      activeCls: "border-indigo-500/40 bg-indigo-500/15 text-indigo-200",
                    },
                    {
                      id: "conflicts" as InvestigatorTab,
                      label: "Conflicting & Unsupported",
                      count: conflictAndUnsupportedCount,
                      icon: MessageSquareWarning,
                      activeCls: "border-rose-500/40 bg-rose-500/15 text-rose-200",
                    },
                    {
                      id: "unknowns" as InvestigatorTab,
                      label: "Explicit Unknowns",
                      count: brief?.explicit_unknowns?.length || 0,
                      icon: HelpCircle,
                      activeCls: "border-amber-500/40 bg-amber-500/15 text-amber-200",
                    },
                  ].map(({ id, label, count, icon: Icon, activeCls }) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setInvTab(id)}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                        invTab === id
                          ? activeCls
                          : "border-slate-800 bg-slate-950/60 text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      <Icon size={13} />
                      {label}
                      <span className="rounded bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
                        {count}
                      </span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)] divide-y lg:divide-y-0 lg:divide-x divide-slate-800/90">
                {/* Active Brief Section */}
                <div className="p-5 space-y-3">
                  {invTab === "facts" && (
                    <>
                      {brief?.verified_facts?.length ? (
                        brief.verified_facts.map((fact) => (
                          <article
                            key={fact.fact_id}
                            className="rounded-lg border border-emerald-500/20 bg-emerald-950/10 p-3.5 text-xs space-y-1.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <code className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                                  {fact.fact_id}
                                </code>
                                <span className="font-mono text-[10px] uppercase text-slate-400">
                                  {fact.fact_type}
                                </span>
                              </div>
                              <span className="font-mono text-[10px] text-slate-500">
                                {formatUtcTimestamp(fact.observed_at)}
                              </span>
                            </div>
                            <p className="text-slate-100 leading-relaxed">{fact.statement}</p>
                            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                              <span>Source: {fact.source}</span>
                              {fact.evidence_ids.map((eid) => (
                                <code
                                  key={eid}
                                  className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-sky-300"
                                >
                                  {eid}
                                </code>
                              ))}
                            </div>
                          </article>
                        ))
                      ) : (
                        <p className="text-xs text-slate-500">
                          No primary on-chain or static observations attached yet.
                        </p>
                      )}
                    </>
                  )}

                  {invTab === "inferences" && (
                    <>
                      {brief?.inferences?.length ? (
                        brief.inferences.map((inf) => (
                          <article
                            key={inf.inference_id}
                            className="rounded-lg border border-indigo-500/25 bg-indigo-950/10 p-3.5 text-xs space-y-1.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <code className="rounded bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-300">
                                {inf.inference_id}
                              </code>
                              <span className="font-mono text-[11px] text-indigo-200 tabular-nums">
                                Confidence {Math.round(inf.confidence * 100)}%
                              </span>
                            </div>
                            <p className="text-slate-100 leading-relaxed">{inf.statement}</p>
                            <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-slate-400">
                              <span>Cites:</span>
                              {inf.supporting_fact_ids.length > 0 ? (
                                inf.supporting_fact_ids.map((fid) => (
                                  <code
                                    key={fid}
                                    className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-emerald-300"
                                  >
                                    {fid}
                                  </code>
                                ))
                              ) : (
                                <span className="text-amber-300">No primary facts cited</span>
                              )}
                            </div>
                            {inf.uncertainty_reasons?.length > 0 && (
                              <p className="text-[11px] text-amber-300/85">
                                Uncertainty: {inf.uncertainty_reasons.join(" · ")}
                              </p>
                            )}
                          </article>
                        ))
                      ) : (
                        <p className="text-xs text-slate-500">No analytical inferences generated.</p>
                      )}
                    </>
                  )}

                  {invTab === "conflicts" && (
                    <div className="space-y-4">
                      {brief?.conflicting_claims?.length ? (
                        <div className="space-y-2.5">
                          <h4 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-rose-300">
                            Contradictions Caught ({brief.conflicting_claims.length})
                          </h4>
                          {brief.conflicting_claims.map((c) => (
                            <article
                              key={c.conflict_id}
                              className="rounded-lg border border-rose-500/35 bg-rose-950/20 p-3.5 text-xs space-y-1.5"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex items-center gap-2">
                                  <code className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                                    {c.conflict_id}
                                  </code>
                                  <span className="font-mono text-[10px] uppercase text-rose-200">
                                    field: {c.field}
                                  </span>
                                </div>
                                <span className="font-mono text-[10px] text-slate-400">
                                  Δ {c.discrepancy}
                                </span>
                              </div>
                              <p className="text-rose-100 leading-relaxed">{c.explanation}</p>
                              <div className="grid gap-2 pt-1 sm:grid-cols-2 font-mono text-[11px]">
                                <div className="rounded border border-rose-500/25 bg-slate-950/70 p-2">
                                  <span className="block text-[9px] text-rose-400 uppercase">
                                    Claimed ({c.claim_source})
                                  </span>
                                  <span className="text-rose-200 break-all">{c.claimed_value}</span>
                                </div>
                                <div className="rounded border border-emerald-500/25 bg-slate-950/70 p-2">
                                  <span className="block text-[9px] text-emerald-400 uppercase">
                                    Authoritative Record
                                  </span>
                                  <span className="text-emerald-200 break-all">
                                    {c.authoritative_value}
                                  </span>
                                </div>
                              </div>
                            </article>
                          ))}
                        </div>
                      ) : null}

                      {brief?.unsupported_claims?.length ? (
                        <div className="space-y-2.5">
                          <h4 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                            Unsupported Claims ({brief.unsupported_claims.length})
                          </h4>
                          {brief.unsupported_claims.map((u) => (
                            <article
                              key={u.evidence_id}
                              className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3.5 text-xs space-y-1"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <code className="font-mono text-[10px] text-amber-300">
                                  {u.evidence_id}
                                </code>
                                <span className="font-mono text-[10px] text-slate-400">
                                  {u.source}
                                </span>
                              </div>
                              <p className="text-slate-100">{u.summary}</p>
                              <p className="text-[11px] text-amber-200/90">{u.reason}</p>
                            </article>
                          ))}
                        </div>
                      ) : null}

                      {!brief?.conflicting_claims?.length && !brief?.unsupported_claims?.length && (
                        <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/10 p-4 text-xs text-emerald-200 flex items-center gap-2">
                          <ShieldCheck size={15} />
                          No conflicting or unsupported external claims recorded. Try submitting a
                          rumor on the right to see live discrepancy detection!
                        </div>
                      )}
                    </div>
                  )}

                  {invTab === "unknowns" && (
                    <>
                      {brief?.explicit_unknowns?.length ? (
                        brief.explicit_unknowns.map((unk) => (
                          <article
                            key={unk.unknown_id}
                            className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-3.5 text-xs space-y-1"
                          >
                            <div className="flex items-center gap-2">
                              <code className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                                {unk.unknown_id}
                              </code>
                              <span className="font-mono text-[10px] uppercase tracking-wider text-amber-200">
                                {unk.category.replaceAll("_", " ")}
                              </span>
                            </div>
                            <p className="text-slate-100">{unk.description}</p>
                            <p className="text-[11px] text-slate-400">Impact: {unk.impact}</p>
                          </article>
                        ))
                      ) : (
                        <p className="text-xs text-slate-500">No explicit unknowns flagged.</p>
                      )}
                    </>
                  )}
                </div>

                {/* Interactive Live Reconciliation Form */}
                <div className="bg-slate-950/45 p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
                      <FilePlus2 size={14} className="text-sky-400" />
                      Submit Claim / Evidence Live
                    </h3>
                    <button
                      type="button"
                      onClick={loadRumorPreset}
                      className="rounded border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-[10px] font-semibold text-rose-300 hover:bg-rose-500/20"
                    >
                      Load $900M Rumor Test
                    </button>
                  </div>

                  <div className="inline-flex w-full rounded-lg border border-slate-800 bg-slate-950 p-0.5">
                    <button
                      type="button"
                      onClick={() => setSubmitMode("claim")}
                      className={`flex-1 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                        submitMode === "claim"
                          ? "bg-sky-500/20 text-sky-200"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Reconcile Claim
                    </button>
                    <button
                      type="button"
                      onClick={() => setSubmitMode("evidence")}
                      className={`flex-1 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                        submitMode === "evidence"
                          ? "bg-emerald-500/20 text-emerald-200"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Append Evidence
                    </button>
                  </div>

                  <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3 text-xs">
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-400">Summary *</label>
                      <textarea
                        rows={2}
                        value={claimSummary}
                        onChange={(e) => setClaimSummary(e.target.value)}
                        placeholder={
                          submitMode === "claim"
                            ? "e.g., Twitter thread claims $900M lost"
                            : "e.g., Verified trace shows recovery transfer to multisig"
                        }
                        className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                      />
                    </div>

                    <div className="grid gap-2.5 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-400">Source *</label>
                        <input
                          type="text"
                          value={claimSource}
                          onChange={(e) => setClaimSource(e.target.value)}
                          placeholder="https://... or social://..."
                          className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-400">Fact Type</label>
                        <select
                          value={claimFactType}
                          onChange={(e) => setClaimFactType(e.target.value as FactType)}
                          className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
                        >
                          <option value="external_claim">external_claim</option>
                          <option value="on_chain_fact">on_chain_fact</option>
                          <option value="static_observation">static_observation</option>
                          <option value="analyst_inference">analyst_inference</option>
                        </select>
                      </div>
                    </div>

                    {submitMode === "claim" ? (
                      <>
                        <div className="grid gap-2.5 sm:grid-cols-2">
                          <div>
                            <label className="mb-1 block text-[11px] text-slate-400">
                              Claimed Loss USD (exact)
                            </label>
                            <input
                              type="text"
                              value={claimedLoss}
                              onChange={(e) => setClaimedLoss(e.target.value)}
                              placeholder="e.g., 900000000.00"
                              className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                            />
                          </div>
                          <div>
                            <label className="mb-1 block text-[11px] text-slate-400">
                              Claimed Status
                            </label>
                            <input
                              type="text"
                              value={claimedStatus}
                              onChange={(e) => setClaimedStatus(e.target.value)}
                              placeholder="confirmed / resolved"
                              className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                            />
                          </div>
                        </div>
                        <div className="grid gap-2.5 sm:grid-cols-2">
                          <div>
                            <label className="mb-1 block text-[11px] text-slate-400">
                              Claimed Attribution
                            </label>
                            <input
                              type="text"
                              value={claimedAttribution}
                              onChange={(e) => setClaimedAttribution(e.target.value)}
                              placeholder="Optional entity name"
                              className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                            />
                          </div>
                          <div>
                            <label className="mb-1 block text-[11px] text-slate-400">
                              Cited Evidence IDs
                            </label>
                            <input
                              type="text"
                              value={evidenceRefsInput}
                              onChange={(e) => setEvidenceRefsInput(e.target.value)}
                              placeholder="ev-001, ev-002 (leave blank for rumor)"
                              className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                            />
                          </div>
                        </div>
                      </>
                    ) : (
                      <div className="grid gap-2.5 sm:grid-cols-2">
                        <div>
                          <label className="mb-1 block text-[11px] text-slate-400">
                            Evidence Kind
                          </label>
                          <select
                            value={evKind}
                            onChange={(e) => setEvKind(e.target.value)}
                            className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
                          >
                            <option value="on_chain_trace">on_chain_trace</option>
                            <option value="accounting_report">accounting_report</option>
                            <option value="recovery_event">recovery_event</option>
                            <option value="external_disclosure">external_disclosure</option>
                          </select>
                        </div>
                        <div>
                          <label className="mb-1 block text-[11px] text-slate-400">
                            Update Status (optional)
                          </label>
                          <select
                            value={evNewStatus}
                            onChange={(e) => setEvNewStatus(e.target.value as "" | IncidentStatus)}
                            className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
                          >
                            <option value="">Keep current ({incident.status})</option>
                            <option value="investigating">investigating</option>
                            <option value="confirmed">confirmed</option>
                            <option value="disputed">disputed</option>
                            <option value="mitigated">mitigated</option>
                            <option value="resolved">resolved</option>
                          </select>
                        </div>
                      </div>
                    )}

                    <div>
                      <label className="mb-1 block text-[11px] text-slate-400">Actor</label>
                      <input
                        type="text"
                        value={claimActor}
                        onChange={(e) => setClaimActor(e.target.value)}
                        className="w-full rounded-lg border border-slate-700/90 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-sky-400 disabled:opacity-50"
                    >
                      <Send size={13} />
                      {submitting
                        ? "Reconciling & Updating Pin…"
                        : submitMode === "claim"
                          ? "Submit Claim for Live Reconciliation"
                          : "Append Pinned Evidence & Revision"}
                    </button>

                    {submitFeedback && (
                      <div
                        className={`rounded-lg border p-2.5 text-[11px] ${
                          submitFeedback.tone === "error"
                            ? "border-rose-500/40 bg-rose-950/30 text-rose-200"
                            : submitFeedback.tone === "warn"
                              ? "border-amber-500/40 bg-amber-950/30 text-amber-200"
                              : "border-emerald-500/40 bg-emerald-950/30 text-emerald-200"
                        }`}
                      >
                        {submitFeedback.message}
                      </div>
                    )}
                  </form>
                </div>
              </div>
            </section>

            {/* Defensible Action Playbook */}
            <DefensePlaybookPanel
              plan={incident.defensive_plan}
              contextTitle={`${incident.title} (${incident.incident_id})`}
            />

            {/* Append-Only Revision & Correction History */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <GitCommitHorizontal size={16} className="text-sky-400" />
                  <h2 className="text-sm font-semibold text-slate-100">
                    Append-Only Revision &amp; Correction History
                  </h2>
                </div>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {incident.revisions.length} revision(s)
                </span>
              </div>

              <div className="space-y-3 border-l border-slate-800 pl-4">
                {[...incident.revisions].reverse().map((rev) => (
                  <article
                    key={rev.revision_id}
                    className="relative rounded-lg border border-slate-800 bg-slate-950/60 p-3.5 text-xs space-y-1.5"
                  >
                    <span className="absolute -left-[21px] top-4 h-2.5 w-2.5 rounded-full border border-sky-400 bg-[#06090f]" />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <code className="rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-300">
                          {rev.revision_id}
                        </code>
                        <span className="font-mono text-[11px] text-slate-300">{rev.actor}</span>
                      </div>
                      <span className="font-mono text-[10px] text-slate-500">
                        {formatUtcTimestamp(rev.timestamp)}
                      </span>
                    </div>
                    <p className="text-slate-100">{rev.reason}</p>
                    <div className="flex flex-wrap items-center gap-2 text-[10px]">
                      {rev.record_sha256 && (
                        <span className="inline-flex items-center gap-1 rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-emerald-300">
                          <ShieldAlert size={10} />
                          {shortHash(rev.record_sha256, 8, 6)}
                        </span>
                      )}
                      {rev.evidence_refs?.map((ref) => (
                        <code
                          key={ref}
                          className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-slate-300"
                        >
                          {ref}
                        </code>
                      ))}
                    </div>
                    {rev.changes && Object.keys(rev.changes).length > 0 && (
                      <pre className="obs-scroll overflow-x-auto rounded border border-slate-800/80 bg-slate-900/60 p-2 font-mono text-[10px] text-slate-300">
                        {JSON.stringify(rev.changes, null, 2)}
                      </pre>
                    )}
                  </article>
                ))}
              </div>
            </section>
          </>
        ) : null}
      </main>
    </div>
  );
}
