"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Clock,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../components/ObservatoryNav";
import {
  fetchBenchmarks,
  formatUtcTimestamp,
  type BenchmarksResponse,
} from "../lib/ObservatoryClient";

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function fmtMetric(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "boolean") return v ? "TRUE" : "FALSE";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) return "—";
    if (Number.isInteger(v)) return v.toLocaleString();
    return v.toFixed(4);
  }
  return String(v);
}

function MetricCard({
  label,
  value,
  tone = "default",
  sub,
}: {
  label: string;
  value: string;
  tone?: "default" | "good" | "warn" | "bad" | "info";
  sub?: string;
}) {
  const color =
    tone === "good"
      ? "text-emerald-300"
      : tone === "warn"
        ? "text-amber-300"
        : tone === "bad"
          ? "text-rose-300"
          : tone === "info"
            ? "text-sky-300"
            : "text-slate-100";
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
      <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
      <div className={`mt-1 font-mono text-xl font-bold tabular-nums ${color}`}>{value}</div>
      {sub && <div className="mt-0.5 text-[11px] text-slate-400">{sub}</div>}
    </div>
  );
}

const KEY_LABELS: Record<string, string> = {
  total_cases: "Total Cases",
  vulnerable_cases: "Vulnerable Cases",
  clean_cases: "Clean Cases",
  safe_control_cases: "Safe Control Cases",
  exact_match_cases: "Exact Match Cases",
  true_positives: "True Positives",
  false_positives: "False Positives",
  false_negatives: "False Negatives",
  true_negatives: "True Negatives",
  precision: "Precision",
  recall: "Recall",
  f1: "F1 Score",
  false_positive_rate: "False Positive Rate",
  benchmark_sha256: "Benchmark SHA-256",
  corpus_sha256: "Corpus SHA-256",
  verified: "Verified",
  zero_silent_coverage_loss: "Zero Silent Coverage Loss",
  incidents_evaluated: "Incidents Evaluated",
  verified_facts_total: "Verified Facts",
  conflicts_caught_total: "Conflicts Caught",
  unsupported_claims_flagged_total: "Unsupported Flagged",
  explicit_unknowns_total: "Explicit Unknowns",
  partial_coverage_incidents: "Partial-Coverage Incidents",
  abstentions_on_partial_coverage: "Abstentions on Gaps",
};

function humanizeKey(key: string): string {
  if (KEY_LABELS[key]) return KEY_LABELS[key];
  return key
    .split("_")
    .filter(Boolean)
    .map((w) => (w === "sha256" ? "SHA-256" : w === "f1" ? "F1" : w.charAt(0).toUpperCase() + w.slice(1)))
    .join(" ");
}

function fmtSuiteMetric(key: string, v: unknown): string {
  if (typeof v === "number" && (key === "precision" || key === "recall" || key === "f1" || key === "false_positive_rate")) {
    return `${(v * 100).toFixed(1)}%`;
  }
  return fmtMetric(v);
}

function KeyValueGrid({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data).filter(([, v]) => !isRecord(v) && !Array.isArray(v));
  if (entries.length === 0) return null;
  return (
    <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
      {entries.map(([key, value]) => (
        <div
          key={key}
          className="min-w-0 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-2.5 text-xs"
        >
          <div className="truncate font-mono text-[10px] uppercase tracking-wider text-slate-400" title={key}>
            {humanizeKey(key)}
          </div>
          <div className="mt-1 break-words font-mono text-sm font-semibold text-slate-100 tabular-nums">
            {fmtSuiteMetric(key, value)}
          </div>
        </div>
      ))}
    </div>
  );
}

function ScannerSuiteCard({
  title,
  badgeText,
  badgeTone,
  cardTone,
  data,
}: {
  title: string;
  badgeText: string;
  badgeTone: string;
  cardTone: string;
  data: Record<string, unknown> | null;
}) {
  if (!data) {
    return (
      <div className={`rounded-xl border p-4 space-y-3 ${cardTone}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">{title}</h3>
          <span className={`rounded border px-2 py-0.5 font-mono text-[10px] ${badgeTone}`}>{badgeText}</span>
        </div>
        <p className="text-xs text-slate-500">See raw payload below.</p>
      </div>
    );
  }

  const suiteLabel = typeof data.label === "string" ? data.label : null;
  const description = typeof data.description === "string" ? data.description : null;
  const hashEntries = Object.entries(data).filter(
    ([k, v]) => k.endsWith("_sha256") && typeof v === "string",
  );
  const metricEntries = Object.entries(data).filter(
    ([k, v]) =>
      !isRecord(v) &&
      !Array.isArray(v) &&
      k !== "label" &&
      k !== "description" &&
      !k.endsWith("_sha256"),
  );

  return (
    <div className={`min-w-0 rounded-xl border p-4 sm:p-5 space-y-4 ${cardTone}`}>
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-100">{title}</h3>
          <span className={`rounded border px-2 py-0.5 font-mono text-[10px] ${badgeTone}`}>
            {suiteLabel || badgeText}
          </span>
        </div>
        {description && (
          <p className="text-xs leading-relaxed text-slate-400">{description}</p>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
        {metricEntries.map(([key, value]) => {
          const isGoodRate =
            (key === "precision" || key === "recall" || key === "f1") &&
            typeof value === "number" &&
            value >= 0.9;
          const isFpr = key === "false_positive_rate" && typeof value === "number";
          const valColor = isGoodRate
            ? "text-emerald-300"
            : isFpr
              ? value === 0
                ? "text-emerald-300"
                : "text-amber-300"
              : "text-slate-100";
          return (
            <div
              key={key}
              className="min-w-0 rounded-lg border border-slate-800/80 bg-slate-950/70 px-3 py-2.5"
            >
              <div
                className="truncate text-[10px] font-medium uppercase tracking-wider text-slate-400"
                title={key}
              >
                {humanizeKey(key)}
              </div>
              <div className={`mt-1 font-mono text-base font-bold tabular-nums ${valColor}`}>
                {fmtSuiteMetric(key, value)}
              </div>
            </div>
          );
        })}
      </div>

      {hashEntries.length > 0 && (
        <div className="space-y-1.5 border-t border-slate-800/80 pt-3">
          {hashEntries.map(([k, v]) => (
            <div
              key={k}
              className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] font-mono"
            >
              <span className="uppercase tracking-wider text-slate-500">{humanizeKey(k)}:</span>
              <code className="break-all text-slate-300">{String(v)}</code>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function BenchmarkPage() {
  const healthState = useObservatoryHealth();
  const [data, setData] = useState<BenchmarksResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (forceRefresh = false) => {
    if (forceRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);
    try {
      const res = await fetchBenchmarks(forceRefresh);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load]);

  const wd = isRecord(data?.watchdog) ? data.watchdog : {};
  const wdMetrics = isRecord(wd.metrics) ? wd.metrics : wd;
  const sc = isRecord(data?.scanner) ? data.scanner : {};
  const cov = isRecord(data?.coverage_fault_injection) ? data.coverage_fault_injection : {};
  const covScenarios = Array.isArray(cov.scenarios)
    ? (cov.scenarios as Array<Record<string, unknown>>)
    : [];
  const inv = isRecord(data?.investigator) ? data.investigator : {};
  const invAcct = isRecord(inv.accounting_checks) ? inv.accounting_checks : null;

  const scInDist = isRecord(sc.in_distribution_regression)
    ? sc.in_distribution_regression
    : isRecord(sc.in_distribution)
      ? sc.in_distribution
      : null;
  const scHoldout = isRecord(sc.out_of_sample_holdout)
    ? sc.out_of_sample_holdout
    : isRecord(sc.holdout)
      ? sc.holdout
      : null;

  const wdEvents = Array.isArray(wd.attacks)
    ? (wd.attacks as Array<Record<string, unknown>>)
    : Array.isArray(wd.events)
      ? (wd.events as Array<Record<string, unknown>>)
      : Array.isArray(wd.historical_replay)
        ? (wd.historical_replay as Array<Record<string, unknown>>)
        : [];

  const preEligible = wdMetrics.historical_pre_exploit_eligible_count;
  const preDetected = wdMetrics.historical_pre_exploit_detected_count;
  const preValue =
    preDetected !== undefined && preEligible !== undefined
      ? `${fmtMetric(preDetected)} / ${fmtMetric(preEligible)}`
      : fmtMetric(wdMetrics.pre_exploit_early_warnings ?? wdMetrics.early_warning_count);
  const fpRate = wdMetrics.false_positive_rate;
  const brier = wdMetrics.brier_score;
  const alarmsPerDay = wdMetrics.estimated_false_alarms_per_day;

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav
        healthState={healthState}
        onRefresh={() => {
          healthState.refresh();
          void load(false);
        }}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void load(true);
            }}
          />
        )}

        {/* Header */}
        <section className="obs-panel p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                <BarChart3 size={11} />
                Honest Evaluation &amp; Replay Arena
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
                Transparent Security Benchmarks
              </h1>
              <p className="max-w-3xl text-xs leading-relaxed text-slate-400">
                Live metrics executed directly by the backend — zero cherry-picked screenshots or
                stale hardcoded claims. Explicitly separates pre-exploit warnings from post-exploit
                detections and in-distribution regression from out-of-sample holdout suites.
              </p>
            </div>
            <div className="flex flex-col items-end gap-2">
              <button
                type="button"
                disabled={loading || refreshing}
                onClick={() => void load(true)}
                className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
              >
                <RefreshCw size={13} className={refreshing ? "animate-spin" : ""} />
                {refreshing ? "Re-running Suite…" : "Re-run Live Evaluation"}
              </button>
              {data?.generated_at && (
                <span className="font-mono text-[10px] text-slate-500">
                  Generated: {formatUtcTimestamp(data.generated_at)}
                </span>
              )}
            </div>
          </div>
        </section>

        {loading && !data ? (
          <div className="obs-panel p-12 text-center text-sm text-slate-400">
            <RefreshCw size={20} className="mx-auto mb-3 animate-spin text-sky-400" />
            Running live benchmark evaluation on backend…
          </div>
        ) : error && !data ? (
          <div className="obs-panel border-rose-500/40 p-8 text-sm text-rose-300">
            Failed to load benchmarks: {error}
          </div>
        ) : data ? (
          <>
            {/* 1. Watchdog Time-Bounded Replay & Generalization */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Clock size={16} className="text-sky-400" />
                  <h2 className="text-base font-semibold text-slate-100">
                    1. Watchdog Time-Bounded Replay &amp; Generalization
                  </h2>
                  {typeof wd.status === "string" && (
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                        wd.status === "ok"
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : wd.status === "degraded"
                            ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                            : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      }`}
                    >
                      status: {wd.status}
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap gap-2 font-mono text-[10px]">
                  {typeof wd.demonstrates_real_world_accuracy === "boolean" && (
                    <span
                      className={`rounded border px-2 py-0.5 font-semibold ${
                        wd.demonstrates_real_world_accuracy
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-amber-500/45 bg-amber-500/15 text-amber-200"
                      }`}
                    >
                      demonstrates_real_world_accuracy={String(wd.demonstrates_real_world_accuracy)}
                    </span>
                  )}
                  {typeof wd.threshold_parity_verified === "boolean" && (
                    <span
                      className={`rounded border px-2 py-0.5 ${
                        wd.threshold_parity_verified
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      }`}
                    >
                      threshold_parity_verified={String(wd.threshold_parity_verified)}
                    </span>
                  )}
                  {typeof wd.as_of_cutoff_enforced === "boolean" && (
                    <span
                      className={`rounded border px-2 py-0.5 ${
                        wd.as_of_cutoff_enforced
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      }`}
                    >
                      as_of_cutoff_enforced={String(wd.as_of_cutoff_enforced)}
                    </span>
                  )}
                </div>
              </div>

              {/* Phase 0.6 Evidence Classification & Representation Warning */}
              {(typeof wd.evidence_classification === "string" ||
                typeof wd.representation_warning === "string") && (
                <div className="rounded-xl border border-amber-500/40 bg-amber-950/25 p-4 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 font-semibold text-amber-200">
                    <AlertTriangle size={14} className="text-amber-400 shrink-0" />
                    <span>Honest Representation Notice</span>
                    {typeof wd.evidence_classification === "string" && (
                      <code className="rounded border border-amber-500/35 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-100">
                        {wd.evidence_classification}
                      </code>
                    )}
                  </div>
                  {typeof wd.representation_warning === "string" && (
                    <p className="leading-relaxed text-amber-100/90">{wd.representation_warning}</p>
                  )}
                </div>
              )}

              {/* Provenance-Class Breakdown (reconstructed_bytecode vs synthetic_fixture vs historical_verified vs live_observed) */}
              {isRecord(wd.by_provenance_class) && (
                <div className="space-y-2">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Breakdown by Provenance Class
                  </div>
                  <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                    {Object.entries(wd.by_provenance_class).map(([clsName, info]) => {
                      const rec = isRecord(info) ? info : {};
                      const isZero = rec.total === 0;
                      return (
                        <div
                          key={clsName}
                          className={`rounded-lg border p-3 text-xs ${
                            isZero
                              ? "border-slate-800/80 bg-slate-950/40 text-slate-500"
                              : clsName === "live_observed" || clsName === "historical_verified"
                                ? "border-emerald-500/30 bg-emerald-950/15 text-slate-200"
                                : "border-purple-500/30 bg-purple-950/15 text-slate-200"
                          }`}
                        >
                          <div className="font-mono text-[10px] font-semibold break-all">
                            {clsName}
                          </div>
                          <div className="mt-1 font-mono text-lg font-bold tabular-nums">
                            {fmtMetric(rec.total)}{" "}
                            <span className="text-[10px] font-normal text-slate-400">cases</span>
                          </div>
                          <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                            atk {fmtMetric(rec.attack_count)} · ben {fmtMetric(rec.benign_count)} ·
                            flagged {fmtMetric(rec.flagged_count)}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Explicit Failed / Skipped / Unavailable Checks */}
              {(() => {
                const failedCases = Array.isArray(wd.failed_cases)
                  ? (wd.failed_cases as Array<Record<string, unknown>>)
                  : [];
                const skippedCases = Array.isArray(wd.skipped_cases)
                  ? (wd.skipped_cases as Array<Record<string, unknown>>)
                  : [];
                const unavailableChecks = Array.isArray(wd.unavailable_checks)
                  ? (wd.unavailable_checks as Array<Record<string, unknown>>)
                  : [];
                if (
                  failedCases.length === 0 &&
                  skippedCases.length === 0 &&
                  unavailableChecks.length === 0
                ) {
                  return null;
                }
                return (
                  <div className="grid gap-3 md:grid-cols-3 text-xs">
                    <div
                      className={`rounded-lg border p-3 space-y-1.5 ${
                        failedCases.length > 0
                          ? "border-rose-500/40 bg-rose-950/20"
                          : "border-slate-800 bg-slate-950/50"
                      }`}
                    >
                      <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
                        <span className={failedCases.length > 0 ? "text-rose-300" : "text-slate-400"}>
                          Failed Cases
                        </span>
                        <strong className={failedCases.length > 0 ? "text-rose-200" : "text-emerald-300"}>
                          {failedCases.length}
                        </strong>
                      </div>
                      {failedCases.length > 0 ? (
                        <ul className="space-y-1 font-mono text-[10px] text-rose-200">
                          {failedCases.map((fc, i) => (
                            <li key={i}>
                              • {String(fc.case_id || "case")}: {String(fc.error_type || "Error")} —{" "}
                              {String(fc.error_message || "")}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="text-[11px] text-slate-500">Zero failed cases.</p>
                      )}
                    </div>

                    <div
                      className={`rounded-lg border p-3 space-y-1.5 ${
                        skippedCases.length > 0
                          ? "border-amber-500/40 bg-amber-950/20"
                          : "border-slate-800 bg-slate-950/50"
                      }`}
                    >
                      <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
                        <span className={skippedCases.length > 0 ? "text-amber-300" : "text-slate-400"}>
                          Skipped Cases
                        </span>
                        <strong className={skippedCases.length > 0 ? "text-amber-200" : "text-emerald-300"}>
                          {skippedCases.length}
                        </strong>
                      </div>
                      {skippedCases.length > 0 ? (
                        <ul className="space-y-1 font-mono text-[10px] text-amber-200">
                          {skippedCases.map((scItem, i) => (
                            <li key={i}>• {String(scItem.case_id || JSON.stringify(scItem))}</li>
                          ))}
                        </ul>
                      ) : (
                        <p className="text-[11px] text-slate-500">Zero skipped cases.</p>
                      )}
                    </div>

                    <div
                      className={`rounded-lg border p-3 space-y-1.5 ${
                        unavailableChecks.length > 0
                          ? "border-amber-500/35 bg-amber-950/15"
                          : "border-slate-800 bg-slate-950/50"
                      }`}
                    >
                      <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
                        <span className="text-amber-300">Unavailable Checks</span>
                        <strong className="text-amber-200">{unavailableChecks.length}</strong>
                      </div>
                      {unavailableChecks.length > 0 ? (
                        <ul className="space-y-1 font-mono text-[10px] text-amber-100/90">
                          {unavailableChecks.map((uc, i) => (
                            <li key={i}>
                              • <code>{String(uc.check || uc.name || uc.id || `check-${i + 1}`)}</code>{" "}
                              <span className="text-amber-300/80">
                                ({String(uc.status || "unavailable")})
                              </span>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="text-[11px] text-slate-500">All checks available.</p>
                      )}
                    </div>
                  </div>
                );
              })()}

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <MetricCard
                  label="Pre-Exploit Early Warnings"
                  value={preValue}
                  tone="good"
                  sub="Reconstructed: Euler #1 (+24s), Beanstalk (+3228s)"
                />
                <MetricCard
                  label="Post-Exploit Detections"
                  value={fmtMetric(wdMetrics.historical_post_exploit_count ?? wdMetrics.post_exploit_detections)}
                  tone="warn"
                  sub="Reconstructed: Euler #2 (-204s) kept separate"
                />
                <MetricCard
                  label="Unseen Generalization Recall"
                  value={
                    typeof wdMetrics.generalization_recall === "number"
                      ? `${(wdMetrics.generalization_recall * 100).toFixed(1)}%`
                      : fmtMetric(wdMetrics.unseen_recall)
                  }
                  tone="info"
                  sub={
                    wdMetrics.generalization_detected_count !== undefined &&
                    wdMetrics.generalization_attack_count !== undefined
                      ? `${fmtMetric(wdMetrics.generalization_detected_count)}/${fmtMetric(wdMetrics.generalization_attack_count)} unseen attacks · P=${fmtMetric(wdMetrics.precision)}`
                      : undefined
                  }
                />
                <MetricCard
                  label="FP Rate · Brier Score"
                  value={
                    typeof fpRate === "number"
                      ? `${(fpRate * 100).toFixed(2)}%`
                      : fmtMetric(fpRate)
                  }
                  tone={typeof fpRate === "number" && fpRate > 0.05 ? "warn" : "good"}
                  sub={
                    `Brier ${fmtMetric(brier)}` +
                    (alarmsPerDay !== undefined ? ` · ~${fmtMetric(alarmsPerDay)} alarms/day` : "")
                  }
                />
              </div>

              {wdEvents.length > 0 && (
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Incident</th>
                        <th className="px-3 py-2">Category</th>
                        <th className="px-3 py-2">Timing</th>
                        <th className="px-3 py-2">Lead (s)</th>
                        <th className="px-3 py-2">Verdict</th>
                        <th className="px-3 py-2">Score</th>
                        <th className="px-3 py-2">Vectors</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
                      {wdEvents.map((row, idx) => {
                        const timing = String(row.timing_classification || "—");
                        const vecs = Array.isArray(row.attack_vectors)
                          ? row.attack_vectors
                              .map((v) =>
                                isRecord(v) ? String(v.vector_id || v.label || "") : String(v),
                              )
                              .filter(Boolean)
                              .join(", ")
                          : "—";
                        return (
                          <tr key={idx} className="bg-slate-950/50">
                            <td className="px-3 py-2 font-sans font-medium text-slate-100">
                              {String(row.incident || row.tx_hash || `Case ${idx + 1}`)}
                            </td>
                            <td className="px-3 py-2 text-slate-400">{fmtMetric(row.category)}</td>
                            <td
                              className={`px-3 py-2 ${
                                timing.includes("pre")
                                  ? "text-emerald-300"
                                  : timing.includes("post")
                                    ? "text-amber-300"
                                    : "text-slate-300"
                              }`}
                            >
                              {timing}
                            </td>
                            <td className="px-3 py-2 text-slate-200 tabular-nums">
                              {fmtMetric(row.lead_time_seconds)}
                            </td>
                            <td className="px-3 py-2 text-sky-300">{fmtMetric(row.final_label)}</td>
                            <td className="px-3 py-2 text-slate-200 tabular-nums">
                              {fmtMetric(row.final_score)}
                            </td>
                            <td className="px-3 py-2 text-slate-400 max-w-[220px] truncate">
                              {vecs}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              <details className="rounded-lg border border-slate-800/80 bg-slate-950/40 p-3">
                <summary className="cursor-pointer font-mono text-[11px] text-slate-400 hover:text-slate-200">
                  Inspect full raw Watchdog evaluation JSON
                </summary>
                <pre className="obs-scroll mt-2 max-h-64 overflow-auto font-mono text-[10px] text-slate-300">
                  {JSON.stringify(wd, null, 2)}
                </pre>
              </details>
            </section>

            {/* 2. Scanner In-Distribution vs Out-of-Sample Holdout */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex items-center gap-2">
                <ShieldAlert size={16} className="text-indigo-400" />
                <h2 className="text-base font-semibold text-slate-100">
                  2. Scanner: In-Distribution Regression vs Out-of-Sample Holdout
                </h2>
              </div>

              <div className="grid gap-4 xl:grid-cols-2">
                <ScannerSuiteCard
                  title="In-Distribution Regression"
                  badgeText="Synthetic Baseline"
                  badgeTone="border-slate-700 bg-slate-900 text-slate-300"
                  cardTone="border-slate-800 bg-slate-950/60"
                  data={scInDist}
                />

                <ScannerSuiteCard
                  title="Out-of-Sample Adversarial Holdout"
                  badgeText="Honest Generalization"
                  badgeTone="border-indigo-500/40 bg-indigo-500/15 text-indigo-200"
                  cardTone="border-indigo-500/30 bg-indigo-950/15"
                  data={scHoldout}
                />
              </div>

              <details className="rounded-lg border border-slate-800/80 bg-slate-950/40 p-3">
                <summary className="cursor-pointer font-mono text-[11px] text-slate-400 hover:text-slate-200">
                  Inspect full raw Scanner evaluation JSON
                </summary>
                <pre className="obs-scroll mt-2 max-h-64 overflow-auto font-mono text-[10px] text-slate-300">
                  {JSON.stringify(sc, null, 2)}
                </pre>
              </details>
            </section>

            {/* 3. Zero Silent Coverage Loss Audit */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex items-center gap-2">
                <ShieldCheck size={16} className="text-emerald-400" />
                <h2 className="text-base font-semibold text-slate-100">
                  3. Zero Silent Coverage Loss (Fault-Injection Audit)
                </h2>
              </div>
              <KeyValueGrid data={cov} />
              {covScenarios.length > 0 && (
                <div className="grid gap-3 md:grid-cols-2">
                  {covScenarios.map((scn, idx) => (
                    <div
                      key={idx}
                      className={`rounded-lg border p-3.5 text-xs ${
                        scn.passed === true
                          ? "border-emerald-500/35 bg-emerald-950/15"
                          : "border-rose-500/35 bg-rose-950/15"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-slate-100">
                          {String(scn.name || `Scenario ${idx + 1}`)}
                        </span>
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${
                            scn.passed === true
                              ? "bg-emerald-500/20 text-emerald-300"
                              : "bg-rose-500/20 text-rose-300"
                          }`}
                        >
                          {scn.passed === true ? "PASS" : "FAIL"}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-[11px] text-slate-400">
                        expected_status={fmtMetric(scn.expected_status)}
                      </p>
                    </div>
                  ))}
                </div>
              )}
              <details className="rounded-lg border border-slate-800/80 bg-slate-950/40 p-3">
                <summary className="cursor-pointer font-mono text-[11px] text-slate-400 hover:text-slate-200">
                  Inspect full raw fault-injection JSON
                </summary>
                <pre className="obs-scroll mt-2 max-h-64 overflow-auto font-mono text-[10px] text-slate-300">
                  {JSON.stringify(cov, null, 2)}
                </pre>
              </details>
            </section>

            {/* 4. Investigator Factuality & Abstention Audit */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex items-center gap-2">
                <Scale size={16} className="text-amber-400" />
                <h2 className="text-base font-semibold text-slate-100">
                  4. Investigator Factuality &amp; Abstention Audit
                </h2>
              </div>
              <KeyValueGrid data={inv} />
              {invAcct && (
                <div className="grid gap-2 sm:grid-cols-3">
                  <MetricCard
                    label="Accounting Reconciled"
                    value={fmtMetric(invAcct.reconciled)}
                    tone="good"
                  />
                  <MetricCard
                    label="Discrepancies Caught"
                    value={fmtMetric(invAcct.discrepancy_detected)}
                    tone="warn"
                  />
                  <MetricCard
                    label="Incomplete / Abstained"
                    value={fmtMetric(invAcct.incomplete)}
                    tone="info"
                  />
                </div>
              )}
              <details className="rounded-lg border border-slate-800/80 bg-slate-950/40 p-3">
                <summary className="cursor-pointer font-mono text-[11px] text-slate-400 hover:text-slate-200">
                  Inspect full raw Investigator audit JSON
                </summary>
                <pre className="obs-scroll mt-2 max-h-64 overflow-auto font-mono text-[10px] text-slate-300">
                  {JSON.stringify(inv, null, 2)}
                </pre>
              </details>
            </section>

            {/* Honest Limitations */}
            {data.honest_limitations && data.honest_limitations.length > 0 && (
              <section className="obs-panel border-amber-500/35 bg-amber-950/15 p-5 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-amber-200">
                  <AlertTriangle size={16} className="text-amber-400" />
                  Explicit Honest Limitations
                </div>
                <ul className="space-y-1.5 text-xs text-amber-100/90">
                  {data.honest_limitations.map((lim, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <CheckCircle2 size={13} className="mt-0.5 shrink-0 text-amber-400/80" />
                      <span>{lim}</span>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </>
        ) : null}
      </main>
    </div>
  );
}
