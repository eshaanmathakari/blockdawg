"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ArrowLeft, ArrowRight, RefreshCw, ScanSearch, Search } from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../../components/ObservatoryNav";
import {
  CoverageBadge,
  PinBadge,
  ProvenanceBadge,
  StatusBadge,
} from "../../components/ObservatoryBadges";
import {
  fetchIncidents,
  formatExactUsd,
  type IncidentRecord,
} from "../../lib/ObservatoryClient";

/**
 * Legacy `/report/[address]` route bridge.
 * Replaces the deprecated `/investigate/analyze` 404 call with a live lookup
 * against the BlockDawg Observatory incident corpus and a direct bridge into
 * the Drop-In Analyzer.
 */
export default function LegacyReportBridgePage() {
  const params = useParams();
  const rawAddress = decodeURIComponent(String(params?.address || ""));
  const healthState = useObservatoryHealth();

  const [matches, setMatches] = useState<IncidentRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const runLookup = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchIncidents({ q: rawAddress });
      setMatches(res.incidents || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (rawAddress) {
      void runLookup();
    } else {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rawAddress]);

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav healthState={healthState} onRefresh={() => void runLookup()} />

      <main className="mx-auto w-full max-w-4xl flex-1 space-y-6 px-4 py-8 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void runLookup();
            }}
          />
        )}

        <Link
          href="/"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft size={14} />
          Back to Observatory
        </Link>

        <section className="obs-panel p-6 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                Legacy Route Bridge
              </span>
              <h1 className="mt-2 text-2xl font-bold text-slate-100">
                Address &amp; Incident Lookup
              </h1>
              <p className="mt-1 font-mono text-xs text-sky-300 break-all">{rawAddress}</p>
            </div>
            <Link
              href={`/analyze?address=${encodeURIComponent(rawAddress)}`}
              className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              <ScanSearch size={14} />
              Analyze in Drop-In Console
            </Link>
          </div>

          <p className="text-xs leading-relaxed text-slate-400">
            The legacy <code className="font-mono text-slate-300">/investigate/analyze</code>{" "}
            endpoint has been retired in favor of the live BlockDawg Observatory v2 API. Showing
            matching incidents from the SQLite corpus below.
          </p>
        </section>

        {loading ? (
          <div className="obs-panel flex items-center justify-center gap-2 p-10 text-sm text-slate-400">
            <RefreshCw size={16} className="animate-spin text-sky-400" />
            Searching Observatory corpus for matching incidents…
          </div>
        ) : error ? (
          <div className="obs-panel border-rose-500/35 p-6 text-sm text-rose-300">
            Lookup failed: {error}
          </div>
        ) : matches.length > 0 ? (
          <section className="space-y-3">
            <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <Search size={13} className="text-sky-400" />
              {matches.length} Matching Observatory Incident{matches.length === 1 ? "" : "s"}
            </h2>
            {matches.map((inc) => (
              <Link
                key={inc.incident_id}
                href={`/incidents/${encodeURIComponent(inc.incident_id)}`}
                className="obs-panel flex flex-wrap items-center justify-between gap-4 p-4 transition hover:border-sky-500/45"
              >
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <StatusBadge status={inc.status} />
                    <ProvenanceBadge provenance={inc.provenance} />
                    <CoverageBadge status={inc.coverage?.status} compact />
                    <PinBadge sha256={inc.record_sha256} />
                  </div>
                  <div className="text-sm font-semibold text-slate-100">{inc.title}</div>
                  <div className="text-xs text-slate-400">
                    {inc.protocol} · {inc.chain} · Confirmed Loss:{" "}
                    <span className="font-mono text-rose-300">
                      {formatExactUsd(inc.financial_impact?.confirmed_loss_usd_exact)}
                    </span>
                  </div>
                </div>
                <span className="inline-flex items-center gap-1 text-xs font-semibold text-sky-400">
                  Open Deep-Dive <ArrowRight size={13} />
                </span>
              </Link>
            ))}
          </section>
        ) : (
          <section className="obs-panel p-8 text-center space-y-3">
            <p className="text-sm text-slate-300">
              No Observatory incident currently references{" "}
              <code className="font-mono text-slate-100">{rawAddress}</code>.
            </p>
            <div className="flex flex-wrap justify-center gap-3">
              <Link
                href={`/analyze?address=${encodeURIComponent(rawAddress)}`}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
              >
                <ScanSearch size={14} />
                Run Live Analysis
              </Link>
              <Link
                href="/"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Browse All Incidents
              </Link>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
