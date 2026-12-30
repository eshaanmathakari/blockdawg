"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  Download,
  FileCheck2,
  FileSearch,
  Filter,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
  XCircle,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../components/ObservatoryNav";
import { PinBadge } from "../components/ObservatoryBadges";
import {
  fetchEnvelopes,
  fetchIncidentEvidenceBundle,
  fetchIncidents,
  formatUtcTimestamp,
  shortHash,
  verifyEvidencePayload,
  type EvidenceEnvelopeRecord,
  type IncidentRecord,
  type VerifyEvidenceResponse,
} from "../lib/ObservatoryClient";

function fmtTs(val: number | string | null | undefined): string {
  if (val === null || val === undefined || val === "") return "Unavailable";
  return formatUtcTimestamp(val);
}

export default function EvidenceExplorerPage() {
  const healthState = useObservatoryHealth();

  const [envelopes, setEnvelopes] = useState<EvidenceEnvelopeRecord[]>([]);
  const [totalEnvelopes, setTotalEnvelopes] = useState<number>(0);
  const [loadingEnvs, setLoadingEnvs] = useState(true);
  const [envError, setEnvError] = useState<string | null>(null);

  const [sourceTypeFilter, setSourceTypeFilter] = useState("");
  const [chainFilter, setChainFilter] = useState("");
  const [incidentFilter, setIncidentFilter] = useState("");
  const [selectedEnv, setSelectedEnv] = useState<EvidenceEnvelopeRecord | null>(null);

  // Downloadable incident bundle section
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [bundleIncidentId, setBundleIncidentId] = useState("");
  const [downloading, setDownloading] = useState(false);
  const [bundleFeedback, setBundleFeedback] = useState<string | null>(null);

  // Independent bundle / envelope verifier
  const [verifyInput, setVerifyInput] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerifyEvidenceResponse | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const loadEnvelopes = useCallback(async () => {
    setLoadingEnvs(true);
    setEnvError(null);
    try {
      const res = await fetchEnvelopes({
        source_type: sourceTypeFilter.trim() || undefined,
        chain: chainFilter.trim() || undefined,
        incident_id: incidentFilter.trim() || undefined,
        limit: 100,
      });
      setEnvelopes(res.envelopes || []);
      setTotalEnvelopes(res.total_envelopes ?? res.count ?? 0);
    } catch (err) {
      setEnvelopes([]);
      setEnvError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingEnvs(false);
    }
  }, [sourceTypeFilter, chainFilter, incidentFilter]);

  const loadIncidents = useCallback(async () => {
    try {
      const res = await fetchIncidents();
      const list = res.incidents || [];
      setIncidents(list);
      setBundleIncidentId((prev) => prev || list[0]?.incident_id || "");
    } catch {
      // Non-fatal; offline banner handles backend unreachable state
    }
  }, []);

  useEffect(() => {
    void loadEnvelopes();
  }, [loadEnvelopes]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents]);

  const handleDownloadBundle = async () => {
    if (!bundleIncidentId) return;
    setDownloading(true);
    setBundleFeedback(null);
    try {
      const bundle = await fetchIncidentEvidenceBundle(bundleIncidentId);
      const jsonStr = JSON.stringify(bundle, null, 2);
      setVerifyInput(jsonStr);
      const blob = new Blob([jsonStr], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `blockdawg-evidence-bundle-${bundleIncidentId}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setBundleFeedback(
        `Downloaded verifiable bundle (bundle_sha256: ${shortHash(bundle.bundle_sha256, 8, 6)}) and pre-loaded it into the verifier below.`,
      );
    } catch (err) {
      setBundleFeedback(
        `Download failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setDownloading(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setVerifyInput(String(reader.result || ""));
      setVerifyResult(null);
      setVerifyError(null);
    };
    reader.readAsText(file);
  };

  const handleVerify = async () => {
    setVerifyError(null);
    setVerifyResult(null);
    if (!verifyInput.trim()) {
      setVerifyError("Paste or upload an evidence bundle or evidence-envelope/1 JSON first.");
      return;
    }
    let parsed: Record<string, unknown>;
    try {
      const raw = JSON.parse(verifyInput);
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new Error("Input JSON must be an object.");
      }
      parsed = raw as Record<string, unknown>;
    } catch (err) {
      setVerifyError(`Invalid JSON: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    setVerifying(true);
    try {
      const res = await verifyEvidencePayload(parsed);
      setVerifyResult(res);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav
        healthState={healthState}
        onRefresh={() => {
          healthState.refresh();
          void loadEnvelopes();
          void loadIncidents();
        }}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void loadEnvelopes();
              void loadIncidents();
            }}
          />
        )}

        {/* Header */}
        <section className="obs-panel p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                <FileSearch size={11} />
                Evidence Explorer · canonical evidence-envelope/1
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
                Verifiable Evidence &amp; Bundle Inspector
              </h1>
              <p className="max-w-3xl text-xs leading-relaxed text-slate-400">
                Browse persisted canonical 14-field <code className="font-mono text-slate-200">evidence-envelope/1</code>{" "}
                records with three distinct timestamps and SHA-256 content pins, download complete
                incident evidence bundles, or independently verify any bundle or envelope JSON.
              </p>
            </div>
            <Link
              href="/evidence"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-emerald-500/40 hover:bg-slate-800"
            >
              <FileCheck2 size={14} className="text-emerald-400" />
              Offline Browser Worker Verifier (/evidence)
            </Link>
          </div>
        </section>

        {/* Downloadable Incident Bundle & Independent Verifier */}
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="obs-panel p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Download size={16} className="text-sky-400" />
              <h2 className="text-sm font-semibold text-slate-100">
                Download Verifiable Incident Evidence Bundle
              </h2>
            </div>
            <p className="text-xs text-slate-400">
              Exports the public incident record, append-only revision history, evidence items,
              linked observations, envelopes, review state, and canonical{" "}
              <code className="font-mono text-slate-200">bundle_sha256</code>.
            </p>
            <div className="flex flex-wrap gap-2">
              <select
                value={bundleIncidentId}
                onChange={(e) => setBundleIncidentId(e.target.value)}
                aria-label="Select incident for evidence bundle export"
                className="min-w-[220px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                {incidents.length === 0 ? (
                  <option value="">No public incidents available</option>
                ) : (
                  incidents.map((inc) => (
                    <option key={inc.incident_id} value={inc.incident_id}>
                      {inc.protocol} ({inc.chain}) — {inc.incident_id}
                    </option>
                  ))
                )}
              </select>
              <button
                type="button"
                disabled={downloading || !bundleIncidentId}
                onClick={() => void handleDownloadBundle()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
              >
                <Download size={13} />
                {downloading ? "Exporting…" : "Download Verifiable Bundle (.json)"}
              </button>
            </div>
            {bundleFeedback && (
              <p className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-[11px] text-emerald-300">
                {bundleFeedback}
              </p>
            )}
          </section>

          <section className="obs-panel p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck size={16} className="text-emerald-400" />
                <h2 className="text-sm font-semibold text-slate-100">
                  Independent Bundle &amp; Envelope Verifier
                </h2>
              </div>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800">
                <Upload size={12} />
                Upload JSON
                <input
                  type="file"
                  accept=".json,application/json"
                  onChange={handleFileUpload}
                  className="hidden"
                />
              </label>
            </div>

            <textarea
              rows={5}
              value={verifyInput}
              onChange={(e) => setVerifyInput(e.target.value)}
              placeholder='Paste an exported evidence bundle or {"schema_version":"evidence-envelope/1",...}'
              spellCheck={false}
              className="obs-scroll w-full rounded-lg border border-slate-700 bg-[#05080d] p-3 font-mono text-[11px] text-slate-200 focus:border-emerald-500 focus:outline-none"
            />

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={verifying}
                onClick={() => void handleVerify()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
              >
                <ShieldCheck size={13} />
                {verifying ? "Verifying SHA-256 Pins…" : "Verify Content Pins"}
              </button>
              <span className="text-[11px] text-slate-500">
                Calls <code className="font-mono">POST /api/v2/observatory/evidence/verify</code>
              </span>
            </div>

            {verifyError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200">
                {verifyError}
              </div>
            )}

            {verifyResult && (
              <div
                className={`rounded-lg border p-3.5 text-xs space-y-2 ${
                  verifyResult.valid
                    ? "border-emerald-500/40 bg-emerald-950/20 text-emerald-100"
                    : "border-rose-500/45 bg-rose-950/25 text-rose-100"
                }`}
              >
                <div className="flex items-center gap-2 font-semibold">
                  {verifyResult.valid ? (
                    <CheckCircle2 size={15} className="text-emerald-400" />
                  ) : (
                    <XCircle size={15} className="text-rose-400" />
                  )}
                  <span>
                    {verifyResult.valid
                      ? `INTEGRITY VERIFIED (${verifyResult.kind || "artifact"})`
                      : `VERIFICATION FAILED (${verifyResult.kind || "artifact"})`}
                  </span>
                </div>
                {verifyResult.errors && verifyResult.errors.length > 0 && (
                  <ul className="space-y-1 font-mono text-[11px] text-rose-200">
                    {verifyResult.errors.map((err, i) => (
                      <li key={i}>• {err}</li>
                    ))}
                  </ul>
                )}
                {verifyResult.checked_pins && (
                  <details>
                    <summary className="cursor-pointer font-mono text-[10px] opacity-80">
                      View Checked Pins Report
                    </summary>
                    <pre className="obs-scroll mt-1.5 max-h-40 overflow-auto rounded border border-slate-800 bg-slate-950/80 p-2 font-mono text-[10px] text-slate-300">
                      {JSON.stringify(verifyResult.checked_pins, null, 2)}
                    </pre>
                  </details>
                )}
              </div>
            )}
          </section>
        </div>

        {/* Envelopes Table */}
        <section className="obs-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Filter size={13} className="text-sky-400" />
              Persisted Evidence Envelopes
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200 tabular-nums">
                {envelopes.length} / {totalEnvelopes}
              </span>
            </div>
            <button
              type="button"
              onClick={() => void loadEnvelopes()}
              className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
            >
              <RefreshCw size={12} className={loadingEnvs ? "animate-spin" : ""} />
              Refresh
            </button>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-3 text-xs">
            <input
              value={sourceTypeFilter}
              onChange={(e) => setSourceTypeFilter(e.target.value)}
              placeholder="Filter by source_type (e.g. evm_rpc, static_scan)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <input
              value={chainFilter}
              onChange={(e) => setChainFilter(e.target.value)}
              placeholder="Filter by chain (e.g. ethereum)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <input
              value={incidentFilter}
              onChange={(e) => setIncidentFilter(e.target.value)}
              placeholder="Filter by incident_id"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          {envError ? (
            <div className="rounded-lg border border-rose-500/35 bg-rose-950/25 p-4 text-xs text-rose-200">
              {envError}
            </div>
          ) : loadingEnvs ? (
            <div className="p-8 text-center text-xs text-slate-400">
              <RefreshCw size={16} className="mx-auto mb-2 animate-spin text-sky-400" />
              Loading persisted evidence envelopes…
            </div>
          ) : envelopes.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-8 text-center text-xs text-slate-400 space-y-2">
              <p className="text-slate-200 font-medium">
                No persisted <code className="font-mono">evidence-envelope/1</code> records yet.
              </p>
              <p>
                Run the live observer daemon or submit an analysis in{" "}
                <Link href="/analyze" className="text-sky-400 hover:underline">
                  /analyze
                </Link>{" "}
                to populate canonical envelopes.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Envelope ID</th>
                    <th className="px-3 py-2">Source Type</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Event / Obs / Pub</th>
                    <th className="px-3 py-2">SHA-256 Pin</th>
                    <th className="px-3 py-2">Integrity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-[11px]">
                  {envelopes.map((env, idx) => {
                    const envId = env.evidence_id || env.envelope_id || `${env.content_sha256}-${idx}`;
                    return (
                    <tr
                      key={envId}
                      onClick={() => setSelectedEnv(env)}
                      className="cursor-pointer bg-slate-950/50 transition hover:bg-slate-900/80"
                    >
                      <td className="px-3 py-2.5 font-mono text-sky-300">
                        {shortHash(env.evidence_id || env.envelope_id, 10, 6)}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-200">{env.source_type}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-300">
                        {env.verification_status}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[10px] text-slate-400 space-y-0.5">
                        <div>E: {fmtTs(env.event_time)}</div>
                        <div>O: {fmtTs(env.observation_time)}</div>
                        <div>P: {env.publication_time ? fmtTs(env.publication_time) : "Unverified"}</div>
                      </td>
                      <td className="px-3 py-2.5">
                        <PinBadge sha256={env.content_sha256} valid={env.integrity_valid} />
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[10px]">
                        {env.integrity_valid === false ? (
                          <span className="inline-flex items-center gap-1 text-rose-300">
                            <ShieldAlert size={12} /> TAMPERED
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <ShieldCheck size={12} /> VALID
                          </span>
                        )}
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {selectedEnv && (
            <div className="rounded-xl border border-sky-500/35 bg-slate-950/80 p-4 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono font-semibold text-sky-300">
                  Envelope Detail: {selectedEnv.evidence_id || selectedEnv.envelope_id || shortHash(selectedEnv.content_sha256, 8, 6)}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setVerifyInput(JSON.stringify(selectedEnv, null, 2));
                      setVerifyResult(null);
                    }}
                    className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[10px] font-semibold text-emerald-200 hover:bg-emerald-500/25"
                  >
                    Load into Verifier
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedEnv(null)}
                    className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-300"
                  >
                    Close
                  </button>
                </div>
              </div>
              <pre className="obs-scroll max-h-64 overflow-auto rounded border border-slate-800 bg-[#05080d] p-3 font-mono text-[10px] text-slate-200">
                {JSON.stringify(selectedEnv, null, 2)}
              </pre>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
