"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardList,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../components/ObservatoryNav";
import { ProvenanceBadge } from "../components/ObservatoryBadges";
import {
  fetchAdminAuditLog,
  fetchAdminReviewQueue,
  fetchAdminStatus,
  formatUtcTimestamp,
  shortHash,
  submitAdminReviewDecision,
  type AdminStatusResponse,
  type ReviewAuditEntry,
  type ReviewDecision,
  type ReviewQueueItem,
} from "../lib/ObservatoryClient";

export default function AdminReviewConsolePage() {
  const healthState = useObservatoryHealth();

  // Session-only admin token — NEVER hardcoded or persisted to localStorage
  const [token, setToken] = useState("");
  const [unlocked, setUnlocked] = useState(false);

  const [status, setStatus] = useState<AdminStatusResponse | null>(null);
  const [queue, setQueue] = useState<ReviewQueueItem[]>([]);
  const [auditLog, setAuditLog] = useState<ReviewAuditEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [reviewerName, setReviewerName] = useState("admin.reviewer");
  const [rationaleMap, setRationaleMap] = useState<Record<string, string>>({});
  const [actingId, setActingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const checkStatus = useCallback(async (tok?: string) => {
    try {
      const s = await fetchAdminStatus(tok);
      setStatus(s);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void checkStatus();
  }, [checkStatus]);

  const loadProtected = useCallback(async (tok: string) => {
    if (!tok.trim()) {
      setError("Enter the server's BLOCKDAWG_ADMIN_TOKEN to unlock the review console.");
      return;
    }
    setLoading(true);
    setError(null);
    setFeedback(null);
    try {
      const [sRes, qRes, aRes] = await Promise.all([
        fetchAdminStatus(tok),
        fetchAdminReviewQueue(tok),
        fetchAdminAuditLog(tok),
      ]);
      setStatus(sRes);
      setQueue(qRes.items || []);
      setAuditLog(aRes.entries || aRes.audit_log || aRes.items || qRes.audit_log || []);
      setUnlocked(true);
    } catch (err) {
      setUnlocked(false);
      setQueue([]);
      setAuditLog([]);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  const handleDecision = async (incidentId: string, decision: ReviewDecision) => {
    const rationale = (rationaleMap[incidentId] || "").trim();
    if (!rationale) {
      setError(`Provide a brief rationale before recording "${decision}" on ${incidentId}.`);
      return;
    }
    setActingId(incidentId);
    setError(null);
    setFeedback(null);
    try {
      const res = await submitAdminReviewDecision(
        incidentId,
        {
          decision,
          reviewer: reviewerName.trim() || "admin.reviewer",
          rationale,
        },
        token,
      );
      setFeedback(
        `Recorded "${decision}" on ${incidentId} (visibility: ${res.review_state.visibility}, audit_sha256: ${shortHash(res.audit_entry.audit_sha256, 8, 6)}).`,
      );
      await loadProtected(token);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setActingId(null);
    }
  };

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav
        healthState={healthState}
        onRefresh={() => {
          healthState.refresh();
          void checkStatus(unlocked ? token : undefined);
        }}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void checkStatus();
            }}
          />
        )}

        {/* Header */}
        <section className="obs-panel p-5 sm:p-6 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                <Lock size={11} />
                Authenticated Admin Review Console · Fail-Closed RBAC
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
                Review Queue &amp; Audit Governance
              </h1>
              <p className="max-w-3xl text-xs leading-relaxed text-slate-400">
                The public Observatory is{" "}
                <strong className="text-slate-100">read-only by default</strong>. Undisclosed or
                unreviewed vulnerability scans stay hidden from public feeds until an authenticated
                reviewer explicitly promotes or resolves them — appending an immutable SHA-256
                audit log row.
              </p>
            </div>
            {status && (
              <div className="flex flex-wrap gap-2 font-mono text-[10px]">
                <span
                  className={`rounded border px-2 py-1 ${
                    status.admin_configured
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                      : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                  }`}
                >
                  admin_configured={String(status.admin_configured)}
                </span>
                <span className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-300">
                  mode={status.public_access_mode}
                </span>
              </div>
            )}
          </div>

          {/* Session-Only Admin Token Unlock Form */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void loadProtected(token);
            }}
            className="flex flex-wrap items-end gap-3 border-t border-slate-800/80 pt-4 text-xs"
          >
            <div className="min-w-[260px] flex-1">
              <label
                htmlFor="admin-token-input"
                className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Admin Token (X-BlockDawg-Admin-Token — session memory only, never persisted)
              </label>
              <div className="relative">
                <KeyRound
                  size={14}
                  className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
                />
                <input
                  id="admin-token-input"
                  type="password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Enter BLOCKDAWG_ADMIN_TOKEN..."
                  autoComplete="off"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 font-mono text-slate-100 placeholder:text-slate-600 focus:border-amber-500 focus:outline-none"
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-slate-400">
                Reviewer ID
              </label>
              <input
                value={reviewerName}
                onChange={(e) => setReviewerName(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-amber-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
            >
              {loading ? <RefreshCw size={13} className="animate-spin" /> : <ShieldCheck size={13} />}
              {unlocked ? "Refresh Queue" : "Unlock Console"}
            </button>
            {unlocked && (
              <button
                type="button"
                onClick={() => {
                  setToken("");
                  setUnlocked(false);
                  setQueue([]);
                  setAuditLog([]);
                  setFeedback(null);
                }}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
              >
                Lock &amp; Clear
              </button>
            )}
          </form>

          {status && !status.admin_configured && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-950/25 p-3 text-xs text-amber-100 flex items-start gap-2">
              <AlertTriangle size={15} className="mt-0.5 shrink-0 text-amber-400" />
              <div>
                <strong>Admin token is not configured on the backend</strong> (fail-closed HTTP 503).
                Set <code className="font-mono text-amber-200">BLOCKDAWG_ADMIN_TOKEN</code> in the
                backend environment to enable review mutations.
              </div>
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-950/25 p-3 text-xs text-rose-200 flex items-center gap-2">
              <ShieldAlert size={14} className="shrink-0 text-rose-400" />
              {error}
            </div>
          )}

          {feedback && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/20 p-3 text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 size={14} className="shrink-0 text-emerald-400" />
              {feedback}
            </div>
          )}
        </section>

        {unlocked && (
          <>
            {/* Private Unreviewed Queue */}
            <section className="obs-panel p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-base font-semibold text-slate-100">
                  <ClipboardList size={16} className="text-amber-400" />
                  Private / Unreviewed Queue ({queue.length})
                </h2>
              </div>

              {queue.length === 0 ? (
                <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/15 p-6 text-center text-xs text-emerald-200">
                  Review queue is clear — no private or unreviewed incidents awaiting decision.
                </div>
              ) : (
                <div className="space-y-3">
                  {queue.map((item) => {
                    const rs = item.review_state;
                    const vis = rs?.visibility || item.visibility || "private_unreviewed";
                    const revStatus = rs?.review_status || item.review_status || "unreviewed";
                    const updatedAt = rs?.updated_at || item.updated_at;
                    return (
                    <article
                      key={item.incident_id}
                      className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 space-y-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <code className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                            {item.incident_id}
                          </code>
                          {item.provenance && <ProvenanceBadge provenance={item.provenance} />}
                          <span className="rounded border border-amber-500/35 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-200">
                            {vis}
                          </span>
                          <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                            {revStatus}
                          </span>
                        </div>
                        <span className="font-mono text-[10px] text-slate-500">
                          {updatedAt ? formatUtcTimestamp(updatedAt) : ""}
                        </span>
                      </div>

                      {item.title && (
                        <div className="text-sm font-semibold text-slate-100">
                          {item.title}{" "}
                          <span className="font-normal text-slate-400">
                            ({item.protocol || "—"} · {item.chain || "—"})
                          </span>
                        </div>
                      )}

                      <input
                        value={rationaleMap[item.incident_id] || ""}
                        onChange={(e) =>
                          setRationaleMap((prev) => ({
                            ...prev,
                            [item.incident_id]: e.target.value,
                          }))
                        }
                        placeholder="Required rationale for immutable review audit log…"
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-600 focus:border-amber-500 focus:outline-none"
                      />

                      <div className="flex flex-wrap gap-2">
                        {(
                          [
                            ["approve_public", "Approve Public", "bg-emerald-500/20 text-emerald-200 border-emerald-500/40 hover:bg-emerald-500/30"],
                            ["keep_private", "Keep Private", "bg-slate-800 text-slate-200 border-slate-600 hover:bg-slate-700"],
                            ["dispute", "Mark Disputed", "bg-amber-500/20 text-amber-200 border-amber-500/40 hover:bg-amber-500/30"],
                            ["mark_false_positive", "False Positive", "bg-rose-500/20 text-rose-200 border-rose-500/40 hover:bg-rose-500/30"],
                          ] as const
                        ).map(([decision, label, cls]) => (
                          <button
                            key={decision}
                            type="button"
                            disabled={actingId === item.incident_id}
                            onClick={() => void handleDecision(item.incident_id, decision)}
                            className={`rounded-lg border px-3 py-1.5 text-[11px] font-semibold transition disabled:opacity-50 ${cls}`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </article>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Immutable Review Audit Log */}
            <section className="obs-panel p-5 space-y-4">
              <h2 className="flex items-center gap-2 text-base font-semibold text-slate-100">
                <ShieldCheck size={16} className="text-emerald-400" />
                Immutable Review Audit Log ({auditLog.length})
              </h2>
              {auditLog.length === 0 ? (
                <p className="text-xs text-slate-500">No review decisions recorded yet.</p>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Timestamp</th>
                        <th className="px-3 py-2">Incident</th>
                        <th className="px-3 py-2">Decision</th>
                        <th className="px-3 py-2">Visibility</th>
                        <th className="px-3 py-2">Reviewer</th>
                        <th className="px-3 py-2">Rationale</th>
                        <th className="px-3 py-2">Audit Pin</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
                      {auditLog.map((entry) => (
                        <tr key={entry.audit_id} className="bg-slate-950/50">
                          <td className="px-3 py-2 text-slate-400 whitespace-nowrap">
                            {formatUtcTimestamp(entry.created_at)}
                          </td>
                          <td className="px-3 py-2 text-sky-300">{entry.incident_id}</td>
                          <td className="px-3 py-2 text-emerald-300">{entry.decision}</td>
                          <td className="px-3 py-2 text-slate-300">
                            {entry.prior_visibility} &rarr; {entry.new_visibility}
                          </td>
                          <td className="px-3 py-2 text-slate-300">{entry.reviewer}</td>
                          <td className="px-3 py-2 font-sans text-slate-200">{entry.rationale}</td>
                          <td className="px-3 py-2 text-emerald-300">
                            {shortHash(entry.audit_sha256, 6, 4)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}
      </main>
    </div>
  );
}
