"use client";

import { useMemo, useState } from "react";
import {
  Check,
  CheckSquare,
  ClipboardCopy,
  FileText,
  Lock,
  Radio,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  Square,
} from "lucide-react";
import {
  formatDefensePlanMarkdown,
  sortDefenseActions,
  type DefenseCategory,
  type DefensePlan,
  type DefensePriority,
} from "../lib/ObservatoryClient";

const PRIORITY_META: Record<
  DefensePriority,
  { label: string; className: string; bar: string }
> = {
  P0_IMMEDIATE: {
    label: "P0 Immediate",
    className: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    bar: "bg-rose-500",
  },
  P1_URGENT: {
    label: "P1 Urgent",
    className: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    bar: "bg-amber-500",
  },
  P2_FOLLOWUP: {
    label: "P2 Follow-Up",
    className: "border-sky-500/40 bg-sky-500/15 text-sky-300",
    bar: "bg-sky-500",
  },
};

const CATEGORY_META: Record<
  DefenseCategory,
  { label: string; icon: typeof Shield; className: string }
> = {
  containment: {
    label: "Containment",
    icon: Lock,
    className: "text-rose-300",
  },
  verification: {
    label: "Verification",
    icon: Search,
    className: "text-amber-300",
  },
  forensics: {
    label: "Forensics",
    icon: Shield,
    className: "text-sky-300",
  },
  communication: {
    label: "Communication",
    icon: Radio,
    className: "text-indigo-300",
  },
};

export default function DefensePlaybookPanel({
  plan,
  contextTitle = "BlockDawg Defense Playbook",
}: {
  plan: DefensePlan | null | undefined;
  contextTitle?: string;
}) {
  const [groupBy, setGroupBy] = useState<"priority" | "category">("priority");
  const [checkedIds, setCheckedIds] = useState<Record<string, boolean>>({});
  const [copied, setCopied] = useState<"json" | "md" | null>(null);

  const actions = useMemo(() => sortDefenseActions(plan?.actions || []), [plan]);

  const completedCount = actions.filter((a) => checkedIds[a.action_id]).length;
  const pct = actions.length > 0 ? Math.round((completedCount / actions.length) * 100) : 0;

  const grouped = useMemo(() => {
    const map = new Map<string, typeof actions>();
    const order =
      groupBy === "priority"
        ? ["P0_IMMEDIATE", "P1_URGENT", "P2_FOLLOWUP"]
        : ["containment", "verification", "forensics", "communication"];
    for (const key of order) map.set(key, []);
    for (const act of actions) {
      const k = groupBy === "priority" ? act.priority : act.category;
      const bucket = map.get(k) || [];
      bucket.push(act);
      map.set(k, bucket);
    }
    return Array.from(map.entries()).filter(([, list]) => list.length > 0);
  }, [actions, groupBy]);

  if (!plan || actions.length === 0) {
    return (
      <div className="obs-panel p-6 text-sm text-slate-400">
        No defensive playbook actions available for this record.
      </div>
    );
  }

  const toggle = (id: string) => {
    setCheckedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const copyText = async (mode: "json" | "md") => {
    const content =
      mode === "json"
        ? JSON.stringify(plan, null, 2)
        : formatDefensePlanMarkdown(plan, contextTitle);
    try {
      await navigator.clipboard.writeText(content);
      setCopied(mode);
      setTimeout(() => setCopied(null), 1800);
    } catch {
      // Clipboard fallback ignored if blocked in non-HTTPS browser context
    }
  };

  const postureTone =
    plan.posture === "emergency_containment"
      ? "border-rose-500/40 bg-rose-500/10 text-rose-200"
      : plan.posture === "conservative_abstention"
        ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
        : plan.posture === "standard_hardening"
          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
          : "border-sky-500/35 bg-sky-500/10 text-sky-200";

  return (
    <section className="obs-panel overflow-hidden">
      <div className="border-b border-slate-800/90 bg-slate-900/60 px-5 py-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldAlert size={16} className="text-sky-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                Defensible Action Playbook
              </h3>
              <span
                className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${postureTone}`}
              >
                {plan.posture.replaceAll("_", " ")}
              </span>
              <span className="font-mono text-[10px] text-slate-500">{plan.version}</span>
            </div>
            <p className="text-xs text-slate-400 max-w-2xl">{plan.summary}</p>
            <p className="text-[11px] text-emerald-300/85">{plan.notice}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg border border-slate-700/80 bg-slate-950/70 p-0.5">
              <button
                type="button"
                onClick={() => setGroupBy("priority")}
                className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                  groupBy === "priority"
                    ? "bg-sky-500/20 text-sky-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                By Priority
              </button>
              <button
                type="button"
                onClick={() => setGroupBy("category")}
                className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                  groupBy === "category"
                    ? "bg-sky-500/20 text-sky-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                By Category
              </button>
            </div>

            <button
              type="button"
              onClick={() => void copyText("md")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1.5 text-[11px] font-medium text-slate-200 transition hover:bg-slate-700"
            >
              {copied === "md" ? <Check size={12} className="text-emerald-400" /> : <FileText size={12} />}
              {copied === "md" ? "Copied MD" : "Copy MD"}
            </button>
            <button
              type="button"
              onClick={() => void copyText("json")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1.5 text-[11px] font-medium text-slate-200 transition hover:bg-slate-700"
            >
              {copied === "json" ? (
                <Check size={12} className="text-emerald-400" />
              ) : (
                <ClipboardCopy size={12} />
              )}
              {copied === "json" ? "Copied JSON" : "Copy JSON"}
            </button>
          </div>
        </div>

        {/* Operator check-off progress bar */}
        <div className="mt-4 flex items-center gap-3">
          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-gradient-to-r from-sky-500 to-emerald-400 transition-all duration-300"
              style={{ width: `${pct}%` }}
            />
          </div>
          <span className="font-mono text-[11px] text-slate-300 tabular-nums">
            {completedCount}/{actions.length} checked ({pct}%)
          </span>
          {completedCount > 0 && (
            <button
              type="button"
              onClick={() => setCheckedIds({})}
              className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-slate-200"
            >
              <RotateCcw size={11} />
              Reset
            </button>
          )}
        </div>
      </div>

      <div className="divide-y divide-slate-800/80">
        {grouped.map(([groupKey, list]) => {
          const isPrio = groupBy === "priority";
          const pMeta = PRIORITY_META[groupKey as DefensePriority];
          const cMeta = CATEGORY_META[groupKey as DefenseCategory];
          const GroupIcon = cMeta?.icon;

          return (
            <div key={groupKey} className="p-4 sm:p-5 space-y-3">
              <div className="flex items-center gap-2">
                {isPrio ? (
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${
                      pMeta?.className || "border-slate-700 text-slate-300"
                    }`}
                  >
                    {pMeta?.label || groupKey}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
                    {GroupIcon && <GroupIcon size={13} className={cMeta.className} />}
                    {cMeta?.label || groupKey}
                  </span>
                )}
                <span className="font-mono text-[11px] text-slate-500">
                  {list.length} action{list.length === 1 ? "" : "s"}
                </span>
              </div>

              <div className="grid gap-3">
                {list.map((act) => {
                  const done = Boolean(checkedIds[act.action_id]);
                  const actPMeta = PRIORITY_META[act.priority];
                  const actCMeta = CATEGORY_META[act.category];
                  return (
                    <article
                      key={act.action_id}
                      className={`rounded-lg border p-3.5 transition ${
                        done
                          ? "border-emerald-500/35 bg-emerald-950/15"
                          : "border-slate-800 bg-slate-950/55 hover:border-slate-700"
                      }`}
                    >
                      <div className="flex items-start gap-3">
                        <button
                          type="button"
                          onClick={() => toggle(act.action_id)}
                          aria-label={done ? `Uncheck ${act.action_id}` : `Check ${act.action_id}`}
                          className="mt-0.5 shrink-0 text-slate-400 transition hover:text-emerald-400"
                        >
                          {done ? (
                            <CheckSquare size={18} className="text-emerald-400" />
                          ) : (
                            <Square size={18} />
                          )}
                        </button>
                        <div className="min-w-0 flex-1 space-y-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`text-sm font-semibold ${
                                done ? "text-emerald-200 line-through decoration-emerald-500/50" : "text-slate-100"
                              }`}
                            >
                              {act.title}
                            </span>
                            <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                              {act.action_id}
                            </code>
                            {!isPrio && actPMeta && (
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${actPMeta.className}`}
                              >
                                {actPMeta.label}
                              </span>
                            )}
                            {isPrio && actCMeta && (
                              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                                {actCMeta.label}
                              </span>
                            )}
                          </div>

                          <p className="text-xs leading-relaxed text-slate-300">{act.rationale}</p>

                          <div className="grid gap-2 pt-1 text-[11px] md:grid-cols-3">
                            <div className="rounded border border-slate-800/80 bg-slate-900/60 p-2">
                              <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                                Preconditions
                              </div>
                              <ul className="mt-1 space-y-0.5 text-slate-300">
                                {act.preconditions.length > 0 ? (
                                  act.preconditions.map((p, idx) => <li key={idx}>• {p}</li>)
                                ) : (
                                  <li className="text-slate-500">None specified</li>
                                )}
                              </ul>
                            </div>
                            <div className="rounded border border-slate-800/80 bg-slate-900/60 p-2">
                              <div className="font-mono text-[10px] uppercase tracking-wider text-emerald-400/80">
                                Verification Check
                              </div>
                              <p className="mt-1 text-slate-300">{act.verification_check}</p>
                            </div>
                            <div className="rounded border border-slate-800/80 bg-slate-900/60 p-2">
                              <div className="font-mono text-[10px] uppercase tracking-wider text-sky-400/80">
                                Rollback Safety
                              </div>
                              <p className="mt-1 text-slate-300">{act.rollback_safety}</p>
                            </div>
                          </div>

                          {act.evidence_basis.length > 0 && (
                            <div className="flex flex-wrap items-center gap-1.5 pt-1">
                              <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                                Basis:
                              </span>
                              {act.evidence_basis.slice(0, 8).map((ev) => (
                                <code
                                  key={ev}
                                  className="rounded border border-slate-800 bg-slate-900/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                                >
                                  {ev}
                                </code>
                              ))}
                              {act.evidence_basis.length > 8 && (
                                <span className="font-mono text-[10px] text-slate-500">
                                  +{act.evidence_basis.length - 8} more
                                </span>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </article>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
