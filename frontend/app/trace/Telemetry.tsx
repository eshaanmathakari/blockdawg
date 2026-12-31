"use client";
import { useEffect, useState } from "react";
import type { Provider, Job } from "../../lib/dag-types";
import { chainName } from "./presentation";
export default function Telemetry({ job }: { job?: Job | null }) {
  const [rows, setRows] = useState<Provider[]>([]),
    [failed, setFailed] = useState(false),
    [open, setOpen] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    async function refresh() {
      try {
        const response = await fetch(
          "/api/v2/observatory/trace/providers/health",
          { signal: controller.signal, cache: "no-store" },
        );
        if (!response.ok) throw Error();
        const data = await response.json();
        setRows(data.providers);
        setFailed(false);
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      }
    }
    void refresh();
    const timer = open ? setInterval(refresh, 10000) : undefined;
    return () => {
      clearInterval(timer);
      controller.abort();
    };
  }, [open, job?.status]);
  const blocked = rows.filter(
    (x) => x.state !== "closed" || x.backoff_ms > 0,
  ).length;
  const used = job?.progress?.budget_consumed;
  return (
    <details
      onToggle={(ev) => setOpen(ev.currentTarget.open)}
      className="mb-4 rounded-xl border border-slate-800 bg-[#0b111b] text-xs text-slate-400"
    >
      <summary className="cursor-pointer p-3">
        <span className="font-medium text-slate-200">Provider health</span>
        {failed
          ? " · Unavailable"
          : rows.length > 0 && (
              <>
                {" "}
                · {new Set(rows.map((x) => x.chain_id)).size} chains ·{" "}
                {[...new Set(rows.map((x) => x.mode))].join(" + ")}{" "}
                <span
                  className={blocked ? "text-amber-300" : "text-emerald-300"}
                >
                  {" "}
                  · {blocked ? blocked + " backing off" : "No open circuits"}
                </span>
              </>
            )}
        {job?.request?.mode === "live" && (
          <span className="ml-2 inline-block text-cyan-200">
            Budget used {typeof used === "number" ? used : "—"} /{" "}
            {job.request.max_budget} calls
            {typeof job.progress?.expansion_consumed === "number" && (
              <>
                {" "}
                · Last expansion {job.progress.expansion_consumed} /{" "}
                {String(job.progress.expansion_budget)}
              </>
            )}
          </span>
        )}
        {job?.request && job.request.mode !== "live" && (
          <span className="ml-2 inline-block text-cyan-200">
            Offline · 0 provider calls
          </span>
        )}
      </summary>
      {!failed && (
        <div className="border-t border-slate-800 px-3 pb-3">
          <p className="py-3">
            Process totals · refreshed every 10 seconds. Closed circuits accept
            requests. Idle providers have no measured availability.
          </p>
          <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
            {[...new Set(rows.map((x) => x.chain_id))].map((id) => (
              <div key={id} className="rounded-lg bg-[#080d15] p-3">
                <b className="text-slate-200">{chainName(id)}</b>
                {rows
                  .filter((x) => x.chain_id === id)
                  .map((x) => (
                    <div
                      className="mt-2 flex flex-wrap justify-between gap-1 border-t border-slate-800 pt-2 text-[11px]"
                      key={x.provider + x.kind}
                    >
                      <span>
                        {x.provider} · {x.kind} · {x.mode}
                      </span>
                      <span
                        className={
                          x.state !== "closed" || x.backoff_ms
                            ? "text-amber-300"
                            : "text-emerald-300"
                        }
                      >
                        {x.state}
                        {x.backoff_ms > 0 && " · " + x.backoff_ms + " ms"}
                      </span>
                      <span className="w-full">
                        {x.requests} requests · {x.errors} errors
                      </span>
                    </div>
                  ))}
              </div>
            ))}
          </div>
        </div>
      )}
    </details>
  );
}
