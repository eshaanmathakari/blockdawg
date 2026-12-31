"use client";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ArrowLeft,
  Download,
  Expand,
  Search,
  ShieldCheck,
  Snowflake,
  Tag,
  GitBranch,
  AlertTriangle,
} from "lucide-react";
import DagCanvas from "../../../components/dag/DagCanvas";
import type { DagEdge, DagNode, Job } from "../../../lib/dag-types";
const api = "/api/v2/observatory/trace";
type Packet = {
  packet_sha256: string;
  dag_content_sha256: string;
  exchange_requests: {
    service_name: string;
    outreach_template_subject: string;
    outreach_template_body: string;
    deposits: unknown[];
  }[];
};
type Detail = {
  principal_raw: string;
  fifo: Record<string, string>;
  haircut: Record<string, string>;
};
function exact(raw: string, decimals: number) {
  const [top, bottom = "1"] = raw.split("/");
  const n = BigInt(top),
    d = BigInt(bottom) * BigInt(10) ** BigInt(decimals);
  let a = n < 0 ? -n : n;
  const sign = n < 0 ? "-" : "";
  let str = sign + (a / d).toString();
  a %= d;
  if (!a) return str;
  str += ".";
  for (let k = 0; k < Math.max(24, decimals) && a; k++) {
    a *= BigInt(10);
    str += (a / d).toString();
    a %= d;
  }
  return str + (a ? "…" : "");
}
function stable(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(stable).join(",") + "]";
  if (value !== null && typeof value === "object")
    return (
      "{" +
      Object.entries(value)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([k, v]) => JSON.stringify(k) + ":" + stable(v))
        .join(",") +
      "}"
    );
  return JSON.stringify(value);
}
async function verifyPin(packet: Packet) {
  const { packet_sha256, ...body } = packet;
  if (!crypto.subtle) return false;
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(stable(body)),
  );
  return (
    Array.from(new Uint8Array(buf), (v) =>
      v.toString(16).padStart(2, "0"),
    ).join("") === packet_sha256
  );
}
function fmt(e: DagEdge, method: "fifo" | "haircut") {
  const n = method === "fifo" ? e.fifo_allocated_raw : e.haircut_allocated_raw;
  return `${n} raw · ${exact(n, e.decimals)} ${e.asset_symbol}`;
}
export default function TraceDetail({
  params,
}: {
  params: Promise<{ jobId: string }>;
}) {
  const [id, setId] = useState("");
  useEffect(() => {
    void params.then((p) => setId(p.jobId));
  }, [params]);
  const [job, setJob] = useState<Job | null>(null),
    [selected, setSelected] = useState<string | null>(null),
    [hop, setHop] = useState(12),
    [query, setQuery] = useState(""),
    [patterns, setPatterns] = useState<string[]>([]),
    [mode, setMode] = useState<"fifo" | "haircut" | "diff">("fifo"),
    [modal, setModal] = useState(false),
    [annotation, setAnnotation] = useState({ kind: "tag", value: "" }),
    [chain, setChain] = useState(0),
    [time, setTime] = useState<number | null>(null),
    [highlight, setHighlight] = useState(false),
    [packet, setPacket] = useState<Packet | null>(null),
    [verified, setVerified] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const [watching, setWatching] = useState(false),
    [watchEvents, setWatchEvents] = useState<
      Array<{ event_type: string; node_id: string; tx_hash: string }>
    >([]);
  const load = useCallback(async () => {
    if (!id) return;
    try {
      const r = await fetch(`${api}/jobs/${id}`);
      const j = await r.json();
      if (r.ok) {
        setJob(j);
        if (j.dag)
          setHop(Math.max(...j.dag.nodes.map((n: DagNode) => n.hop_max), 0));
      } else setError(j.detail || "Job unavailable");
    } catch (e) {
      setError(String(e));
    }
  }, [id]);
  useEffect(() => {
    const timer = setTimeout(() => void load(), 0);
    return () => clearTimeout(timer);
  }, [load]);
  useEffect(() => {
    if (!id || ["failed", "completed", "cancelled"].includes(job?.status || ""))
      return;
    const stream = new EventSource(`${api}/jobs/${id}/events`);
    for (const event of [
      "completed",
      "failed",
      "cancelled",
      "dag_updated",
      "node_discovered",
      "bridge_correlated",
      "gap_recorded",
    ]) {
      stream.addEventListener(event, () => {
        void load();
      });
    }
    const timer = setInterval(() => void load(), 2000);
    return () => {
      stream.close();
      clearInterval(timer);
    };
  }, [id, job?.status, load]);
  useEffect(() => {
    if (!id) return;
    fetch(`${api}/jobs/${id}/watch`)
      .then((r) => (r.ok ? r.json() : null))
      .then((x) => setWatching(Boolean(x?.active)))
      .catch(() => {});
  }, [id]);
  useEffect(() => {
    if (!id || !watching) return;
    const source = new EventSource(`${api}/jobs/${id}/watch/events`);
    source.addEventListener("coverage_gap", (e) => {
      setError("Watch coverage gap · " + JSON.parse(e.data).reason);
    });
    source.onmessage = (e) => {
      try {
        setWatchEvents((xs) => [JSON.parse(e.data), ...xs].slice(0, 5));
      } catch {}
    };
    return () => source.close();
  }, [id, watching]);
  async function toggleWatch() {
    const r = await fetch(`${api}/jobs/${id}/watch`, {
      method: watching ? "DELETE" : "POST",
      headers: { "content-type": "application/json" },
      body: watching ? undefined : JSON.stringify({}),
    });
    if (r.ok) {
      const x = await r.json();
      setWatching(Boolean(x.active));
    } else {
      setError((await r.json()).detail || "Watch unavailable");
    }
  }
  const dag = job?.dag;
  const dates = [
    ...new Set(dag?.edges.map((e) => e.timestamp_utc) || []),
  ].sort();
  const details = (dag?.summary.conservation_check?.details || []) as Detail[];
  const measure = (key: string) =>
    details
      .map((d, i) => {
        const s = dag?.seeds[i] as { decimals: number; asset_symbol: string };
        const show = (v: string) => exact(v, s.decimals);
        return (
          (key === "principal"
            ? show(d.principal_raw)
            : show(d.fifo[key]) + " / " + show(d.haircut[key])) +
          " " +
          s.asset_symbol
        );
      })
      .join(" · ") || "Unknown";
  async function review() {
    setBusy(true);
    setError("");
    setVerified(false);
    setPacket(null);
    try {
      const response = await fetch(
        api + "/jobs/" + id + "/freeze-packet?format=json",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        },
      );
      const result = await response.json();
      if (!response.ok) throw Error(result.detail || "Packet unavailable");
      if (result.dag_content_sha256 !== dag?.content_sha256)
        throw Error("Job changed. Refresh to review this snapshot.");
      setVerified(await verifyPin(result));
      setPacket(result);
      setModal(true);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  const node = dag?.nodes.find((n) => n.node_id === selected) ?? null;
  const incoming =
      dag?.edges.filter((e) => e.target_node_id === selected) || [],
    outgoing = dag?.edges.filter((e) => e.source_node_id === selected) || [];
  const patternList = useMemo(
    () =>
      [
        ...new Set(dag?.edges.flatMap((e) => e.pattern_tags || []) || []),
      ].sort(),
    [dag],
  );
  async function post(path: string, payload: Record<string, unknown>) {
    setBusy(true);
    setError("");
    try {
      const r = await fetch(`${api}/jobs/${id}/${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = path.startsWith("freeze-packet")
        ? await r.text()
        : await r.json();
      if (!r.ok)
        throw Error(
          typeof data === "string" ? data : data.detail || "Request failed",
        );
      if (path === "expand") {
        setTime(null);
        await load();
      } else if (path === "annotate") {
        setAnnotation({ ...annotation, value: "" });
        await load();
      } else if (path.startsWith("freeze-packet")) {
        const blob = new Blob([data], {
          type: path.endsWith("json") ? "application/json" : "text/plain",
        });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `${id}-freeze.${path.split("=")[1]}`;
        a.click();
        URL.revokeObjectURL(a.href);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const label = (n: DagNode) =>
    n.label || `${n.address.slice(0, 8)}…${n.address.slice(-6)}`;
  return (
    <main className="min-h-screen bg-[#070b12] text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-[#080d15]/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1500px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <Link
              href="/trace"
              className="rounded-lg border border-slate-800 p-2 text-slate-400 hover:text-white"
            >
              <ArrowLeft size={15} />
            </Link>
            <Link href="/scan" className="text-xs text-cyan-300">
              Evidence review
            </Link>
            <div>
              <p className="text-sm font-semibold">Investigation studio</p>
              <p className="font-mono text-[10px] text-slate-500">
                {id || "Loading job…"}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`rounded-full px-2.5 py-1 text-[10px] ${job?.status === "completed" ? "bg-emerald-400/10 text-emerald-300" : "bg-amber-400/10 text-amber-200"}`}
            >
              ● {job?.status || "connecting"}
            </span>
            {job?.status === "running" && (
              <button
                className="dag-action"
                onClick={() => void post("cancel", {})}
              >
                Cancel
              </button>
            )}
            <button
              onClick={() => void review()}
              disabled={!dag?.seeds.length || busy || job?.status === "running"}
              className="flex items-center gap-2 rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-[#071019] disabled:opacity-40"
            >
              <Snowflake size={14} /> Freeze packet
            </button>
            <button disabled={!dag} onClick={() => void toggleWatch()} className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-cyan-300 disabled:opacity-40">
              {watching ? "Stop watch" : "Watch unspent wallets"}
            </button>
          </div>
        </div>
      </header>
      {!dag ? (
        <div className="mx-auto max-w-5xl px-5 py-16">
          <div className="rounded-2xl border border-slate-800 bg-[#0b111b] p-8 text-center">
            <ActivityIcon />
            <h1 className="mt-4 text-xl font-medium">
              {error || `Trace ${job?.status || "starting"}`}
            </h1>
            <p className="mt-2 text-sm text-slate-500">
              {job?.progress?.phase
                ? String(job.progress.phase)
                : "Waiting for the first graph snapshot…"}
            </p>
            {error && (
              <button
                className="mt-4 text-sm text-cyan-300"
                onClick={() => void load()}
              >
                Retry connection
              </button>
            )}
          </div>
        </div>
      ) : (
        <div className="mx-auto max-w-[1500px] px-3 py-4 sm:px-6">
          <div className="mb-3 flex flex-wrap items-center gap-3 text-xs text-slate-400">
            <strong className="text-amber-300">
              {dag.mode === "demo_scenario"
                ? "Synthetic exercise · do not send"
                : "Unverified observations"}
            </strong>
            {dag.nodes.length} nodes · {dag.edges.length} transfers · Full
            snapshot totals
            {error && (
              <span role="alert" className="text-red-300">
                {error}
              </span>
            )}
          </div>
          {watching && <p className="mb-3 text-xs text-sky-300">{dag.mode === "demo_scenario" ? "Demo watch saved. Synthetic wallets are never polled." : "Polling one wallet every 10 seconds while this view is open."}</p>}
          {watchEvents.length > 0 && (
            <div className="mb-3 rounded-xl border border-cyan-400/20 bg-cyan-400/[.04] p-3 text-[10px] text-slate-300">
              <b className="text-cyan-200">Live watch events</b>
              {watchEvents.map((x, i) => (
                <p key={i} className="mt-1">
                  {x.event_type} · {x.node_id} · {x.tx_hash}
                </p>
              ))}
            </div>
          )}
          <div className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-4 [overflow-wrap:anywhere]">
            {[
              ["SEED PRINCIPAL", measure("principal")],
              ["CEX · FIFO / HAIRCUT", measure("cex_raw")],
              ["HELD · FIFO / HAIRCUT", measure("held_raw")],
              ["COVERAGE GAPS", dag.summary.coverage_gaps?.length || 0],
            ].map(([k, v]) => (
              <div
                key={String(k)}
                className="rounded-xl border border-slate-800 bg-[#0b111b] px-3 py-2"
              >
                <p className="text-[9px] tracking-widest text-slate-500">{k}</p>
                <p className="mt-1 text-lg font-medium">{v}</p>
              </div>
            ))}
          </div>
          <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_350px]">
            <section className="min-w-0">
              <div className="mb-2 flex flex-wrap items-center gap-2 rounded-xl border border-slate-800 bg-[#0b111b] p-2">
                <div className="relative min-w-40 flex-1">
                  <Search
                    className="absolute left-2 top-2.5 text-slate-600"
                    size={13}
                  />
                  <input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Search address, label, tx"
                    className="dag-input !py-2 !pl-7 !text-xs"
                  />
                </div>
                <div className="flex gap-1">
                  {["fifo", "haircut", "diff"].map((m) => (
                    <button
                      key={m}
                      onClick={() => setMode(m as "fifo" | "haircut" | "diff")}
                      className={`rounded-md px-2 py-1.5 text-[10px] uppercase ${mode === m ? "bg-cyan-400/15 text-cyan-200" : "text-slate-500"}`}
                    >
                      {m === "fifo"
                        ? "FIFO"
                        : m === "diff"
                          ? "Diff"
                          : "Haircut"}
                    </button>
                  ))}
                </div>
                <label className="flex items-center gap-2 text-[10px] text-slate-500">
                  Hop {hop}
                  <input
                    type="range"
                    min="0"
                    max={Math.max(1, ...dag.nodes.map((n) => n.hop_max))}
                    value={hop}
                    onChange={(e) => setHop(Number(e.target.value))}
                  />
                </label>
              </div>
              <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
                <select
                  aria-label="Chain filter"
                  className="dag-input !w-auto"
                  value={chain}
                  onChange={(e) => setChain(Number(e.target.value))}
                >
                  <option value="0">All chains</option>
                  {[...new Set(dag.nodes.map((n) => n.chain_id))].map((c) => (
                    <option key={c} value={c}>
                      Chain {c}
                    </option>
                  ))}
                </select>
                <button
                  aria-pressed={highlight}
                  className={
                    "dag-action " + (highlight ? "!text-cyan-300" : "")
                  }
                  onClick={() => setHighlight(!highlight)}
                >
                  Highlight shortest path to CEX
                </button>
                {!!dates.length && (
                  <label className="flex flex-wrap items-center gap-2 text-slate-400">
                    Time{" "}
                    <input
                      type="range"
                      min={0}
                      max={dates.length - 1}
                      value={time ?? dates.length - 1}
                      onChange={(e) => setTime(Number(e.target.value))}
                    />
                    {dates[time ?? dates.length - 1]}
                  </label>
                )}
              </div>
              <div className="mb-2 flex flex-wrap gap-1">
                {patternList.map((p) => (
                  <button
                    key={p}
                    onClick={() =>
                      setPatterns((xs) =>
                        xs.includes(p) ? xs.filter((x) => x !== p) : [...xs, p],
                      )
                    }
                    className={`rounded-full border px-2 py-1 text-[9px] ${patterns.includes(p) ? "border-violet-400/50 bg-violet-400/10 text-violet-200" : "border-slate-800 text-slate-500"}`}
                  >
                    {p}
                  </button>
                ))}
              </div>
              <DagCanvas
                dag={dag}
                mode={mode}
                chain={chain}
                highlight={highlight}
                cutoff={time === null ? "" : dates[time]}
                selected={selected}
                onSelect={setSelected}
                hop={hop}
                patterns={patterns}
                search={query}
              />
              <div className="mt-2 flex items-start gap-2 rounded-xl border border-slate-800 bg-[#0b111b] p-3 text-[10px] leading-5 text-slate-500">
                <AlertTriangle
                  size={14}
                  className="mt-0.5 shrink-0 text-amber-300"
                />
                FIFO (Clayton’s Case) and Haircut (Pro-Rata) are accounting
                conventions. They establish neither ownership, guilt, nor
                individual coin provenance. Verify labels and coverage gaps
                independently before outreach.
              </div>
              {!!dag.summary.coverage_gaps.length && (
                <details
                  className="my-3 rounded-lg border border-amber-400/20 p-3 text-xs text-amber-200"
                  open={!dag.seeds.length}
                >
                  <summary>
                    Coverage gaps ({dag.summary.coverage_gaps.length})
                  </summary>
                  {dag.summary.coverage_gaps.map((g, i) => (
                    <p className="mt-2 break-all font-mono" key={i}>
                      {JSON.stringify(g)}
                    </p>
                  ))}
                </details>
              )}
            </section>
            <aside className="min-w-0 space-y-3 [overflow-wrap:anywhere]">
              <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-4">
                <div className="flex items-center justify-between">
                  <p className="text-[10px] uppercase tracking-widest text-slate-500">
                    Node inspector
                  </p>
                  {node && (
                    <span className="rounded bg-cyan-400/10 px-2 py-1 text-[9px] text-cyan-200">
                      hop {node.hop_min}
                    </span>
                  )}
                </div>
                {node ? (
                  <>
                    <h2 className="mt-3 font-medium">{label(node)}</h2>
                    <Link className="text-xs text-cyan-300" href={`/scan?address=${encodeURIComponent(node.address)}&chain=${node.chain_id}`}>Review evidence →</Link>
                    <p className="mt-1 break-all font-mono text-[10px] text-slate-500">
                      {node.address}
                    </p>
                    <div className="mt-3 grid grid-cols-2 gap-2 text-[10px]">
                      <div className="rounded-lg bg-[#080d15] p-2">
                        <span className="text-slate-600">ENTITY</span>
                        <p className="mt-1 text-slate-300">
                          {node.entity_class}
                        </p>
                      </div>
                      <div className="rounded-lg bg-[#080d15] p-2">
                        <span className="text-slate-600">LABEL SOURCE</span>
                        <p className="mt-1 text-slate-300">
                          {node.label_source || "unverified"}
                        </p>
                      </div>
                    </div>
                    {node.label_source &&
                      node.label_source.startsWith("http") && (
                        <a
                          href={node.label_source}
                          target="_blank"
                          rel="noreferrer"
                          className="mt-2 block text-[10px] text-cyan-300"
                        >
                          Open label source ↗
                        </a>
                      )}
                    <p className="mt-3 text-[10px] text-slate-500">
                      {incoming.length} inbound · {outgoing.length} outbound ·{" "}
                      {Array.isArray(node.coverage_gaps)
                        ? node.coverage_gaps.length
                        : 0}{" "}
                      coverage gaps
                    </p>
                    <p className="my-2 text-xs text-slate-400">
                      {String(node.label_tier)} · Remaining raw FIFO{" "}
                      {String(node.remaining_raw_fifo)} / Haircut{" "}
                      {String(node.remaining_raw_haircut)}
                    </p>
                    {job?.annotations
                      ?.filter((a) => a.node_id === selected)
                      .map((a) => (
                        <p
                          className="text-xs text-cyan-300"
                          key={String(a.annotation_id)}
                        >
                          {String(a.kind)} · {String(a.value)}
                        </p>
                      ))}
                    <div className="mt-3 flex flex-wrap gap-1">
                      <button
                        disabled={busy || !node.expandable}
                        onClick={() =>
                          void post("expand", {
                            node_id: node.node_id,
                            additional_hops: 1,
                            correlate_bridges: true,
                            budget: 100,
                          })
                        }
                        className="dag-action"
                      >
                        <Expand size={12} /> +1 hop
                      </button>
                      <button
                        disabled={busy || !node.expandable}
                        onClick={() =>
                          void post("expand", {
                            node_id: node.node_id,
                            additional_hops: 2,
                            correlate_bridges: true,
                            budget: 250,
                          })
                        }
                        className="dag-action"
                      >
                        <GitBranch size={12} /> +2 hops
                      </button>
                    </div>
                    <div className="mt-4 border-t border-slate-800 pt-3">
                      <p className="mb-2 text-[9px] uppercase tracking-widest text-slate-600">
                        Annotation
                      </p>
                      <div className="flex gap-1">
                        <select
                          value={annotation.kind}
                          onChange={(e) =>
                            setAnnotation({
                              ...annotation,
                              kind: e.target.value,
                            })
                          }
                          className="dag-input !w-28 !py-1.5 !text-[10px]"
                        >
                          <option value="tag">tag</option>
                          <option value="label_override">label override</option>
                          <option value="note">note</option>
                        </select>
                        <input
                          value={annotation.value}
                          onChange={(e) =>
                            setAnnotation({
                              ...annotation,
                              value: e.target.value,
                            })
                          }
                          placeholder="Analyst value"
                          className="dag-input !py-1.5 !text-[10px]"
                        />
                      </div>
                      <button
                        onClick={() =>
                          void post("annotate", {
                            node_id: node.node_id,
                            ...annotation,
                          })
                        }
                        disabled={!annotation.value || busy}
                        className="mt-2 text-[10px] text-cyan-300"
                      >
                        <Tag size={12} className="mr-1 inline" />
                        Save annotation
                      </button>
                    </div>
                  </>
                ) : (
                  <p className="mt-3 text-xs text-slate-600">
                    Select an address in the graph to inspect it.
                  </p>
                )}
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-4">
                <div className="flex items-center justify-between">
                  <p className="text-[10px] uppercase tracking-widest text-slate-500">
                    Selected edge
                  </p>
                  <span className="text-[9px] text-slate-600">
                    raw + decimal
                  </span>
                </div>
                {incoming[0] || outgoing[0] ? (
                  (() => {
                    const e = (incoming[0] || outgoing[0])!;
                    return (
                      <div className="mt-3 text-[10px]">
                        <p className="font-medium text-slate-200">
                          {e.asset_symbol} · {e.bridge_protocol || e.leg_type}
                        </p>
                        <p className="mt-1 text-slate-500">
                          {e.timestamp_utc} · log {e.log_index}
                        </p>
                        <a
                          className="mt-2 block break-all font-mono text-cyan-300"
                          href={`${({ 1: "https://etherscan.io", 42161: "https://arbiscan.io", 8453: "https://basescan.org", 137: "https://polygonscan.com", 56: "https://bscscan.com" } as Record<number, string>)[e.chain_id] || "https://etherscan.io"}/tx/${e.tx_hash}`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {e.tx_hash.slice(0, 16)}… ↗
                        </a>
                        <div className="mt-3 space-y-1 rounded-lg bg-[#080d15] p-2">
                          <p>
                            <span className="text-slate-600">FIFO </span>
                            {fmt(e, "fifo")}
                          </p>
                          <p>
                            <span className="text-slate-600">HAIRCUT </span>
                            {fmt(e, "haircut")}
                          </p>
                          <p className="text-amber-200">
                            <span className="text-slate-600">DELTA </span>
                            {e.accounting_delta_raw} raw ·{" "}
                            {exact(e.accounting_delta_raw, e.decimals)}{" "}
                            {e.asset_symbol}
                          </p>
                        </div>
                      </div>
                    );
                  })()
                ) : (
                  <p className="mt-3 text-xs text-slate-600">
                    Choose an edge or node.
                  </p>
                )}
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-4">
                <p className="text-[10px] uppercase tracking-widest text-slate-500">
                  Freeze evidence packet
                </p>
                <p className="mt-2 break-all font-mono text-[9px] text-emerald-300">
                  SHA-256 · {dag.content_sha256}
                </p>
                <div className="mt-3 grid grid-cols-2 gap-1">
                  {["json", "md", "csv", "html"].map((f) => (
                    <button
                      key={f}
                      onClick={() => void post(`freeze-packet?format=${f}`, {})}
                      className="dag-action justify-center"
                    >
                      <Download size={11} />
                      {f.toUpperCase()}
                    </button>
                  ))}
                </div>
                <button
                  onClick={() => void review()}
                  className="mt-2 w-full rounded-lg border border-cyan-500/30 py-2 text-[10px] text-cyan-200"
                >
                  Review exchange outreach preview
                </button>
              </div>
            </aside>
          </div>
        </div>
      )}
      {modal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3"
          onClick={() => setModal(false)}
        >
          <div
            role="dialog"
            aria-label="Freeze packet"
            className="max-h-[95vh] overflow-auto w-full max-w-xl rounded-2xl border border-slate-700 bg-[#0b111b] p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between">
              <div>
                <p className="text-[10px] uppercase tracking-widest text-cyan-300">
                  Evidence freeze
                </p>
                <h2 className="mt-1 text-xl font-semibold">
                  Review packet & outreach
                </h2>
              </div>
              <button
                onClick={() => setModal(false)}
                className="text-slate-500"
              >
                ✕
              </button>
            </div>
            <p className="mt-3 text-xs leading-5 text-slate-400">
              The packet preserves the pinned DAG and separates observed
              transfers from accounting allocations. Exchange requests should
              ask for preservation and verification, without asserting
              attribution.
            </p>
            {packet && (
              <div className="mt-4 max-h-[55vh] space-y-3 overflow-auto break-words text-xs">
                <p className="break-all font-mono text-emerald-300">
                  {verified ? "SHA-256 verified" : "Verify offline"} ·{" "}
                  {packet.packet_sha256}
                </p>
                {!packet.exchange_requests.length && (
                  <p>No labelled exchange deposits in this snapshot.</p>
                )}
                {packet.exchange_requests.map((r, i) => (
                  <article key={i} className="rounded-lg bg-slate-950 p-3">
                    <strong>
                      {r.service_name} · {r.deposits.length}{" "}
                      {r.deposits.length === 1 ? "deposit" : "deposits"}
                    </strong>
                    <p className="my-2">{r.outreach_template_subject}</p>
                    <p className="whitespace-pre-wrap text-slate-400 [overflow-wrap:anywhere]">
                      {r.outreach_template_body}
                    </p>
                    <button
                      className="dag-action mt-3"
                      onClick={() =>
                        void navigator.clipboard?.writeText(
                          r.outreach_template_subject +
                            "\n\n" +
                            r.outreach_template_body,
                        )
                      }
                    >
                      Copy outreach
                    </button>
                  </article>
                ))}
              </div>
            )}
            <div className="mt-3 flex flex-wrap gap-2">
              {["json", "md", "csv", "html"].map((f) => (
                <button
                  key={f}
                  className="dag-action"
                  onClick={() => void post("freeze-packet?format=" + f, {})}
                >
                  Download {f.toUpperCase()}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
      {error && dag && (
        <div className="fixed bottom-3 right-3 max-w-sm rounded-lg border border-rose-500/30 bg-rose-950/90 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}
    </main>
  );
}
function ActivityIcon() {
  return (
    <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/10">
      <ShieldCheck className="text-cyan-300" />
    </div>
  );
}
