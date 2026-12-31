"use client";
import { useMemo, useState, useSyncExternalStore } from "react";
import type { Dag, DagEdge, DagNode } from "../../lib/dag-types";
import { edgeLabel } from "../../app/trace/presentation";
import { layoutDag } from "../../lib/dag-layout";
const colors: Record<number, string> = {
  1: "#8b9cff",
  42161: "#5da9ff",
  8453: "#a78bfa",
  137: "#ec6aa9",
  56: "#f4b55f",
};
const chain = (id: number) =>
  ({
    1: "Ethereum",
    42161: "Arbitrum",
    8453: "Base",
    137: "Polygon",
    56: "BNB",
  })[id] || `Chain ${id}`;
const magnitude = (value: string) => {
  try {
    const [n, d = "1"] = value.split("/");
    const v = (BigInt(n) * BigInt(10) ** BigInt(18)) / BigInt(d);
    return v < BigInt(0) ? -v : v;
  } catch {
    return BigInt(0);
  }
};
function watchWidth(refresh: () => void) {
  const query = window.matchMedia("(max-width: 639px)");
  query.addEventListener("change", refresh);
  return () => query.removeEventListener("change", refresh);
}
export default function DagCanvas({
  dag,
  onSelect,
  selected,
  hop,
  patterns,
  search,
  mode,
  highlight,
  chain: chainFilter,
  cutoff,
}: {
  dag: Dag;
  onSelect: (id: string, edgeId?: string) => void;
  selected: string | null;
  hop: number;
  patterns: string[];
  search: string;
  mode: "fifo" | "haircut" | "diff";
  highlight: boolean;
  chain: number;
  cutoff: string;
}) {
  const [scale, setScale] = useState(1),
    [shift, setShift] = useState({ x: 0, y: 0 });
  const compact = useSyncExternalStore(
    watchWidth,
    () => window.matchMedia("(max-width: 639px)").matches,
    () => false,
  );
  const W = compact ? 400 : 1100,
    H = compact ? 650 : 590;
  const points = useMemo(() => {
    const map = layoutDag(dag, W, H);
    if (!compact) return map;
    const layers = [...new Set(dag.nodes.map((n) => n.layer))].sort(
      (a, b) => a - b,
    );
    for (const [i, l] of layers.entries()) {
      const row = dag.nodes
        .filter((n) => n.layer === l)
        .sort((a, b) => map.get(a.node_id)!.y - map.get(b.node_id)!.y);
      row.forEach((n, j) =>
        map.set(n.node_id, {
          x: ((j + 0.5) * W) / row.length,
          y: 76 + (i * (H - 175)) / Math.max(1, layers.length - 1),
        }),
      );
    }
    return map;
  }, [dag, W, H, compact]);
  const visible = (e: DagEdge) => {
    const a = dag.nodes.find((n) => n.node_id === e.source_node_id),
      b = dag.nodes.find((n) => n.node_id === e.target_node_id);
    return (
      !!a &&
      !!b &&
      (chainFilter === 0 ||
        (a.chain_id === chainFilter && b.chain_id === chainFilter)) &&
      (!cutoff || e.timestamp_utc <= cutoff) &&
      Math.max(a.hop_min, b.hop_min) <= hop &&
      (!patterns.length || e.pattern_tags?.some((p) => patterns.includes(p))) &&
      (!search ||
        `${a.address} ${a.label} ${b.address} ${b.label} ${e.tx_hash}`
          .toLowerCase()
          .includes(search.toLowerCase()))
    );
  };
  const cex = new Set(dag.summary.cex_targets || []),
    path = new Set(
      dag.nodes
        .filter((n) => cex.has(n.node_id))
        .flatMap((n) => (n.metadata?.shortest_path_edge_ids as string[]) || []),
    );
  const edgeMagnitude = (e: DagEdge) =>
    magnitude(
      mode === "fifo"
        ? e.fifo_allocated_raw
        : mode === "haircut"
          ? e.haircut_allocated_raw
          : e.accounting_delta_raw,
    );
  const unit = (e: DagEdge) => e.chain_id + "/" + (e.asset || e.asset_symbol);
  const maxima = new Map<string, bigint>();
  for (const e of dag.edges) {
    const m = edgeMagnitude(e);
    if (m > (maxima.get(unit(e)) || BigInt(0))) maxima.set(unit(e), m);
  }
  const lineWidth = (e: DagEdge) => {
    const maxMagnitude = maxima.get(unit(e)) || BigInt(1);
    const bucket = Number((edgeMagnitude(e) * BigInt(5)) / maxMagnitude);
    return 1 + Math.min(4, bucket);
  };
  const visibleNode = (n: DagNode) =>
    (chainFilter === 0 || n.chain_id === chainFilter) &&
    n.hop_min <= hop &&
    (!cutoff ||
      dag.edges.some(
        (e) =>
          (e.source_node_id === n.node_id || e.target_node_id === n.node_id) &&
          e.timestamp_utc <= cutoff,
      ));
  return (
    <div
      className="relative h-[590px] sm:h-[590px] overflow-hidden rounded-2xl border border-slate-800 bg-[#090f19]"
      onWheel={(e) => {
        if (!e.ctrlKey && !e.metaKey) return;
        setScale((s) => Math.max(0.65, Math.min(2.2, s - e.deltaY * 0.001)));
      }}
    >
      <div className="absolute right-3 top-3 z-10 flex gap-1">
        <button
          className="dag-tool"
          onClick={() => setScale((s) => Math.min(2.2, s + 0.15))}
        >
          ＋
        </button>
        <button
          className="dag-tool"
          onClick={() => setScale((s) => Math.max(0.65, s - 0.15))}
        >
          −
        </button>
        <button
          className="dag-tool"
          onClick={() => {
            setScale(1);
            setShift({ x: 0, y: 0 });
          }}
        >
          Reset
        </button>
      </div>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-full w-full touch-none"
        onPointerDown={(e) => {
          if (e.target === e.currentTarget) {
            const svg = e.currentTarget;
            const factor = 1 / (svg.getScreenCTM()?.a || 1);
            const sx = e.clientX,
              sy = e.clientY,
              base = shift;
            svg.setPointerCapture(e.pointerId);
            const move = (ev: PointerEvent) =>
              setShift({
                x: base.x + (ev.clientX - sx) * factor,
                y: base.y + (ev.clientY - sy) * factor,
              });
            svg.addEventListener("pointermove", move, { once: false });
            const stop = () => {
              svg.removeEventListener("pointermove", move);
              svg.removeEventListener("pointerup", stop);
            };
            svg.addEventListener("pointerup", stop, { once: true });
          }
        }}
      >
        <g
          transform={`translate(${shift.x} ${shift.y}) translate(${W / 2} ${H / 2}) scale(${scale}) translate(${-W / 2} ${-H / 2})`}
        >
          {!compact &&
            [...new Set(dag.nodes.map((n) => n.chain_id))]
              .sort(
                (a, b) =>
                  [1, 42161, 8453, 137, 56].indexOf(a) -
                  [1, 42161, 8453, 137, 56].indexOf(b),
              )
              .map((id, i, lanes) => {
                const laneY = 54 + (i * (H - 104)) / lanes.length;
                return (
                  <g key={`lane-${i}`}>
                    <line
                      x1="30"
                      x2={W - 20}
                      y1={laneY}
                      y2={laneY}
                      stroke="#172335"
                      strokeDasharray="3 9"
                    />
                    <text x="20" y={laneY - 9} fill="#73839a" fontSize="11">
                      {chain(id)}
                    </text>
                  </g>
                );
              })}
          {dag.edges.filter(visible).map((e, i) => {
            const a = points.get(e.source_node_id),
              b = points.get(e.target_node_id);
            if (!a || !b) return null;
            const cross =
              dag.nodes.find((n) => n.node_id === e.source_node_id)
                ?.chain_id !==
              dag.nodes.find((n) => n.node_id === e.target_node_id)?.chain_id;
            const target = dag.nodes.find(
              (n) => n.node_id === e.target_node_id,
            );
            const gap =
              Array.isArray(target?.coverage_gaps) &&
              target.coverage_gaps.length > 0;
            const bend = cross
              ? Math.max(a.x, b.x) + 42 + (i % 3) * 14
              : (a.x + b.x) / 2;
            const active = path.has(e.edge_id);
            const label = edgeLabel(e);
            const swap = e.leg_type === "dex_swap";
            const width = Math.min(220, label.length * 7 + 24);
            const x = Math.max(
              width / 2 + 5,
              Math.min(W - width / 2 - 5, (a.x + b.x) / 2),
            );
            const y = (a.y + b.y) / 2 + (compact ? 16 : -22);
            return (
              <g
                key={e.edge_id}
                onClick={() => onSelect(e.target_node_id, e.edge_id)}
                role={label ? "button" : undefined}
                tabIndex={label ? 0 : undefined}
                aria-label={label || undefined}
                onKeyDown={(ev) => {
                  if (label && (ev.key === "Enter" || ev.key === " ")) {
                    ev.preventDefault();
                    onSelect(e.target_node_id, e.edge_id);
                  }
                }}
                className="cursor-pointer"
              >
                <path
                  d={
                    compact
                      ? `M${a.x},${a.y} C${a.x},${(a.y + b.y) / 2} ${b.x},${(a.y + b.y) / 2} ${b.x},${b.y}`
                      : target?.is_loopback
                        ? `M${a.x},${a.y} Q${(a.x + b.x) / 2},${Math.min(a.y, b.y) - 120} ${b.x},${b.y}`
                        : `M${a.x},${a.y} C${bend},${a.y} ${bend},${b.y} ${b.x},${b.y}`
                  }
                  fill="none"
                  stroke={
                    highlight && active
                      ? "#60e2bd"
                      : cross
                        ? "#e9aa60"
                        : mode === "diff"
                          ? e.accounting_delta_raw === "0"
                            ? "#46617d"
                            : "#d38bfc"
                          : mode === "fifo"
                            ? "#70a9dc"
                            : "#6ac8b7"
                  }
                  strokeWidth={Math.max(
                    lineWidth(e),
                    active && highlight ? 3 : 1,
                  )}
                  strokeDasharray={cross ? "7 5" : gap ? "3 5" : undefined}
                  opacity={highlight && !active ? 0.2 : 0.9}
                />
                {label && (
                  <g transform={`translate(${x},${y})`}>
                    <rect
                      x={-width / 2}
                      y={-13}
                      width={width}
                      height={26}
                      rx={13}
                      stroke={swap ? "#207669" : "#885726"}
                      fill={swap ? "#092c2f" : "#312112"}
                    />
                    <text
                      textAnchor="middle"
                      y={4}
                      fill={swap ? "#89f2db" : "#ffd191"}
                      fontWeight="600"
                      fontSize={12}
                    >
                      {label.length > 29 ? label.slice(0, 28) + "…" : label}
                    </text>
                  </g>
                )}
                <title>
                  {e.asset_symbol} · FIFO {e.fifo_allocated_raw} · Haircut{" "}
                  {e.haircut_allocated_raw}
                </title>
              </g>
            );
          })}
          {dag.nodes.filter(visibleNode).map((n) => {
            const p = points.get(n.node_id);
            if (!p) return null;
            const color = colors[n.chain_id] || "#91a1b7",
              active = selected === n.node_id,
              terminal = cex.has(n.node_id),
              term = n.entity_class?.toLowerCase().includes("cex");
            return (
              <g
                key={n.node_id}
                role="button"
                tabIndex={0}
                aria-label={`Inspect ${n.label || n.address}`}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") onSelect(n.node_id);
                }}
                transform={`translate(${p.x} ${p.y})`}
                onClick={() => onSelect(n.node_id)}
                className="cursor-pointer"
              >
                {n.entity_class === "dex_router" && (
                  <g pointerEvents="none">
                    <rect
                      x="-24"
                      y="-31"
                      width="48"
                      height="15"
                      rx="7"
                      fill="#16302f"
                      stroke="#47b7a5"
                    />
                    <text
                      textAnchor="middle"
                      y="-20"
                      fill="#8ee4d5"
                      fontSize="8"
                      fontWeight="700"
                    >
                      SWAP
                    </text>
                  </g>
                )}
                <circle
                  r={active ? 17 : terminal || term ? 14 : 10}
                  fill="#0c1724"
                  stroke={terminal || term ? "#55d6a7" : color}
                  strokeWidth={active ? 3 : 2}
                />
                <title>
                  {n.label || n.address} · {n.entity_class}
                </title>
                <text
                  pointerEvents="none"
                  textAnchor="middle"
                  y="4"
                  fill={terminal ? "#55d6a7" : "#bfdcff"}
                  fontSize="12"
                >
                  {n.is_loopback
                    ? "↶"
                    : terminal
                      ? "◆"
                      : n.entity_class === "bridge"
                        ? "⇄"
                        : n.entity_class === "mixer"
                          ? "≋"
                          : n.entity_class === "dex_router"
                            ? "⇌"
                            : "●"}
                </text>
                <text
                  textAnchor="middle"
                  stroke="#090f19"
                  strokeWidth={5}
                  paintOrder="stroke"
                  y="34"
                  fill={active ? "#ecf5ff" : "#c1d0e3"}
                  fontSize="14"
                >
                  {n.label
                    ? terminal
                      ? "Exchange"
                      : n.label.split(":")[0].slice(0, 16)
                    : `${n.address.slice(0, 6)}…${n.address.slice(-4)}`}
                </text>
                <text
                  textAnchor="middle"
                  stroke="#090f19"
                  strokeWidth={4}
                  paintOrder="stroke"
                  y="50"
                  fill="#8295af"
                  fontSize="11"
                >
                  {n.is_loopback
                    ? "Loopback"
                    : n.entity_class.replaceAll("_", " ")}{" "}
                  · {n.hop_min}
                </text>
              </g>
            );
          })}
        </g>
      </svg>
      <div className="pointer-events-none absolute bottom-3 left-3 flex gap-3 rounded-lg border border-slate-800 bg-[#08101b]/90 px-3 py-2 text-[10px] text-slate-400">
        <span>● entity</span>
        <span className="text-emerald-300">● CEX target</span>
        <span className="text-amber-300">╌ bridge</span>
        <span>width by asset</span>
      </div>
    </div>
  );
}
