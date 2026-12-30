"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Clock,
  GitBranch,
  Maximize2,
  Pause,
  Play,
  SkipBack,
  SkipForward,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  computeTimelineBounds,
  fetchIncidentGraph,
  formatUtcTimestamp,
  getMilestoneTs,
  shortHash,
  type GraphEdge,
  type GraphNode,
  type GraphNodeType,
  type IncidentGraphResponse,
} from "../lib/ObservatoryClient";

const NODE_STYLE: Record<
  GraphNodeType,
  { color: string; stroke: string; label: string; radius: number }
> = {
  incident: { color: "#0ea5e9", stroke: "#7dd3fc", label: "Incident", radius: 22 },
  protocol: { color: "#6366f1", stroke: "#a5b4fc", label: "Protocol", radius: 17 },
  contract: { color: "#3b82f6", stroke: "#93c5fd", label: "Contract", radius: 14 },
  address: { color: "#14b8a6", stroke: "#5eead4", label: "Address", radius: 13 },
  transaction: { color: "#06b6d4", stroke: "#67e8f9", label: "Transaction", radius: 13 },
  attack_vector: { color: "#f43f5e", stroke: "#fda4af", label: "Attack Vector", radius: 16 },
  disclosure: { color: "#f59e0b", stroke: "#fcd34d", label: "Disclosure", radius: 14 },
  accounting_report: { color: "#10b981", stroke: "#6ee7b7", label: "Accounting", radius: 15 },
  recovery_event: { color: "#22c55e", stroke: "#86efac", label: "Recovery", radius: 15 },
  defensive_action: { color: "#8b5cf6", stroke: "#c4b5fd", label: "Defense Action", radius: 13 },
};

const SVG_W = 960;
const SVG_H = 560;
const CX = SVG_W / 2;
const CY = SVG_H / 2;

function computeDeterministicLayout(nodes: GraphNode[]): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  if (nodes.length === 0) return pos;

  const centerNodes = nodes.filter((n) => n.node_type === "incident");
  const innerTypes = new Set<GraphNodeType>([
    "protocol",
    "attack_vector",
    "contract",
    "transaction",
  ]);
  const innerNodes = nodes.filter((n) => innerTypes.has(n.node_type));
  const outerNodes = nodes.filter(
    (n) => n.node_type !== "incident" && !innerTypes.has(n.node_type),
  );

  centerNodes.forEach((n, idx) => {
    const offset = centerNodes.length === 1 ? 0 : (idx - (centerNodes.length - 1) / 2) * 90;
    pos.set(n.node_id, { x: CX + offset, y: CY });
  });

  // Place inner ring nodes with generous horizontal/vertical separation
  innerNodes.forEach((n, idx) => {
    const angle = (idx / Math.max(1, innerNodes.length)) * Math.PI * 2 - Math.PI / 2;
    const rx = innerNodes.length > 5 ? 185 : 155;
    const ry = innerNodes.length > 5 ? 132 : 112;
    pos.set(n.node_id, {
      x: CX + Math.cos(angle) * rx,
      y: CY + Math.sin(angle) * ry,
    });
  });

  // Offset outer ring angles halfway between inner node angles to prevent edge/node crossings
  const innerStep = innerNodes.length > 0 ? (Math.PI * 2) / innerNodes.length : 0;
  const outerStart = -Math.PI / 2 + innerStep * 0.5;
  outerNodes.forEach((n, idx) => {
    const angle = outerStart + (idx / Math.max(1, outerNodes.length)) * Math.PI * 2;
    const stagger = outerNodes.length > 8 ? (idx % 2 === 0 ? 1.03 : 0.9) : 1;
    const rx = 385 * stagger;
    const ry = 225 * stagger;
    pos.set(n.node_id, {
      x: CX + Math.cos(angle) * rx,
      y: CY + Math.sin(angle) * ry,
    });
  });

  // Fallback for any node missed
  nodes.forEach((n, idx) => {
    if (!pos.has(n.node_id)) {
      pos.set(n.node_id, { x: 90 + (idx % 6) * 140, y: 70 + Math.floor(idx / 6) * 90 });
    }
  });

  return pos;
}

function truncateLabel(text: string, max = 20): string {
  if (text.length <= max) return text;
  return text.slice(0, max - 1) + "…";
}

export default function TemporalGraphPanel({
  incidentId,
  initialGraph,
  refreshKey = 0,
  onAsOfChange,
}: {
  incidentId: string;
  initialGraph: IncidentGraphResponse | null;
  refreshKey?: number;
  onAsOfChange?: (asOfTs: number | null) => void;
}) {
  const [graph, setGraph] = useState<IncidentGraphResponse | null>(initialGraph);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [timeline, setTimeline] = useState<number[]>(initialGraph?.timeline_timestamps || []);
  const [allMilestones, setAllMilestones] = useState(initialGraph?.revision_milestones || []);
  const [selectedIndex, setSelectedIndex] = useState<number>(
    Math.max(0, (initialGraph?.timeline_timestamps?.length || 1) - 1),
  );
  const [playing, setPlaying] = useState(false);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef<{ active: boolean; startX: number; startY: number; origX: number; origY: number }>({
    active: false,
    startX: 0,
    startY: 0,
    origX: 0,
    origY: 0,
  });

  useEffect(() => {
    if (!initialGraph) return;
    setGraph(initialGraph);
    const bounds = computeTimelineBounds(initialGraph.timeline_timestamps || []);
    setTimeline(bounds.sorted);
    setAllMilestones(initialGraph.revision_milestones || []);
    setSelectedIndex(Math.max(0, bounds.sorted.length - 1));
    const incNode = initialGraph.snapshot.nodes.find((n) => n.node_type === "incident");
    setSelectedNodeId(incNode?.node_id || initialGraph.snapshot.nodes[0]?.node_id || null);
    setSelectedEdgeId(null);
  }, [initialGraph, refreshKey]);

  const loadAtTimestamp = useCallback(
    async (ts: number, fullMaxTs?: number | null) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchIncidentGraph(incidentId, ts);
        setGraph(res);
        // Notify parent so Incident detail & Investigator brief also scrub strictly <= as_of
        if (onAsOfChange) {
          const isLatest = typeof fullMaxTs === "number" && ts >= fullMaxTs;
          onAsOfChange(isLatest ? null : ts);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setLoading(false);
      }
    },
    [incidentId, onAsOfChange],
  );

  const handleStep = (index: number) => {
    if (timeline.length === 0) return;
    const clamped = Math.max(0, Math.min(timeline.length - 1, index));
    setSelectedIndex(clamped);
    const fullMax = timeline[timeline.length - 1] ?? null;
    void loadAtTimestamp(timeline[clamped], fullMax);
  };

  useEffect(() => {
    if (!playing || timeline.length <= 1) return;
    const timer = setInterval(() => {
      setSelectedIndex((prev) => {
        const next = prev + 1;
        if (next >= timeline.length) {
          setPlaying(false);
          return prev;
        }
        const fullMax = timeline[timeline.length - 1] ?? null;
        void loadAtTimestamp(timeline[next], fullMax);
        return next;
      });
    }, 1100);
    return () => clearInterval(timer);
  }, [playing, timeline, loadAtTimestamp]);

  const nodes = useMemo(() => graph?.snapshot?.nodes || [], [graph]);
  const edges = useMemo(() => graph?.snapshot?.edges || [], [graph]);
  const layout = useMemo(() => computeDeterministicLayout(nodes), [nodes]);

  const selectedNode: GraphNode | null = useMemo(
    () => nodes.find((n) => n.node_id === selectedNodeId) || null,
    [nodes, selectedNodeId],
  );
  const selectedEdge: GraphEdge | null = useMemo(
    () => edges.find((e) => e.edge_id === selectedEdgeId) || null,
    [edges, selectedEdgeId],
  );

  const presentTypes = useMemo(() => {
    const s = new Set<GraphNodeType>();
    nodes.forEach((n) => s.add(n.node_type));
    return Array.from(s);
  }, [nodes]);

  const activeTs = timeline[selectedIndex] ?? graph?.as_of_ts ?? null;
  const maxTs = timeline[timeline.length - 1] ?? graph?.as_of_ts ?? null;
  const isHistoricalSlice = activeTs !== null && maxTs !== null && activeTs < maxTs;

  const onPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if ((e.target as HTMLElement).closest?.("[data-graph-selectable]")) return;
    dragRef.current = {
      active: true,
      startX: e.clientX,
      startY: e.clientY,
      origX: pan.x,
      origY: pan.y,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  };
  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragRef.current.active) return;
    setPan({
      x: dragRef.current.origX + (e.clientX - dragRef.current.startX),
      y: dragRef.current.origY + (e.clientY - dragRef.current.startY),
    });
  };
  const onPointerUp = () => {
    dragRef.current.active = false;
  };

  return (
    <section className="obs-panel overflow-hidden">
      <div className="border-b border-slate-800/90 bg-slate-900/60 px-5 py-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <GitBranch size={16} className="text-sky-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                Temporal Security Knowledge Graph
              </h3>
              {isHistoricalSlice && (
                <span className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                  Time-Travel Slice · No Future Leakage
                </span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              Point-in-time snapshot strictly showing facts observed at or before{" "}
              <code className="font-mono text-slate-200">
                {activeTs ? formatUtcTimestamp(activeTs) : "latest"}
              </code>
              .
            </p>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px] text-slate-300">
            <span className="rounded border border-slate-800 bg-slate-950/70 px-2 py-1 tabular-nums">
              {graph?.snapshot?.node_count ?? nodes.length} nodes ·{" "}
              {graph?.snapshot?.edge_count ?? edges.length} edges
            </span>
            {graph?.snapshot?.snapshot_sha256 && (
              <span
                className="hidden sm:inline rounded border border-slate-800 bg-slate-950/70 px-2 py-1 text-emerald-300"
                title={`Snapshot SHA-256: ${graph.snapshot.snapshot_sha256}`}
              >
                pin {shortHash(graph.snapshot.snapshot_sha256, 6, 4)}
              </span>
            )}
          </div>
        </div>

        {/* Time-Travel Slider & Milestone Stepper */}
        {timeline.length > 0 && (
          <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => {
                    setPlaying(false);
                    handleStep(0);
                  }}
                  disabled={selectedIndex <= 0}
                  className="rounded border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-35"
                  title="Jump to earliest observation"
                >
                  <SkipBack size={12} />
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (playing) {
                      setPlaying(false);
                    } else {
                      if (selectedIndex >= timeline.length - 1) {
                        handleStep(0);
                      }
                      setPlaying(true);
                    }
                  }}
                  disabled={timeline.length <= 1}
                  className="rounded border border-sky-500/40 bg-sky-500/15 p-1.5 text-sky-300 hover:bg-sky-500/25 disabled:opacity-35"
                  title={playing ? "Pause replay" : "Play temporal evolution"}
                >
                  {playing ? <Pause size={12} /> : <Play size={12} />}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPlaying(false);
                    handleStep(timeline.length - 1);
                  }}
                  disabled={selectedIndex >= timeline.length - 1}
                  className="rounded border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-35"
                  title="Jump to latest state"
                >
                  <SkipForward size={12} />
                </button>
              </div>

              <div className="flex flex-1 items-center gap-2 min-w-[180px]">
                <Clock size={13} className="shrink-0 text-sky-400" />
                <input
                  type="range"
                  aria-label="Time-travel snapshot slider"
                  min={0}
                  max={Math.max(0, timeline.length - 1)}
                  step={1}
                  value={selectedIndex}
                  onChange={(e) => {
                    setPlaying(false);
                    handleStep(Number(e.target.value));
                  }}
                  className="h-1.5 w-full cursor-pointer appearance-none rounded-lg bg-slate-800 accent-sky-400"
                />
                <span className="shrink-0 font-mono text-[11px] text-slate-300 tabular-nums">
                  {selectedIndex + 1}/{timeline.length}
                </span>
              </div>
            </div>

            {allMilestones.length > 0 && (
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Milestones:
                </span>
                {allMilestones.map((ms) => {
                  const mTs = getMilestoneTs(ms);
                  const isActive = mTs !== null && activeTs === mTs;
                  const isFutureOfSlice = mTs !== null && activeTs !== null && mTs > activeTs;
                  return (
                    <button
                      key={ms.revision_id}
                      type="button"
                      onClick={() => {
                        if (mTs === null) return;
                        setPlaying(false);
                        const idx = timeline.findIndex((t) => t >= mTs);
                        if (idx >= 0) setSelectedIndex(idx);
                        const fullMax = timeline[timeline.length - 1] ?? null;
                        void loadAtTimestamp(mTs, fullMax);
                      }}
                      title={
                        ms.reason || ms.timestamp_iso || String(ms.timestamp)
                      }
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                        isActive
                          ? "border-sky-400/60 bg-sky-500/20 text-sky-200"
                          : isFutureOfSlice
                            ? "border-slate-800/80 bg-slate-950/60 text-slate-500 hover:border-slate-600 hover:text-slate-300"
                            : "border-slate-700/80 bg-slate-900/70 text-slate-400 hover:border-slate-600 hover:text-slate-200"
                      }`}
                    >
                      {ms.revision_id}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>

      {error && (
        <div className="border-b border-rose-500/30 bg-rose-950/30 px-5 py-2 text-xs text-rose-300">
          Failed to load graph snapshot: {error}
        </div>
      )}

      <div className="grid lg:grid-cols-[minmax(0,1fr)_320px]">
        {/* Interactive SVG Canvas */}
        <div className="relative bg-[#070b12] min-h-[420px]">
          <div className="absolute right-3 top-3 z-10 flex items-center gap-1">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.2).toFixed(2))))}
              className="rounded-md border border-slate-700/80 bg-slate-900/90 p-1.5 text-slate-300 hover:bg-slate-800"
              title="Zoom in"
            >
              <ZoomIn size={13} />
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.2).toFixed(2))))}
              className="rounded-md border border-slate-700/80 bg-slate-900/90 p-1.5 text-slate-300 hover:bg-slate-800"
              title="Zoom out"
            >
              <ZoomOut size={13} />
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
              className="rounded-md border border-slate-700/80 bg-slate-900/90 p-1.5 text-slate-300 hover:bg-slate-800"
              title="Reset view"
            >
              <Maximize2 size={13} />
            </button>
          </div>

          {loading && (
            <div className="absolute left-3 top-3 z-10 rounded border border-sky-500/35 bg-sky-950/70 px-2.5 py-1 font-mono text-[10px] text-sky-200">
              Updating snapshot…
            </div>
          )}

          {nodes.length === 0 ? (
            <div className="flex h-[420px] items-center justify-center text-sm text-slate-500">
              No graph entities recorded at this timestamp.
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${SVG_W} ${SVG_H}`}
              className="h-[460px] w-full cursor-grab active:cursor-grabbing select-none"
              role="img"
              aria-label="Interactive temporal security knowledge graph"
              onPointerDown={onPointerDown}
              onPointerMove={onPointerMove}
              onPointerUp={onPointerUp}
              onPointerLeave={onPointerUp}
            >
              <defs>
                <marker
                  id="obs-arrow"
                  viewBox="0 0 10 10"
                  refX="22"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
                </marker>
                <marker
                  id="obs-arrow-active"
                  viewBox="0 0 10 10"
                  refX="22"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8" />
                </marker>
              </defs>

              <g transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}>
                {/* Edges */}
                {edges.map((edge) => {
                  const p1 = layout.get(edge.source);
                  const p2 = layout.get(edge.target);
                  if (!p1 || !p2) return null;
                  const isSelected = edge.edge_id === selectedEdgeId;
                  // Position pill at 68% toward target (away from crowded center incident hub)
                  const lx = p1.x + (p2.x - p1.x) * 0.68;
                  const ly = p1.y + (p2.y - p1.y) * 0.68;
                  const pillW = Math.max(66, edge.edge_type.length * 5.6 + 10);
                  const dashed = edge.confidence < 0.7 || Boolean(edge.supersedes);
                  return (
                    <g
                      key={edge.edge_id}
                      data-graph-selectable="true"
                      className="cursor-pointer"
                      onClick={() => {
                        setSelectedEdgeId(edge.edge_id);
                        setSelectedNodeId(null);
                      }}
                    >
                      <line
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke={isSelected ? "#38bdf8" : "#475569"}
                        strokeWidth={isSelected ? 2.6 : 1.35}
                        strokeOpacity={isSelected ? 1 : 0.65}
                        strokeDasharray={dashed ? "5 4" : undefined}
                        markerEnd={isSelected ? "url(#obs-arrow-active)" : "url(#obs-arrow)"}
                      />
                      <line
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke="transparent"
                        strokeWidth={12}
                      />
                      <rect
                        x={lx - pillW / 2}
                        y={ly - 7.5}
                        width={pillW}
                        height={15}
                        rx={4}
                        fill="#070b12"
                        fillOpacity={0.95}
                        stroke={isSelected ? "#38bdf8" : "#1e293b"}
                        strokeWidth={0.75}
                      />
                      <text
                        x={lx}
                        y={ly + 2.8}
                        textAnchor="middle"
                        fontSize={8}
                        fontFamily="monospace"
                        fill={isSelected ? "#7dd3fc" : "#94a3b8"}
                      >
                        {edge.edge_type}
                      </text>
                    </g>
                  );
                })}

                {/* Nodes */}
                {nodes.map((node) => {
                  const p = layout.get(node.node_id);
                  if (!p) return null;
                  const st = NODE_STYLE[node.node_type] || NODE_STYLE.incident;
                  const isSelected = node.node_id === selectedNodeId;
                  return (
                    <g
                      key={node.node_id}
                      data-graph-selectable="true"
                      transform={`translate(${p.x} ${p.y})`}
                      className="cursor-pointer"
                      onClick={() => {
                        setSelectedNodeId(node.node_id);
                        setSelectedEdgeId(null);
                      }}
                    >
                      {isSelected && (
                        <circle
                          r={st.radius + 7}
                          fill={st.color}
                          fillOpacity={0.18}
                          stroke={st.stroke}
                          strokeWidth={1.5}
                        />
                      )}
                      <circle
                        r={st.radius}
                        fill="#0f172a"
                        stroke={st.stroke}
                        strokeWidth={isSelected ? 2.5 : 1.75}
                      />
                      <circle r={Math.max(5, st.radius * 0.42)} fill={st.color} />
                      <rect
                        x={-72}
                        y={st.radius + 4}
                        width={144}
                        height={24}
                        rx={4}
                        fill="#070b12"
                        fillOpacity={0.78}
                      />
                      <text
                        y={st.radius + 14}
                        textAnchor="middle"
                        fontSize={10}
                        fontWeight={isSelected ? 700 : 500}
                        fill={isSelected ? "#f8fafc" : "#cbd5e1"}
                      >
                        {truncateLabel(node.label, 22)}
                      </text>
                      <text
                        y={st.radius + 24}
                        textAnchor="middle"
                        fontSize={8}
                        fontFamily="monospace"
                        fill={st.stroke}
                        fillOpacity={0.9}
                      >
                        {st.label.toUpperCase()}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}

          {/* Legend */}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-slate-800/80 bg-slate-950/60 px-4 py-2 text-[10px] text-slate-400">
            {presentTypes.map((nt) => {
              const st = NODE_STYLE[nt] || NODE_STYLE.incident;
              return (
                <span key={nt} className="inline-flex items-center gap-1.5">
                  <span
                    className="h-2.5 w-2.5 rounded-full border"
                    style={{ backgroundColor: st.color, borderColor: st.stroke }}
                  />
                  {st.label}
                </span>
              );
            })}
            <span className="ml-auto font-mono text-[10px] text-slate-500">
              Drag to pan · Click node/edge to inspect
            </span>
          </div>
        </div>

        {/* Right Side Inspector + Time-Bounded Similar Incidents */}
        <aside className="obs-scroll flex flex-col divide-y divide-slate-800/90 border-t border-slate-800/90 bg-slate-950/55 lg:max-h-[520px] lg:overflow-y-auto lg:border-l lg:border-t-0">
          <div className="p-4 space-y-2.5">
            <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {selectedEdge ? "Edge Inspector" : "Node Inspector"}
            </h4>

            {selectedNode ? (
              <div className="space-y-2 text-xs">
                <div>
                  <span
                    className="inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase"
                    style={{
                      color: NODE_STYLE[selectedNode.node_type]?.stroke,
                      borderColor: `${NODE_STYLE[selectedNode.node_type]?.stroke}55`,
                      backgroundColor: `${NODE_STYLE[selectedNode.node_type]?.color}1A`,
                    }}
                  >
                    {selectedNode.node_type}
                  </span>
                  <p className="mt-1.5 font-semibold text-slate-100 break-words">
                    {selectedNode.label}
                  </p>
                  <p className="font-mono text-[10px] text-slate-500 break-all">
                    {selectedNode.node_id}
                  </p>
                </div>
                <dl className="space-y-1.5 border-t border-slate-800/80 pt-2 text-[11px]">
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Provenance</dt>
                    <dd className="font-mono text-slate-200 text-right break-all">
                      {selectedNode.provenance}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Created At</dt>
                    <dd className="font-mono text-slate-200 text-right">
                      {formatUtcTimestamp(selectedNode.created_at_iso || selectedNode.created_at)}
                    </dd>
                  </div>
                </dl>
                {Object.keys(selectedNode.attributes || {}).length > 0 && (
                  <pre className="obs-scroll max-h-36 overflow-auto rounded border border-slate-800 bg-slate-900/80 p-2 font-mono text-[10px] text-slate-300">
                    {JSON.stringify(selectedNode.attributes, null, 2)}
                  </pre>
                )}
              </div>
            ) : selectedEdge ? (
              <div className="space-y-2 text-xs">
                <p className="font-mono text-xs font-semibold text-sky-300">
                  {selectedEdge.edge_type}
                </p>
                <dl className="space-y-1.5 text-[11px]">
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Confidence</dt>
                    <dd className="font-mono text-emerald-300">
                      {Math.round(selectedEdge.confidence * 100)}%
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Revision</dt>
                    <dd className="font-mono text-slate-200">{selectedEdge.revision_id}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Observed</dt>
                    <dd className="font-mono text-slate-200 text-right">
                      {formatUtcTimestamp(selectedEdge.observed_at_iso || selectedEdge.observed_at)}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Valid From</dt>
                    <dd className="font-mono text-slate-200 text-right">
                      {formatUtcTimestamp(selectedEdge.valid_from)}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Provenance</dt>
                    <dd className="font-mono text-slate-200 text-right break-all">
                      {selectedEdge.provenance}
                    </dd>
                  </div>
                  {selectedEdge.supersedes && (
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-500">Supersedes</dt>
                      <dd className="font-mono text-amber-300 break-all">
                        {selectedEdge.supersedes}
                      </dd>
                    </div>
                  )}
                </dl>
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                Select any node or edge on the graph to inspect its provenance and temporal metadata.
              </p>
            )}
          </div>

          <div className="p-4 space-y-2.5 flex-1">
            <div className="flex items-center justify-between gap-2">
              <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Similar Incidents (&le; as_of)
              </h4>
              <span className="font-mono text-[10px] text-slate-500">
                {graph?.similar_incidents?.length || 0}
              </span>
            </div>
            {graph?.similar_incidents && graph.similar_incidents.length > 0 ? (
              <div className="space-y-2">
                {graph.similar_incidents.map((match) => (
                  <Link
                    key={match.incident_id}
                    href={`/incidents/${encodeURIComponent(match.incident_id)}`}
                    className="block rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 transition hover:border-sky-500/40 hover:bg-slate-900"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-slate-100">
                        {match.title}
                      </span>
                      <span className="shrink-0 rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-300 tabular-nums">
                        {Math.round(match.similarity * 100)}%
                      </span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      {match.protocol} · {match.chain}
                    </p>
                    {match.shared_vectors.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {match.shared_vectors.map((v) => (
                          <span
                            key={v}
                            className="rounded border border-slate-700/80 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[9px] text-slate-300"
                          >
                            {v}
                          </span>
                        ))}
                      </div>
                    )}
                  </Link>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                No prior incidents known at or before this timestamp matched shared attack vectors.
              </p>
            )}
          </div>
        </aside>
      </div>
    </section>
  );
}
