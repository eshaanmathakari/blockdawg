"use client";

import { useState, type ChangeEvent, type FormEvent } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Eye,
  FileJson,
  Fingerprint,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import {
  SUPPORTED_CHAINS,
  buildOfflineDemoIncident,
  buildOfflineDemoScan,
  buildWatchlistSeedPayload,
  createIncident,
  fetchIncidentEvents,
  formatApiError,
  getApiBaseUrl,
  listIncidents,
  replaySlice,
  scanSourceCode,
  type FinalityMode,
  type IncidentRecord,
  type ParsedSseEvent,
  type ScanResponse,
  type Severity,
  type WatchlistEntry,
} from "../components/LiveApiClient";

const SAMPLE_VULN_SOLIDITY = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SampleVault {
    address public admin;
    uint256 public fee;

    modifier onlyValid(uint256 v) {
        require(v > 0, "invalid");
        _;
    }

    function setFee(uint256 v) external onlyValid(v) {
        fee = v;
    }

    function forwardCall(address impl, bytes calldata data) external {
        address(impl).delegatecall(data);
    }
}
`;

const SAMPLE_CLEAN_REGISTRY = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract GuardedRegistry {
    address public owner;
    mapping(address => bool) public authorizedReporters;
    mapping(uint256 => bytes32) public manifests;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier onlyAuthorized() {
        require(msg.sender == owner || authorizedReporters[msg.sender], "not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setReporter(address reporter, bool allowed) external onlyOwner {
        authorizedReporters[reporter] = allowed;
    }

    function record(uint256 id, bytes32 pin) external onlyAuthorized {
        manifests[id] = pin;
    }
}
`;

const severityBadge: Record<Severity, string> = {
  critical: "bg-rose-500/20 text-rose-200 border-rose-500/40",
  high: "bg-amber-500/20 text-amber-200 border-amber-500/40",
  medium: "bg-yellow-500/15 text-yellow-200 border-yellow-500/30",
  low: "bg-sky-500/15 text-sky-200 border-sky-500/30",
};

const bridgeStatusBadge: Record<string, string> = {
  matched: "bg-teal-500/20 text-teal-200 border-teal-500/40",
  pending: "bg-amber-500/20 text-amber-200 border-amber-500/40",
  unmatched: "bg-rose-500/20 text-rose-200 border-rose-500/40",
  ambiguous: "bg-violet-500/20 text-violet-200 border-violet-500/40",
};

export default function LivePage() {
  const [tab, setTab] = useState<"responder" | "scout">("responder");
  const [apiUrl, setApiUrl] = useState(getApiBaseUrl());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Responder state
  const [chainId, setChainId] = useState<number>(1);
  const [seedTx, setSeedTx] = useState("0x" + "a1".repeat(32));
  const [seedAsset, setSeedAsset] = useState("ETH");
  const [seedRaw, setSeedRaw] = useState("10000000000000000000");
  const [seedRecipient, setSeedRecipient] = useState("0x1111111111111111111111111111111111111111");
  const [seedBlock, setSeedBlock] = useState("21895001");
  const [finalityMode, setFinalityMode] = useState<FinalityMode>("provisional");
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [activeIncident, setActiveIncident] = useState<IncidentRecord | null>(null);
  const [scorecard, setScorecard] = useState<Record<string, unknown> | null>(null);
  const [sseEvents, setSseEvents] = useState<ParsedSseEvent[]>([]);
  const [pendingWatchlist, setPendingWatchlist] = useState<WatchlistEntry | null>(null);
  const [scanPinLink, setScanPinLink] = useState<string | undefined>(undefined);

  // Scout state
  const [scanSource, setScanSource] = useState(SAMPLE_VULN_SOLIDITY);
  const [scanPath, setScanPath] = useState("SampleVault.sol");
  const [scanChainId, setScanChainId] = useState<number>(1);
  const [scanAddress, setScanAddress] = useState("");
  const [scanMinSeverity, setScanMinSeverity] = useState<Severity>("low");
  const [scanResult, setScanResult] = useState<ScanResponse | null>(null);

  const clientOpts = { baseUrl: apiUrl };

  async function handleStartIncident(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    setScorecard(null);
    try {
      const payload = pendingWatchlist
        ? buildWatchlistSeedPayload(pendingWatchlist, {
            seedTx: seedTx.trim(),
            rawAmount: seedRaw.trim(),
            blockNumber: seedBlock ? Number(seedBlock) : undefined,
            scanReportPin: scanPinLink,
          })
        : {
            chain_id: chainId,
            finality_mode: finalityMode,
            seed: {
              tx: seedTx.trim(),
              asset: seedAsset.trim(),
              raw: seedRaw.trim(),
              recipient: seedRecipient.trim(),
              blockNumber: seedBlock ? Number(seedBlock) : undefined,
            },
            scan_report_pin: scanPinLink,
          };

      const record = await createIncident(payload, clientOpts);
      setActiveIncident(record);
      setIncidents((prev) => [record, ...prev.filter((x) => x.incident_id !== record.incident_id)]);
      setNotice(`Incident ${record.incident_id} pinned (${record.manifest_pin.slice(0, 12)}…)`);
      try {
        const events = await fetchIncidentEvents(record.incident_id, 0, clientOpts);
        setSseEvents(events);
      } catch {
        setSseEvents([]);
      }
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRefreshIncidents() {
    setBusy(true);
    setError(null);
    try {
      const list = await listIncidents(clientOpts);
      setIncidents(list.incidents);
      setNotice(`Loaded ${list.count} persisted incident(s).`);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRefreshEvents() {
    if (!activeIncident || activeIncident.incident_id.startsWith("demo-")) return;
    setBusy(true);
    setError(null);
    try {
      const events = await fetchIncidentEvents(activeIncident.incident_id, 0, clientOpts);
      setSseEvents(events);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSliceUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const res = await replaySlice(parsed, clientOpts);
      setActiveIncident(res.incident);
      setScorecard(res.scorecard ?? null);
      setIncidents((prev) => [res.incident, ...prev.filter((x) => x.incident_id !== res.incident.incident_id)]);
      setNotice(`Replayed slice ${file.name} -> incident ${res.incident.incident_id}`);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunScan(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await scanSourceCode(
        {
          source: scanSource,
          file_path: scanPath.trim() || "Target.sol",
          chain_id: scanChainId,
          min_severity: scanMinSeverity,
          include_watchlist: true,
          address: scanAddress.trim() || undefined,
        },
        clientOpts,
      );
      setScanResult(res);
      setNotice(`Scan complete — pin ${res.report.report_sha256.slice(0, 12)}…`);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  function handleAddToWatchlist(entry: WatchlistEntry, reportPin: string) {
    setPendingWatchlist(entry);
    setScanPinLink(reportPin);
    setChainId(entry.chain_id);
    if (entry.address) {
      setSeedRecipient(entry.address);
    }
    setTab("responder");
    setNotice(
      `Watchlist target attached from ${entry.file || "scan"} (${entry.finding_ids.join(", ")}) — submit seed to begin monitoring.`,
    );
  }

  function loadOfflineDemo() {
    setError(null);
    if (tab === "responder") {
      const demo = buildOfflineDemoIncident();
      setActiveIncident(demo);
      setIncidents([demo]);
      setScorecard({
        endpointF1: 1,
        bridgeMatchRate: 1,
        swapContinuity: 1,
        reorgRecovered: true,
        basisConserved: true,
      });
      setSseEvents(
        (demo.events || []).map((ev) => ({
          id: String(ev.seq),
          event: ev.event_type,
          data: JSON.stringify(ev),
          json: ev,
        })),
      );
      setNotice("Loaded offline demo incident preview (no backend required).");
    } else {
      setScanResult(buildOfflineDemoScan());
      setNotice("Loaded offline demo scan report preview (no backend required).");
    }
  }

  const bridgeCorr = activeIncident?.trace?.bridge_correlation as
    | { counts?: Record<string, number>; hops?: Array<Record<string, unknown>> }
    | undefined;
  const postConv = activeIncident?.trace?.post_conversion as
    | { conserved?: boolean; allocation?: { flows?: Array<Record<string, unknown>>; endpoints?: Array<Record<string, unknown>> } }
    | undefined;
  const serviceLabels = activeIncident?.trace?.service_labels as
    | { labels?: Record<string, { category: string; tier: string; verified: boolean }> }
    | undefined;

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 px-5 py-8 sm:p-10 [overflow-wrap:anywhere]">
      <div className="mx-auto max-w-6xl space-y-6">
        {/* Header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-5">
          <div>
            <div className="flex items-center gap-2 text-2xl font-bold">
              <Fingerprint className="text-teal-300" />
              <span className="bg-gradient-to-r from-teal-300 to-sky-400 bg-clip-text text-transparent">
                BlockDawg Live
              </span>
            </div>
            <p className="mt-1 text-sm text-slate-400">
              Autonomous First-Responder &amp; Proactive Defensive Vulnerability Scout
            </p>
          </div>
          <nav className="flex flex-wrap items-center gap-3 text-sm">
            <a href="/" className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:border-slate-500">
              Classic Search
            </a>
            <a
              href="/evidence"
              className="rounded-lg border border-teal-500/40 bg-teal-500/10 px-3 py-1.5 text-teal-200 hover:bg-teal-500/20"
            >
              Offline Evidence Viewer
            </a>
          </nav>
        </header>

        {/* API bar + Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setTab("responder")}
              aria-pressed={tab === "responder"}
              className={`flex items-center gap-2 rounded-lg border px-4 py-2 text-sm font-semibold transition ${
                tab === "responder"
                  ? "border-teal-300 bg-teal-300 text-slate-950"
                  : "border-slate-700 bg-slate-900 text-slate-200 hover:border-teal-400"
              }`}
            >
              <Radar size={16} /> Live First-Responder
            </button>
            <button
              type="button"
              onClick={() => setTab("scout")}
              aria-pressed={tab === "scout"}
              className={`flex items-center gap-2 rounded-lg border px-4 py-2 text-sm font-semibold transition ${
                tab === "scout"
                  ? "border-teal-300 bg-teal-300 text-slate-950"
                  : "border-slate-700 bg-slate-900 text-slate-200 hover:border-teal-400"
              }`}
            >
              <ShieldAlert size={16} /> Proactive Vulnerability Scout
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label htmlFor="api-url" className="text-slate-400">
              API
            </label>
            <input
              id="api-url"
              value={apiUrl}
              onChange={(e) => setApiUrl(e.target.value)}
              className="w-52 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-200"
            />
            <button
              type="button"
              onClick={loadOfflineDemo}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 hover:border-teal-400"
            >
              <Eye size={13} className="mr-1 inline" /> Offline Preview
            </button>
          </div>
        </div>

        {error && (
          <div role="alert" className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-950/30 p-3 text-sm text-amber-200">
            <AlertTriangle size={16} className="mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}
        {notice && (
          <div className="flex items-center gap-2 rounded-lg border border-teal-500/30 bg-teal-950/30 p-3 text-sm text-teal-200">
            <CheckCircle2 size={16} className="shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        {/* TAB 1: Live First-Responder */}
        {tab === "responder" && (
          <div className="grid gap-6 lg:grid-cols-3">
            <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-1">
              <h2 className="text-base font-semibold">Start Incident Trace</h2>
              {pendingWatchlist && (
                <div className="rounded-lg border border-amber-400/40 bg-amber-400/10 p-3 text-xs text-amber-100">
                  <p className="font-semibold">Watchlist Armed ({pendingWatchlist.max_severity})</p>
                  <p className="mt-1 font-mono">{pendingWatchlist.file || pendingWatchlist.address}</p>
                  <p className="mt-1">Findings: {pendingWatchlist.finding_ids.join(", ")}</p>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingWatchlist(null);
                      setScanPinLink(undefined);
                    }}
                    className="mt-2 underline text-amber-200"
                  >
                    Clear watchlist link
                  </button>
                </div>
              )}

              <form onSubmit={handleStartIncident} className="space-y-3 text-sm">
                <div>
                  <label className="mb-1 block text-xs text-slate-400">Network</label>
                  <select
                    value={chainId}
                    onChange={(e) => setChainId(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
                  >
                    {SUPPORTED_CHAINS.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.id})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-400">Seed Tx Hash</label>
                  <input
                    value={seedTx}
                    onChange={(e) => setSeedTx(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-400">Asset</label>
                    <input
                      value={seedAsset}
                      onChange={(e) => setSeedAsset(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-400">Block</label>
                    <input
                      value={seedBlock}
                      onChange={(e) => setSeedBlock(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs"
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-400">Raw Amount (exact integer units)</label>
                  <input
                    value={seedRaw}
                    onChange={(e) => setSeedRaw(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-400">Recipient / Suspect Address</label>
                  <input
                    value={seedRecipient}
                    onChange={(e) => setSeedRecipient(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-400">Finality Mode</label>
                  <select
                    value={finalityMode}
                    onChange={(e) => setFinalityMode(e.target.value as FinalityMode)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
                  >
                    <option value="provisional">Provisional (first-few-minutes)</option>
                    <option value="finalized">Finalized (evidentiary)</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="flex w-full items-center justify-center gap-2 rounded-lg bg-teal-300 px-4 py-2.5 font-semibold text-slate-950 hover:bg-teal-200 disabled:opacity-50"
                >
                  {busy ? <Activity size={16} className="animate-spin" /> : <Radar size={16} />}
                  Launch Trace
                </button>
              </form>

              <div className="space-y-2 border-t border-slate-800 pt-4">
                <label className="flex cursor-pointer items-center justify-center gap-2 rounded-lg border border-dashed border-slate-600 px-4 py-2.5 text-sm text-slate-300 hover:border-teal-400">
                  <Upload size={16} /> Replay Slice Pack (.json)
                  <input type="file" accept=".json" className="sr-only" onChange={handleSliceUpload} />
                </label>
                <button
                  type="button"
                  onClick={handleRefreshIncidents}
                  disabled={busy}
                  className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:border-slate-500"
                >
                  <RefreshCw size={13} /> Refresh Saved Incidents ({incidents.length})
                </button>
              </div>

              {incidents.length > 0 && (
                <div className="space-y-1.5 border-t border-slate-800 pt-3">
                  {incidents.map((inc) => (
                    <button
                      key={inc.incident_id}
                      type="button"
                      onClick={() => {
                        setActiveIncident(inc);
                        setSseEvents(
                          (inc.events || []).map((ev) => ({
                            id: String(ev.seq),
                            event: ev.event_type,
                            data: JSON.stringify(ev),
                            json: ev,
                          })),
                        );
                      }}
                      className={`w-full rounded-lg border px-3 py-2 text-left text-xs ${
                        activeIncident?.incident_id === inc.incident_id
                          ? "border-teal-400 bg-slate-800"
                          : "border-slate-800 bg-slate-950 hover:border-slate-700"
                      }`}
                    >
                      <div className="flex justify-between font-mono">
                        <span>{inc.incident_id}</span>
                        <span className="text-teal-300">{inc.status}</span>
                      </div>
                      <p className="mt-0.5 text-slate-400">
                        {inc.network || `Chain ${inc.chain_id}`} · {inc.finality_mode}
                      </p>
                    </button>
                  ))}
                </div>
              )}
            </section>

            <section className="space-y-5 lg:col-span-2">
              {!activeIncident ? (
                <div className="flex h-64 flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 text-center text-sm text-slate-400">
                  <FileJson size={32} className="mb-3 text-slate-600" />
                  <p>Launch a provisional trace, replay a blockchain slice pack, or click Offline Preview.</p>
                </div>
              ) : (
                <>
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="text-lg font-semibold">{activeIncident.incident_id}</h2>
                        <p className="text-xs text-slate-400">
                          {activeIncident.network || `Chain ${activeIncident.chain_id}`} · {activeIncident.finality_mode} · rev {activeIncident.revision}
                        </p>
                      </div>
                      <span className="rounded-full border border-teal-400/40 bg-teal-400/10 px-3 py-1 text-xs font-semibold uppercase text-teal-200">
                        {activeIncident.status}
                      </span>
                    </div>
                    <p className="flex items-center gap-2 font-mono text-xs text-slate-300">
                      <ShieldCheck size={14} className="text-teal-300 shrink-0" />
                      SHA-256 Pin: {activeIncident.manifest_pin}
                    </p>
                    {scorecard && (
                      <div className="grid grid-cols-2 gap-2 pt-2 sm:grid-cols-5">
                        {Object.entries({
                          endpointF1: "Endpoint F1",
                          bridgeMatchRate: "Bridge Match",
                          swapContinuity: "Swap Cont.",
                          reorgRecovered: "Reorg Recov.",
                          basisConserved: "Conserved",
                        }).map(([key, label]) => (
                          <div key={key} className="rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-center">
                            <p className="text-[11px] text-slate-400">{label}</p>
                            <p className="mt-0.5 font-mono text-sm text-teal-200">
                              {String(scorecard[key] ?? "n/a")}
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Cross-chain Bridge Hops */}
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                    <h3 className="font-semibold">Cross-Chain Bridge Correlations</h3>
                    {!bridgeCorr?.hops?.length ? (
                      <p className="text-xs text-slate-400">No bridge legs correlated yet for this incident.</p>
                    ) : (
                      <div className="space-y-2">
                        {bridgeCorr.hops.map((hop, idx) => {
                          const status = String(hop.status || "pending");
                          const src = (hop.source || {}) as Record<string, unknown>;
                          const dst = (hop.destination || {}) as Record<string, unknown>;
                          return (
                            <div key={idx} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
                              <div className="flex items-center gap-2 font-mono">
                                <span>{String(hop.protocol || "bridge")}</span>
                                <span className="text-slate-400">chain {String(src.chain_id ?? "?")}</span>
                                <ArrowRight size={13} className="text-teal-300" />
                                <span className="text-slate-400">chain {String(dst.chain_id ?? "?")}</span>
                              </div>
                              <span className={`rounded border px-2 py-0.5 font-semibold ${bridgeStatusBadge[status] || "border-slate-700 text-slate-300"}`}>
                                {status}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  {/* Post-Conversion & Labeled Endpoints */}
                  <div className="grid gap-4 sm:grid-cols-2">
                    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
                      <h3 className="text-sm font-semibold">DEX Swaps &amp; FIFO Continuity</h3>
                      {!postConv ? (
                        <p className="text-xs text-slate-400">No post-conversion allocations attached.</p>
                      ) : (
                        <div className="text-xs space-y-1.5">
                          <p className={postConv.conserved ? "text-teal-300" : "text-amber-300"}>
                            Basis conserved: {String(Boolean(postConv.conserved))}
                          </p>
                          <p className="text-slate-400">
                            Flows: {postConv.allocation?.flows?.length ?? 0} · Endpoints: {postConv.allocation?.endpoints?.length ?? 0}
                          </p>
                        </div>
                      )}
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
                      <h3 className="text-sm font-semibold">Labeled Endpoints</h3>
                      {!serviceLabels?.labels || Object.keys(serviceLabels.labels).length === 0 ? (
                        <p className="text-xs text-slate-400">No tiered service labels resolved yet.</p>
                      ) : (
                        <ul className="space-y-1.5 text-xs">
                          {Object.entries(serviceLabels.labels).map(([addr, info]) => (
                            <li key={addr} className="rounded border border-slate-800 bg-slate-950 p-2">
                              <p className="font-mono text-sky-300">{addr.slice(0, 10)}…{addr.slice(-6)}</p>
                              <p className="text-slate-300">
                                {info.category} · {info.tier} {info.verified ? "(verified)" : "(heuristic)"}
                              </p>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>

                  {/* SSE Alert Stream */}
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                    <div className="flex items-center justify-between">
                      <h3 className="flex items-center gap-2 font-semibold">
                        <Bell size={16} className="text-teal-300" /> Live SSE Alert Feed ({sseEvents.length})
                      </h3>
                      <button
                        type="button"
                        onClick={handleRefreshEvents}
                        disabled={busy}
                        className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:border-teal-400"
                      >
                        Poll Events
                      </button>
                    </div>
                    {sseEvents.length === 0 ? (
                      <p className="text-xs text-slate-400">No streamed events yet.</p>
                    ) : (
                      <div className="max-h-64 space-y-2 overflow-y-auto">
                        {sseEvents.map((ev, i) => (
                          <div key={ev.id ?? i} className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
                            <div className="flex justify-between">
                              <span className="font-mono font-semibold text-teal-300">{ev.event}</span>
                              <span className="text-slate-500">seq {ev.id ?? i + 1}</span>
                            </div>
                            <pre className="mt-1 whitespace-pre-wrap font-mono text-[11px] text-slate-300">
                              {ev.data}
                            </pre>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              )}
            </section>
          </div>
        )}

        {/* TAB 2: Proactive Vulnerability Scout */}
        {tab === "scout" && (
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-base font-semibold">Defensive Static Scan</h2>
                <div className="flex gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setScanPath("SampleVault.sol");
                      setScanSource(SAMPLE_VULN_SOLIDITY);
                    }}
                    className="rounded border border-slate-700 px-2.5 py-1 hover:border-amber-400"
                  >
                    Vulnerable Sample
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setScanPath("GuardedRegistry.sol");
                      setScanSource(SAMPLE_CLEAN_REGISTRY);
                    }}
                    className="rounded border border-slate-700 px-2.5 py-1 hover:border-teal-400"
                  >
                    Clean Sample
                  </button>
                </div>
              </div>
              <p className="text-xs text-slate-400">
                Defensive detection and remediation guidance only — zero exploit payloads generated.
              </p>
              <form onSubmit={handleRunScan} className="space-y-3 text-sm">
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-400">Filename (.sol/.js/.ts/.py)</label>
                    <input
                      value={scanPath}
                      onChange={(e) => setScanPath(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-400">Chain</label>
                    <select
                      value={scanChainId}
                      onChange={(e) => setScanChainId(Number(e.target.value))}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs"
                    >
                      {SUPPORTED_CHAINS.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.id})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-400">Deployed Address (optional)</label>
                    <input
                      value={scanAddress}
                      onChange={(e) => setScanAddress(e.target.value)}
                      placeholder="0x..."
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-400">Min Severity</label>
                    <select
                      value={scanMinSeverity}
                      onChange={(e) => setScanMinSeverity(e.target.value as Severity)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs"
                    >
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </select>
                  </div>
                </div>
                <textarea
                  value={scanSource}
                  onChange={(e) => setScanSource(e.target.value)}
                  rows={14}
                  spellCheck={false}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="flex w-full items-center justify-center gap-2 rounded-lg bg-teal-300 px-4 py-2.5 font-semibold text-slate-950 hover:bg-teal-200 disabled:opacity-50"
                >
                  {busy ? <Activity size={16} className="animate-spin" /> : <ShieldAlert size={16} />}
                  Run Defensive Scan
                </button>
              </form>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
              <h2 className="text-base font-semibold">Scan Findings &amp; Watchlist Handoff</h2>
              {!scanResult ? (
                <div className="flex h-64 flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 text-sm text-slate-400">
                  <ShieldCheck size={32} className="mb-3 text-slate-600" />
                  <p>Run a defensive scan or click Offline Preview to inspect findings.</p>
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs space-y-1">
                    <p className="font-mono text-teal-300">Report Pin: {scanResult.report.report_sha256}</p>
                    <p className="text-slate-300">
                      {scanResult.report.summary.total_findings} finding(s) across {scanResult.report.summary.files_scanned} file(s) ·
                      Critical: {scanResult.report.summary.by_severity.critical} · High: {scanResult.report.summary.by_severity.high} ·
                      Medium: {scanResult.report.summary.by_severity.medium} · Low: {scanResult.report.summary.by_severity.low}
                    </p>
                  </div>

                  {scanResult.report.findings.length === 0 ? (
                    <div className="rounded-lg border border-teal-500/30 bg-teal-950/20 p-4 text-sm text-teal-200">
                      Zero findings detected at or above `{scanResult.report.min_severity}`.
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {scanResult.report.findings.map((f) => (
                        <article key={f.evidence_sha256} className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs space-y-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-slate-100">
                              {f.rule_id} · {f.file}:{f.line}
                            </span>
                            <span className={`rounded border px-2 py-0.5 font-semibold uppercase ${severityBadge[f.severity]}`}>
                              {f.severity}
                            </span>
                          </div>
                          <p className="text-sm font-medium text-slate-100">{f.title}</p>
                          <pre className="overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-amber-100">
                            {f.snippet}
                          </pre>
                          <p className="text-slate-300">
                            <strong className="text-teal-300">Remediation:</strong> {f.remediation}
                          </p>
                        </article>
                      ))}
                    </div>
                  )}

                  {scanResult.watchlist?.entries && scanResult.watchlist.entries.length > 0 && (
                    <div className="border-t border-slate-800 pt-4">
                      {scanResult.watchlist.entries.map((entry, idx) => (
                        <button
                          key={`${entry.file}-${idx}`}
                          type="button"
                          onClick={() => handleAddToWatchlist(entry, scanResult.report.report_sha256)}
                          className="flex w-full items-center justify-center gap-2 rounded-lg border border-amber-400/50 bg-amber-400/10 px-4 py-2.5 text-sm font-semibold text-amber-100 hover:bg-amber-400/20"
                        >
                          <Bell size={16} /> Add to Watchlist / Monitor for Drains ({entry.finding_ids.join(", ")})
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </section>
          </div>
        )}
      </div>
    </main>
  );
}
