"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Braces,
  CheckCircle2,
  Code2,
  Cpu,
  ExternalLink,
  GitBranch,
  Play,
  PlusCircle,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import ObservatoryNav, {
  OfflineBanner,
  useObservatoryHealth,
} from "../components/ObservatoryNav";
import {
  CoverageBadge,
  PinBadge,
  SeverityBadge,
  VectorTag,
} from "../components/ObservatoryBadges";
import DefensePlaybookPanel from "../components/DefensePlaybookPanel";
import {
  analyzeDeployment,
  analyzeSource,
  analyzeTxBundle,
  fetchPresets,
  shortHash,
  type AnalyzeDeploymentResponse,
  type AnalyzeSourceResponse,
  type AnalyzeTxBundleResponse,
  type ObservatoryPresetItem,
  type PresetsResponse,
  type TxBundleTransfer,
} from "../lib/ObservatoryClient";

type AnalyzerTab = "deployment" | "source" | "tx";

const DEFAULT_SOL = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ExampleVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
    }
}
`;

const DEFAULT_TRANSFERS = JSON.stringify(
  [
    {
      tx_hash: "0x" + "a2".repeat(32),
      block_number: 21000001,
      timestamp: 1735000012,
      from_address: "0x9999999999999999999999999999999999999999",
      to_address: "0x1111111111111111111111111111111111111111",
      amount_raw: "10000000000000000000",
      asset: "ETH",
      tx_index: 0,
    },
    {
      tx_hash: "0x" + "a3".repeat(32),
      block_number: 21000002,
      timestamp: 1735000024,
      from_address: "0x1111111111111111111111111111111111111111",
      to_address: "0x2222222222222222222222222222222222222222",
      amount_raw: "10000000000000000000",
      asset: "ETH",
      tx_index: 1,
    },
    {
      tx_hash: "0x" + "a4".repeat(32),
      block_number: 21000003,
      timestamp: 1735000036,
      from_address: "0x1111111111111111111111111111111111111111",
      to_address: "0x3333333333333333333333333333333333333333",
      amount_raw: "10000000000000000000",
      asset: "ETH",
      tx_index: 2,
    },
  ],
  null,
  2,
);

const DEFAULT_TERMINAL_LABELS = JSON.stringify(
  {
    "0x2222222222222222222222222222222222222222": {
      label: "Cited Exchange Hot Wallet (Example)",
      category: "exchange",
      source: "https://etherscan.io/address/0x2222222222222222222222222222222222222222",
      date: "2024-12-24",
      labelSetId: "preset-demo-labels-v1",
    },
  },
  null,
  2,
);

function presetLabel(p: ObservatoryPresetItem, idx: number): string {
  return String(p.label || p.name || p.title || p.id || p.preset_id || `Preset ${idx + 1}`);
}

function presetPayload(p: ObservatoryPresetItem): Record<string, unknown> {
  if (p.payload && typeof p.payload === "object") {
    return p.payload;
  }
  return p;
}

function AnalyzeConsoleInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const healthState = useObservatoryHealth();

  const [tab, setTab] = useState<AnalyzerTab>("deployment");
  const [presets, setPresets] = useState<PresetsResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [promoting, setPromoting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Tab 1: Deployment / Bytecode state
  const [depChain, setDepChain] = useState("ethereum");
  const [depChainId, setDepChainId] = useState("1");
  const [depProtocol, setDepProtocol] = useState("Unknown Target");
  const [depDeployer, setDepDeployer] = useState("");
  const [depAddress, setDepAddress] = useState(searchParams.get("address") || "");
  const [depTxHash, setDepTxHash] = useState("");
  const [depBlockNumber, setDepBlockNumber] = useState("");
  const [depBlockTimestamp, setDepBlockTimestamp] = useState("");
  const [depNonce, setDepNonce] = useState("0");
  const [depBalanceWei, setDepBalanceWei] = useState("1000000000000000000");
  const [depCreation, setDepCreation] = useState("0x6080604052");
  const [depDeployed, setDepDeployed] = useState("");
  const [depResult, setDepResult] = useState<AnalyzeDeploymentResponse | null>(null);

  // Tab 2: Source code state
  const [srcProtocol, setSrcProtocol] = useState("UnknownVault");
  const [srcFilename, setSrcFilename] = useState("ExampleVault.sol");
  const [srcChainId, setSrcChainId] = useState("1");
  const [srcMinSeverity, setSrcMinSeverity] = useState("low");
  const [srcCode, setSrcCode] = useState(DEFAULT_SOL);
  const [srcResult, setSrcResult] = useState<AnalyzeSourceResponse | null>(null);

  // Tab 3: Tx Bundle state
  const [txTitle, setTxTitle] = useState("Commingled Exit FIFO vs Haircut Analysis");
  const [txProtocol, setTxProtocol] = useState("DemoVault");
  const [txChain, setTxChain] = useState("ethereum");
  const [txSeedTxHash, setTxSeedTxHash] = useState("0x" + "a1".repeat(32));
  const [txSeedAddr, setTxSeedAddr] = useState("0x1111111111111111111111111111111111111111");
  const [txSeedAmt, setTxSeedAmt] = useState("10000000000000000000");
  const [txSymbol, setTxSymbol] = useState("ETH");
  const [txDecimals, setTxDecimals] = useState("18");
  const [txMissingBlocks, setTxMissingBlocks] = useState("");
  const [txTransfersJson, setTxTransfersJson] = useState(DEFAULT_TRANSFERS);
  const [txLabelsJson, setTxLabelsJson] = useState(DEFAULT_TERMINAL_LABELS);
  const [txUnservedJson, setTxUnservedJson] = useState("{}");
  const [txResult, setTxResult] = useState<AnalyzeTxBundleResponse | null>(null);
  const [depPresetId, setDepPresetId] = useState<string>("");
  const [srcPresetId, setSrcPresetId] = useState<string>("");
  const [txPresetId, setTxPresetId] = useState<string>("");

  const loadPresets = useCallback(async () => {
    try {
      const data = await fetchPresets();
      setPresets(data);
    } catch {
      // Non-fatal: users can still paste custom inputs
    }
  }, []);

  useEffect(() => {
    void loadPresets();
  }, [loadPresets]);

  const applyDeploymentPreset = (p: ObservatoryPresetItem) => {
    const d = presetPayload(p);
    setDepPresetId(String(p.preset_id || p.id || ""));
    if (typeof d.chain === "string") setDepChain(d.chain);
    if (typeof d.chain_id === "number") setDepChainId(String(d.chain_id));
    if (typeof d.protocol_name === "string") setDepProtocol(d.protocol_name);
    if (typeof d.deployer === "string") setDepDeployer(d.deployer);
    if (typeof d.contract_address === "string") setDepAddress(d.contract_address);
    setDepTxHash(typeof d.tx_hash === "string" ? d.tx_hash : "");
    setDepBlockNumber(typeof d.block_number === "number" ? String(d.block_number) : "");
    setDepBlockTimestamp(typeof d.block_timestamp === "number" ? String(d.block_timestamp) : "");
    if (typeof d.deployer_nonce === "number") setDepNonce(String(d.deployer_nonce));
    if (d.deployer_balance_wei !== undefined) setDepBalanceWei(String(d.deployer_balance_wei));
    if (typeof d.creation_bytecode === "string") setDepCreation(d.creation_bytecode);
    setDepDeployed(typeof d.deployed_bytecode === "string" ? d.deployed_bytecode : "");
    setDepResult(null);
    setError(null);
  };

  const applySourcePreset = (p: ObservatoryPresetItem) => {
    const d = presetPayload(p);
    setSrcPresetId(String(p.preset_id || p.id || ""));
    if (typeof d.source === "string") setSrcCode(d.source);
    if (typeof d.filename === "string") setSrcFilename(d.filename);
    if (typeof d.protocol_name === "string") setSrcProtocol(d.protocol_name);
    if (typeof d.chain_id === "number") setSrcChainId(String(d.chain_id));
    if (typeof d.min_severity === "string") setSrcMinSeverity(d.min_severity);
    setSrcResult(null);
    setError(null);
  };

  const applyTxPreset = (p: ObservatoryPresetItem) => {
    const d = presetPayload(p);
    setTxPresetId(String(p.preset_id || p.id || ""));
    if (typeof d.incident_title === "string") setTxTitle(d.incident_title);
    if (typeof d.protocol === "string") setTxProtocol(d.protocol);
    if (typeof d.chain === "string") setTxChain(d.chain);
    if (typeof d.seed_tx_hash === "string") setTxSeedTxHash(d.seed_tx_hash);
    if (typeof d.seed_address === "string") setTxSeedAddr(d.seed_address);
    if (d.seed_amount_raw !== undefined) setTxSeedAmt(String(d.seed_amount_raw));
    if (typeof d.asset_symbol === "string") setTxSymbol(d.asset_symbol);
    if (typeof d.decimals === "number") setTxDecimals(String(d.decimals));
    if (Array.isArray(d.transfers)) setTxTransfersJson(JSON.stringify(d.transfers, null, 2));
    if (d.terminal_labels && typeof d.terminal_labels === "object") {
      setTxLabelsJson(JSON.stringify(d.terminal_labels, null, 2));
    } else {
      setTxLabelsJson("{}");
    }
    if (d.unserved_accounts && typeof d.unserved_accounts === "object") {
      setTxUnservedJson(JSON.stringify(d.unserved_accounts, null, 2));
    } else {
      setTxUnservedJson("{}");
    }
    if (Array.isArray(d.missing_blocks)) {
      setTxMissingBlocks(d.missing_blocks.map(String).join(", "));
    } else {
      setTxMissingBlocks("");
    }
    setTxResult(null);
    setError(null);
  };

  const runDeployment = async (promote = false) => {
    if (promote) {
      setPromoting(true);
    } else {
      setRunning(true);
    }
    setError(null);
    try {
      const res = await analyzeDeployment({
        chain: depChain.trim() || "ethereum",
        chain_id: Number(depChainId) || 1,
        protocol_name: depProtocol.trim() || undefined,
        tx_hash: depTxHash.trim() || undefined,
        block_number: depBlockNumber.trim() ? Number(depBlockNumber) : undefined,
        block_timestamp: depBlockTimestamp.trim() ? Number(depBlockTimestamp) : undefined,
        deployer: depDeployer.trim() || undefined,
        contract_address: depAddress.trim() || undefined,
        deployer_nonce: depNonce.trim() ? Number(depNonce) : undefined,
        deployer_balance_wei: depBalanceWei.trim() || undefined,
        creation_bytecode: depCreation.trim(),
        deployed_bytecode: depDeployed.trim() || undefined,
        preset_id: depPresetId || undefined,
        promote_to_incident: promote,
      });
      setDepResult(res);
      if (promote && res.incident_id && !res.deduplicated) {
        router.push(`/incidents/${encodeURIComponent(res.incident_id)}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
      setPromoting(false);
    }
  };

  const runSource = async (promote = false) => {
    if (promote) {
      setPromoting(true);
    } else {
      setRunning(true);
    }
    setError(null);
    try {
      const res = await analyzeSource({
        source: srcCode,
        filename: srcFilename.trim() || "Contract.sol",
        chain_id: Number(srcChainId) || 1,
        min_severity: srcMinSeverity,
        protocol_name: srcProtocol.trim() || undefined,
        preset_id: srcPresetId || undefined,
        promote_to_incident: promote,
      });
      setSrcResult(res);
      if (promote && res.incident_id && !res.deduplicated) {
        router.push(`/incidents/${encodeURIComponent(res.incident_id)}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
      setPromoting(false);
    }
  };

  const runTxBundle = async (promote = false) => {
    let parsedTransfers: TxBundleTransfer[];
    let parsedLabels: Record<string, Record<string, unknown>> | undefined;
    let parsedUnserved: Record<string, string> | undefined;
    try {
      const raw = JSON.parse(txTransfersJson);
      if (!Array.isArray(raw)) throw new Error("Transfers JSON must be an array.");
      parsedTransfers = raw as TxBundleTransfer[];
    } catch (err) {
      setError(`Invalid transfers JSON: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    try {
      const rawLabels = JSON.parse(txLabelsJson || "{}");
      if (rawLabels && typeof rawLabels === "object" && !Array.isArray(rawLabels)) {
        parsedLabels = rawLabels as Record<string, Record<string, unknown>>;
      }
    } catch (err) {
      setError(`Invalid terminal_labels JSON: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    try {
      const rawUnserved = JSON.parse(txUnservedJson || "{}");
      if (rawUnserved && typeof rawUnserved === "object" && !Array.isArray(rawUnserved)) {
        parsedUnserved = rawUnserved as Record<string, string>;
      }
    } catch (err) {
      setError(`Invalid unserved_accounts JSON: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }

    const missingBlocks = txMissingBlocks
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => Number(s))
      .filter((n) => Number.isFinite(n));

    if (promote) {
      setPromoting(true);
    } else {
      setRunning(true);
    }
    setError(null);
    try {
      const res = await analyzeTxBundle({
        incident_title: txTitle.trim() || undefined,
        protocol: txProtocol.trim() || undefined,
        chain: txChain.trim() || "ethereum",
        seed_tx_hash: txSeedTxHash.trim() || undefined,
        seed_address: txSeedAddr.trim(),
        seed_amount_raw: txSeedAmt.trim(),
        asset_symbol: txSymbol.trim() || "ETH",
        decimals: Number(txDecimals) || 18,
        transfers: parsedTransfers,
        terminal_labels: parsedLabels,
        unserved_accounts: parsedUnserved,
        missing_blocks: missingBlocks.length > 0 ? missingBlocks : undefined,
        preset_id: txPresetId || undefined,
        promote_to_incident: promote,
      });
      setTxResult(res);
      if (promote && res.incident_id && !res.deduplicated) {
        router.push(`/incidents/${encodeURIComponent(res.incident_id)}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
      setPromoting(false);
    }
  };

  const scanFindings = Array.isArray(srcResult?.scan_report?.findings)
    ? (srcResult.scan_report.findings as Array<Record<string, unknown>>)
    : [];

  return (
    <div className="obs-shell flex flex-col">
      <ObservatoryNav
        healthState={healthState}
        onRefresh={() => {
          healthState.refresh();
          void loadPresets();
        }}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {healthState.status === "offline" && (
          <OfflineBanner
            baseUrl={healthState.baseUrl}
            error={healthState.error}
            onRetry={() => {
              healthState.refresh();
              void loadPresets();
            }}
          />
        )}

        <section className="obs-panel p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-sky-300">
                <Sparkles size={11} />
                Drop-In Threat &amp; Defense Console
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
                Analyze Unknown Use Cases Live
              </h1>
              <p className="max-w-2xl text-xs leading-relaxed text-slate-400">
                Test arbitrary EVM deployment bytecode, Solidity contracts, or transaction flow
                bundles directly against BlockDawg&apos;s Watchdog, semantic Scanner, Dual-Accounting
                engine, and Defense Playbook generator. Promote any result into the live SQLite
                Observatory with one click.
              </p>
            </div>
          </div>

          <div className="mb-4"><Link href="/trace" className="inline-flex items-center gap-1.5 rounded-lg border border-violet-500/40 bg-violet-500/10 px-3 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-500/20"><GitBranch size={13}/> Trace in DAG</Link></div>
          <div className="mt-5 flex flex-wrap gap-2">
            {[
              { id: "deployment" as AnalyzerTab, label: "Bytecode / Deployment Triage", icon: Cpu },
              { id: "source" as AnalyzerTab, label: "Solidity Source Audit", icon: Code2 },
              { id: "tx" as AnalyzerTab, label: "Dual-Accounting Tx Forensics", icon: Braces },
            ].map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setTab(id);
                  setError(null);
                }}
                className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-semibold transition ${
                  tab === id
                    ? "border-sky-500/45 bg-sky-500/15 text-sky-200"
                    : "border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700 hover:text-slate-200"
                }`}
              >
                <Icon size={14} />
                {label}
              </button>
            ))}
          </div>
        </section>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
            {error}
          </div>
        )}

        {/* TAB 1: DEPLOYMENT / BYTECODE TRIAGE */}
        {tab === "deployment" && (
          <div className="space-y-6">
            <section className="obs-panel p-5 space-y-4">
              {presets?.deployments && presets.deployments.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                    Load Preset:
                  </span>
                  {presets.deployments.map((p, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => applyDeploymentPreset(p)}
                      className="rounded-md border border-slate-700 bg-slate-900/80 px-2.5 py-1 text-[11px] font-medium text-sky-300 hover:border-sky-500/40 hover:bg-slate-800"
                    >
                      {presetLabel(p, idx)}
                    </button>
                  ))}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Chain</label>
                  <input
                    value={depChain}
                    onChange={(e) => setDepChain(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Chain ID</label>
                  <input
                    value={depChainId}
                    onChange={(e) => setDepChainId(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Protocol Name</label>
                  <input
                    value={depProtocol}
                    onChange={(e) => setDepProtocol(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Deployer Nonce</label>
                  <input
                    value={depNonce}
                    onChange={(e) => setDepNonce(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Deployer Address</label>
                  <input
                    value={depDeployer}
                    onChange={(e) => setDepDeployer(e.target.value)}
                    placeholder="0x..."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Contract Address</label>
                  <input
                    value={depAddress}
                    onChange={(e) => setDepAddress(e.target.value)}
                    placeholder="0x..."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-[11px] text-slate-400">
                    Deployer Balance (wei)
                  </label>
                  <input
                    value={depBalanceWei}
                    onChange={(e) => setDepBalanceWei(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid gap-3 lg:grid-cols-2 text-xs">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">
                    Creation Bytecode (hex) *
                  </label>
                  <textarea
                    rows={5}
                    value={depCreation}
                    onChange={(e) => setDepCreation(e.target.value)}
                    className="obs-scroll w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-[11px] text-emerald-200 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">
                    Deployed Runtime Bytecode (optional hex)
                  </label>
                  <textarea
                    rows={5}
                    value={depDeployed}
                    onChange={(e) => setDepDeployed(e.target.value)}
                    placeholder="Leave empty for ephemeral constructor / self-destruct scenario"
                    className="obs-scroll w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-[11px] text-sky-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={running || promoting}
                  onClick={() => void runDeployment(false)}
                  className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  {running ? <RefreshCw size={13} className="animate-spin" /> : <Play size={13} />}
                  Run Watchdog Triage
                </button>
                <button
                  type="button"
                  disabled={running || promoting}
                  onClick={() => void runDeployment(true)}
                  className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  <PlusCircle size={13} />
                  {promoting ? "Promoting…" : "Promote to Observatory Incident"}
                </button>
              </div>
            </section>

            {depResult && (() => {
              const ctx = (depResult.contextual_verification || {}) as Record<string, unknown>;
              const triage = (depResult.triage || {}) as Record<string, unknown>;
              const feats = (depResult.features || {}) as Record<string, unknown>;
              const verdict = String(ctx.final_label || triage.label || triage.verdict || "UNKNOWN");
              const score = ctx.final_score ?? triage.score ?? "—";
              const confidence =
                typeof ctx.confidence === "number"
                  ? ctx.confidence
                  : typeof triage.confidence === "number"
                    ? triage.confidence
                    : null;
              const verMode = String(ctx.verification_mode || "contextual_only");
              const limitations = Array.isArray(ctx.limitations) ? (ctx.limitations as string[]) : [];
              const signals = Array.isArray(triage.signals)
                ? (triage.signals as Array<Record<string, unknown>>)
                : [];
              const fundingSignals = Array.isArray(ctx.funding_risk_signals)
                ? (ctx.funding_risk_signals as Array<Record<string, unknown>>)
                : [];
              const uncertainty = Array.isArray(ctx.uncertainty_reasons)
                ? (ctx.uncertainty_reasons as string[])
                : [];
              const forkSim =
                ctx.fork_simulation && typeof ctx.fork_simulation === "object"
                  ? (ctx.fork_simulation as Record<string, unknown>)
                  : null;
              const selectorGroups: Array<[string, string[]]> = [
                ["Oracle", Array.isArray(feats.matched_oracle_selectors) ? (feats.matched_oracle_selectors as string[]) : []],
                ["Swap", Array.isArray(feats.matched_swap_selectors) ? (feats.matched_swap_selectors as string[]) : []],
                ["Lending/Vault", Array.isArray(feats.matched_lending_vault_selectors) ? (feats.matched_lending_vault_selectors as string[]) : []],
                ["Flashloan", Array.isArray(feats.matched_flashloan_selectors) ? (feats.matched_flashloan_selectors as string[]) : []],
                ["Governance", Array.isArray(feats.matched_governance_selectors) ? (feats.matched_governance_selectors as string[]) : []],
                ["Access Control", Array.isArray(feats.matched_access_control_selectors) ? (feats.matched_access_control_selectors as string[]) : []],
                ["Approvals", Array.isArray(feats.matched_approval_selectors) ? (feats.matched_approval_selectors as string[]) : []],
              ].filter(([, list]) => list.length > 0) as Array<[string, string[]]>;
              const establishedDeployer =
                ctx.established_deployer_context === true ||
                triage.established_deployer_context === true;
              const calibrationNote =
                typeof ctx.live_mainnet_calibration_note === "string"
                  ? ctx.live_mainnet_calibration_note
                  : typeof triage.live_mainnet_calibration_note === "string"
                    ? triage.live_mainnet_calibration_note
                    : null;
              const verdictCls =
                verdict === "BENIGN"
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                  : verdict === "CRITICAL"
                    ? "border-rose-500/40 bg-rose-500/15 text-rose-200"
                    : "border-amber-500/40 bg-amber-500/15 text-amber-200";
              return (
              <div className="space-y-5">
                {depResult.deduplicated && depResult.incident_id && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/40 bg-cyan-950/25 px-4 py-3 text-xs text-cyan-100">
                    <div>
                      <span className="font-semibold text-cyan-200">
                        Matched existing incident · new observation attached
                      </span>
                      <span className="ml-2 font-mono text-[11px] text-cyan-300/80">
                        ({depResult.incident_id}
                        {depResult.observation_id ? ` · obs ${depResult.observation_id}` : ""})
                      </span>
                    </div>
                    <Link
                      href={`/incidents/${encodeURIComponent(depResult.incident_id)}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/40 bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30"
                    >
                      Open Incident <ArrowRight size={12} />
                    </Link>
                  </div>
                )}
                <section className="obs-panel p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded-md border px-2.5 py-1 font-mono text-xs font-bold ${verdictCls}`}>
                        Verdict: {verdict}
                      </span>
                      <span className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-xs text-slate-200 tabular-nums">
                        Score: <strong>{String(score)}</strong>/100
                      </span>
                      {confidence !== null && (
                        <span className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-xs text-sky-300 tabular-nums">
                          Confidence: {Math.round(confidence * 100)}%
                        </span>
                      )}
                      <span className="rounded-md border border-indigo-500/35 bg-indigo-500/10 px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-indigo-200">
                        mode: {verMode}
                      </span>
                      {establishedDeployer && (
                        <span className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-200">
                          Established Deployer Context
                        </span>
                      )}
                      <CoverageBadge status={depResult.coverage?.status} compact />
                    </div>
                    {depResult.incident_id && (
                      <button
                        type="button"
                        onClick={() =>
                          router.push(`/incidents/${encodeURIComponent(depResult.incident_id!)}`)
                        }
                        className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-300 hover:underline"
                      >
                        Open Incident {depResult.incident_id} <ArrowRight size={12} />
                      </button>
                    )}
                  </div>

                  {calibrationNote && (
                    <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 px-3.5 py-2.5 text-xs text-amber-100/90 flex items-start gap-2">
                      <AlertTriangle size={14} className="mt-0.5 shrink-0 text-amber-400" />
                      <div>
                        <span className="font-semibold text-amber-200">
                          Live Mainnet Calibration Note:{" "}
                        </span>
                        {calibrationNote}
                      </div>
                    </div>
                  )}

                  {typeof ctx.summary === "string" && ctx.summary && (
                    <p className="text-xs leading-relaxed text-slate-200">{ctx.summary}</p>
                  )}

                  <div className="flex flex-wrap gap-1.5">
                    {depResult.attack_vectors.map((v) => (
                      <VectorTag
                        key={v.vector_id}
                        vectorId={v.vector_id}
                        label={v.label}
                        confidence={v.confidence}
                        primary={v.primary}
                        fullLabel
                      />
                    ))}
                  </div>

                  <div className="grid gap-4 lg:grid-cols-2">
                    {/* Structured Contextual Verification & Limitations */}
                    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                          Contextual Verification &amp; Honest Limitations
                        </h3>
                        {forkSim && (
                          <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            fork: {String(forkSim.reason || (forkSim.anvil_available ? "enabled" : "unavailable"))}
                          </span>
                        )}
                      </div>

                      {fundingSignals.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="font-mono text-[10px] uppercase text-slate-500">
                            Funding &amp; Context Signals
                          </div>
                          {fundingSignals.map((sig, i) => (
                            <div
                              key={i}
                              className="rounded border border-slate-800 bg-slate-900/70 p-2 text-[11px]"
                            >
                              <code className="font-mono font-semibold text-amber-300">
                                {String(sig.code || "SIGNAL")}
                              </code>
                              {sig.detail ? (
                                <p className="mt-0.5 text-slate-300">{String(sig.detail)}</p>
                              ) : null}
                            </div>
                          ))}
                        </div>
                      )}

                      {uncertainty.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {uncertainty.map((u) => (
                            <code
                              key={u}
                              className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-200"
                            >
                              {u}
                            </code>
                          ))}
                        </div>
                      )}

                      {limitations.length > 0 && (
                        <ul className="space-y-1 border-t border-slate-800/80 pt-2.5 text-[11px] text-slate-300">
                          {limitations.map((lim, i) => (
                            <li key={i} className="flex items-start gap-2">
                              <AlertTriangle size={12} className="mt-0.5 shrink-0 text-amber-400" />
                              <span>{lim}</span>
                            </li>
                          ))}
                        </ul>
                      )}

                      <details className="pt-1">
                        <summary className="cursor-pointer font-mono text-[10px] text-slate-500 hover:text-slate-300">
                          View Raw Verification JSON
                        </summary>
                        <pre className="obs-scroll mt-1.5 max-h-48 overflow-auto rounded border border-slate-800 bg-[#05080d] p-2 font-mono text-[10px] text-slate-300">
                          {JSON.stringify(depResult.contextual_verification, null, 2)}
                        </pre>
                      </details>
                    </div>

                    {/* Structured Bytecode Features & Signals */}
                    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-3 text-xs">
                      <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-sky-300">
                        Extracted Bytecode Features &amp; Signals
                      </h3>

                      <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
                        <div className="rounded border border-slate-800 bg-slate-900/70 px-2.5 py-2">
                          <span className="block text-[9px] uppercase text-slate-500">Runtime Size</span>
                          <span className="font-semibold text-slate-100 tabular-nums">
                            {String(feats.code_size ?? 0)} B
                          </span>
                        </div>
                        <div className="rounded border border-slate-800 bg-slate-900/70 px-2.5 py-2">
                          <span className="block text-[9px] uppercase text-slate-500">Creation Size</span>
                          <span className="font-semibold text-slate-100 tabular-nums">
                            {String(feats.creation_size ?? 0)} B
                          </span>
                        </div>
                        <div className="rounded border border-slate-800 bg-slate-900/70 px-2.5 py-2">
                          <span className="block text-[9px] uppercase text-slate-500">Selectors</span>
                          <span className="font-semibold text-slate-100 tabular-nums">
                            {Array.isArray(feats.selectors) ? feats.selectors.length : 0}
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                        {[
                          ["DELEGATECALL", Boolean(feats.has_delegatecall)],
                          ["SELFDESTRUCT", Boolean(feats.has_selfdestruct)],
                          ["CREATE2", Boolean(feats.has_create2)],
                          ["CALLCODE", Boolean(feats.has_callcode)],
                          ["EIP-1167", Boolean(feats.is_eip1167_minimal_proxy)],
                          ["ERC-20", Boolean(feats.is_erc20_like)],
                        ].map(([name, on]) => (
                          <span
                            key={String(name)}
                            className={`rounded border px-1.5 py-0.5 ${
                              on
                                ? "border-sky-500/40 bg-sky-500/15 text-sky-200"
                                : "border-slate-800 bg-slate-900/50 text-slate-500"
                            }`}
                          >
                            {String(name)}: {on ? "YES" : "no"}
                          </span>
                        ))}
                      </div>

                      {signals.length > 0 ? (
                        <div className="space-y-1.5">
                          <div className="font-mono text-[10px] uppercase text-slate-500">
                            Triggered Triage Signals ({signals.length})
                          </div>
                          {signals.map((sig, i) => (
                            <div
                              key={i}
                              className="rounded border border-slate-800 bg-slate-900/70 p-2 text-[11px]"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <code className="font-mono font-semibold text-sky-300">
                                  {String(sig.code || "SIGNAL")}
                                </code>
                                {sig.weight !== undefined && (
                                  <span className="font-mono text-[10px] text-amber-300">
                                    +{String(sig.weight)} pts
                                  </span>
                                )}
                              </div>
                              {sig.detail ? (
                                <p className="mt-0.5 text-slate-300">{String(sig.detail)}</p>
                              ) : null}
                            </div>
                          ))}
                        </div>
                      ) : (
                        <p className="text-[11px] text-emerald-300/90">
                          No risky heuristic signals triggered.
                        </p>
                      )}

                      {selectorGroups.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="font-mono text-[10px] uppercase text-slate-500">
                            Matched Selectors
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {selectorGroups.map(([grp, list]) =>
                              list.map((sel) => (
                                <code
                                  key={`${grp}-${sel}`}
                                  className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-200"
                                  title={grp}
                                >
                                  <span className="text-sky-400">{grp}:</span> {sel}
                                </code>
                              )),
                            )}
                          </div>
                        </div>
                      )}

                      <details className="pt-1">
                        <summary className="cursor-pointer font-mono text-[10px] text-slate-500 hover:text-slate-300">
                          View Raw Features &amp; Triage JSON
                        </summary>
                        <pre className="obs-scroll mt-1.5 max-h-48 overflow-auto rounded border border-slate-800 bg-[#05080d] p-2 font-mono text-[10px] text-slate-300">
                          {JSON.stringify(
                            { triage: depResult.triage, features: depResult.features },
                            null,
                            2,
                          )}
                        </pre>
                      </details>
                    </div>
                  </div>
                </section>

                {/* Similar Historical Incidents (<= as_of) */}
                <section className="obs-panel p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-200">
                      <GitBranch size={14} className="text-sky-400" />
                      Similar Historical Incidents (&le; as_of)
                    </h3>
                    <span className="font-mono text-[11px] text-slate-400">
                      {depResult.similar_incidents?.length || 0} match(es)
                    </span>
                  </div>
                  {depResult.similar_incidents && depResult.similar_incidents.length > 0 ? (
                    <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                      {depResult.similar_incidents.map((match) => (
                        <Link
                          key={match.incident_id}
                          href={`/incidents/${encodeURIComponent(match.incident_id)}`}
                          className="rounded-lg border border-slate-800 bg-slate-950/65 p-3.5 transition hover:border-sky-500/45 hover:bg-slate-900"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-100">
                              {match.title}
                            </span>
                            <span className="shrink-0 rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-300 tabular-nums">
                              {Math.round(match.similarity * 100)}%
                            </span>
                          </div>
                          <p className="mt-1 text-[11px] text-slate-400">
                            {match.protocol} · {match.chain}
                          </p>
                          {match.shared_vectors?.length > 0 && (
                            <div className="mt-2 flex flex-wrap gap-1">
                              {match.shared_vectors.map((sv) => (
                                <span
                                  key={sv}
                                  className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                                >
                                  {sv}
                                </span>
                              ))}
                            </div>
                          )}
                        </Link>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-400">
                      No historical incidents matched shared attack vectors at this timestamp.
                    </p>
                  )}
                </section>

                <DefensePlaybookPanel
                  plan={depResult.defense_plan}
                  contextTitle={`${depProtocol} Bytecode Triage`}
                />
              </div>
              );
            })()}
          </div>
        )}

        {/* TAB 2: SOLIDITY SOURCE AUDIT */}
        {tab === "source" && (
          <div className="space-y-6">
            <section className="obs-panel p-5 space-y-4">
              {presets?.sources && presets.sources.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                    Load Preset:
                  </span>
                  {presets.sources.map((p, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => applySourcePreset(p)}
                      className="rounded-md border border-slate-700 bg-slate-900/80 px-2.5 py-1 text-[11px] font-medium text-indigo-300 hover:border-indigo-500/40 hover:bg-slate-800"
                    >
                      {presetLabel(p, idx)}
                    </button>
                  ))}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Protocol Name</label>
                  <input
                    value={srcProtocol}
                    onChange={(e) => setSrcProtocol(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Filename</label>
                  <input
                    value={srcFilename}
                    onChange={(e) => setSrcFilename(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Chain ID</label>
                  <input
                    value={srcChainId}
                    onChange={(e) => setSrcChainId(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Min Severity</label>
                  <select
                    value={srcMinSeverity}
                    onChange={(e) => setSrcMinSeverity(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200 focus:border-sky-500 focus:outline-none"
                  >
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-slate-400">
                  Solidity Contract Source *
                </label>
                <textarea
                  rows={14}
                  value={srcCode}
                  onChange={(e) => setSrcCode(e.target.value)}
                  spellCheck={false}
                  className="obs-scroll w-full rounded-lg border border-slate-700 bg-[#05080d] p-4 font-mono text-xs leading-relaxed text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={running || promoting}
                  onClick={() => void runSource(false)}
                  className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  {running ? <RefreshCw size={13} className="animate-spin" /> : <Play size={13} />}
                  Run Semantic Static Audit
                </button>
                <button
                  type="button"
                  disabled={running || promoting}
                  onClick={() => void runSource(true)}
                  className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  <PlusCircle size={13} />
                  {promoting ? "Promoting…" : "Promote to Observatory Incident"}
                </button>
              </div>
            </section>

            {srcResult && (
              <div className="space-y-5">
                {srcResult.deduplicated && srcResult.incident_id && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/40 bg-cyan-950/25 px-4 py-3 text-xs text-cyan-100">
                    <div>
                      <span className="font-semibold text-cyan-200">
                        Matched existing incident · new observation attached
                      </span>
                      <span className="ml-2 font-mono text-[11px] text-cyan-300/80">
                        ({srcResult.incident_id}
                        {srcResult.observation_id ? ` · obs ${srcResult.observation_id}` : ""})
                      </span>
                    </div>
                    <Link
                      href={`/incidents/${encodeURIComponent(srcResult.incident_id)}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/40 bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30"
                    >
                      Open Incident <ArrowRight size={12} />
                    </Link>
                  </div>
                )}
                <section className="obs-panel p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2">
                      <ShieldAlert size={16} className="text-indigo-400" />
                      <h2 className="text-sm font-semibold text-slate-100">
                        Scan Findings ({scanFindings.length})
                      </h2>
                      <PinBadge sha256={String(srcResult.scan_report?.report_sha256 || "")} />
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {srcResult.attack_vectors.map((v) => (
                        <VectorTag
                          key={v.vector_id}
                          vectorId={v.vector_id}
                          label={v.label}
                          confidence={v.confidence}
                          primary={v.primary}
                        />
                      ))}
                    </div>
                  </div>

                  {scanFindings.length === 0 ? (
                    <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-4 text-xs text-emerald-200 flex items-center gap-2">
                      <CheckCircle2 size={15} />
                      Zero findings at or above severity &ldquo;{srcMinSeverity}&rdquo;. Note: static
                      analysis cannot prove absence of runtime or economic exploits.
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {scanFindings.map((f, idx) => (
                        <article
                          key={idx}
                          className="rounded-lg border border-slate-800 bg-slate-950/65 p-4 space-y-2 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <SeverityBadge severity={String(f.severity || "medium")} />
                              <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
                                {String(f.rule_id || "RULE")}
                              </code>
                              <span className="font-semibold text-slate-100">
                                {String(f.title || "Finding")}
                              </span>
                            </div>
                            <span className="font-mono text-[10px] text-slate-400">
                              {String(f.file || srcFilename)}:{String(f.line ?? "?")} · confidence{" "}
                              {String(f.confidence || "—")}
                            </span>
                          </div>
                          {f.snippet ? (
                            <pre className="obs-scroll overflow-x-auto rounded border border-slate-800 bg-[#05080d] p-2.5 font-mono text-[11px] text-amber-200">
                              {String(f.snippet)}
                            </pre>
                          ) : null}
                          {f.remediation ? (
                            <p className="text-slate-300">
                              <strong className="text-emerald-300">Remediation:</strong>{" "}
                              {String(f.remediation)}
                            </p>
                          ) : null}
                        </article>
                      ))}
                    </div>
                  )}
                </section>

                <DefensePlaybookPanel
                  plan={srcResult.defense_plan}
                  contextTitle={`${srcProtocol} (${srcFilename}) Static Audit`}
                />
              </div>
            )}
          </div>
        )}

        {/* TAB 3: DUAL-ACCOUNTING TX FORENSICS */}
        {tab === "tx" && (
          <div className="space-y-6">
            <section className="obs-panel p-5 space-y-4">
              {presets?.tx_bundles && presets.tx_bundles.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                    Load Preset:
                  </span>
                  {presets.tx_bundles.map((p, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => applyTxPreset(p)}
                      className="rounded-md border border-slate-700 bg-slate-900/80 px-2.5 py-1 text-[11px] font-medium text-emerald-300 hover:border-emerald-500/40 hover:bg-slate-800"
                    >
                      {presetLabel(p, idx)}
                    </button>
                  ))}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Incident Title</label>
                  <input
                    value={txTitle}
                    onChange={(e) => setTxTitle(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Protocol</label>
                  <input
                    value={txProtocol}
                    onChange={(e) => setTxProtocol(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Chain</label>
                  <input
                    value={txChain}
                    onChange={(e) => setTxChain(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">
                    Missing Blocks (fault simulation)
                  </label>
                  <input
                    value={txMissingBlocks}
                    onChange={(e) => setTxMissingBlocks(e.target.value)}
                    placeholder="e.g., 20000003, 20000004"
                    className="w-full rounded-lg border border-amber-500/40 bg-slate-950 px-3 py-2 font-mono text-amber-200 placeholder:text-slate-600 focus:border-amber-400 focus:outline-none"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-[11px] text-slate-400">Seed Address *</label>
                  <input
                    value={txSeedAddr}
                    onChange={(e) => setTxSeedAddr(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">
                    Seed Amount (raw int) *
                  </label>
                  <input
                    value={txSeedAmt}
                    onChange={(e) => setTxSeedAmt(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">Symbol</label>
                    <input
                      value={txSymbol}
                      onChange={(e) => setTxSymbol(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">Decimals</label>
                    <input
                      value={txDecimals}
                      onChange={(e) => setTxDecimals(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 font-mono text-slate-100 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-slate-400">Transfers JSON *</label>
                <textarea
                  rows={10}
                  value={txTransfersJson}
                  onChange={(e) => setTxTransfersJson(e.target.value)}
                  spellCheck={false}
                  className="obs-scroll w-full rounded-lg border border-slate-700 bg-[#05080d] p-3 font-mono text-[11px] text-emerald-200 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <details className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <summary className="cursor-pointer font-mono text-[11px] text-slate-400 hover:text-slate-200">
                  Advanced: Terminal Labels &amp; Unserved Accounts JSON (preserved from presets)
                </summary>
                <div className="mt-3 grid gap-3 lg:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">
                      terminal_labels (requires https:// source)
                    </label>
                    <textarea
                      rows={6}
                      value={txLabelsJson}
                      onChange={(e) => setTxLabelsJson(e.target.value)}
                      spellCheck={false}
                      className="obs-scroll w-full rounded-lg border border-slate-700 bg-[#05080d] p-2.5 font-mono text-[11px] text-sky-200 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">
                      unserved_accounts (address &rarr; reason)
                    </label>
                    <textarea
                      rows={6}
                      value={txUnservedJson}
                      onChange={(e) => setTxUnservedJson(e.target.value)}
                      spellCheck={false}
                      className="obs-scroll w-full rounded-lg border border-slate-700 bg-[#05080d] p-2.5 font-mono text-[11px] text-amber-200 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                </div>
              </details>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={running || promoting}
                  onClick={() => void runTxBundle(false)}
                  className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  {running ? <RefreshCw size={13} className="animate-spin" /> : <Play size={13} />}
                  Run Dual-Accounting Trace
                </button>
                <button
                  type="button"
                  disabled={running || promoting}
                  onClick={() => void runTxBundle(true)}
                  className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  <PlusCircle size={13} />
                  {promoting ? "Promoting…" : "Promote to Observatory Incident"}
                </button>
              </div>
            </section>

            {txResult && (() => {
              const acct = (txResult.accounting || {}) as Record<string, unknown>;
              const methods = (acct.methods || {}) as Record<string, Record<string, unknown>>;
              const fifo = methods.fifo || null;
              const haircut = methods.haircut || null;
              const assetSym = String(acct.assetSymbol || acct.asset || txSymbol || "ETH");
              const seedFmt = String(acct.seedPrincipalFormatted || acct.seedPrincipalRaw || txSeedAmt);
              const conserved = acct.conserved === true;
              const cov = txResult.coverage;
              const gaps = Array.isArray(cov?.gaps) ? cov.gaps : [];

              const renderMethodCard = (
                title: string,
                accentCls: string,
                borderCls: string,
                m: Record<string, unknown> | null,
              ) => {
                if (!m) return null;
                const terminals = Array.isArray(m.terminals)
                  ? (m.terminals as Array<Record<string, unknown>>)
                  : [];
                const covGaps =
                  m.coverageGaps && typeof m.coverageGaps === "object"
                    ? (m.coverageGaps as Record<string, Record<string, unknown>>)
                    : {};
                const shareDec = String(m.labeledTerminalShareDecimal ?? "0.000000");
                const sharePct = (() => {
                  const n = Number(shareDec);
                  return Number.isFinite(n) ? `${(n * 100).toFixed(2)}%` : shareDec;
                })();
                return (
                  <div className={`rounded-xl border p-4 space-y-3 text-xs ${borderCls}`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className={`font-mono text-xs font-bold uppercase tracking-wider ${accentCls}`}>
                        {title}
                      </span>
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          m.conserved === true || conserved
                            ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
                            : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {m.conserved === true || conserved ? "CONSERVED" : "CHECK FAILED"}
                      </span>
                    </div>

                    <div className="grid grid-cols-2 gap-2.5">
                      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                        <div className="font-mono text-[9px] uppercase tracking-wider text-slate-500">
                          Labeled Share
                        </div>
                        <div className="mt-0.5 font-mono text-lg font-bold text-slate-100 tabular-nums">
                          {sharePct}
                        </div>
                        <div className="font-mono text-[10px] text-slate-400">
                          exact: {shareDec} ({String(m.labeledTerminalShare ?? "—")})
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                        <div className="font-mono text-[9px] uppercase tracking-wider text-slate-500">
                          Labeled Total (raw)
                        </div>
                        <div className="mt-1 break-all font-mono text-xs font-semibold text-slate-200 tabular-nums">
                          {String(m.labeledTerminalTotalRaw ?? "0")}
                        </div>
                      </div>
                    </div>

                    {terminals.length > 0 ? (
                      <div className="space-y-1.5">
                        <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                          Terminal Allocations ({terminals.length})
                        </div>
                        <div className="overflow-x-auto rounded-lg border border-slate-800">
                          <table className="w-full text-left text-[11px]">
                            <thead className="bg-slate-900/90 font-mono text-[9px] uppercase tracking-wider text-slate-400">
                              <tr>
                                <th className="px-2.5 py-1.5">Service / Address</th>
                                <th className="px-2.5 py-1.5">Category</th>
                                <th className="px-2.5 py-1.5 text-right">Share</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/80 bg-slate-950/60">
                              {terminals.map((t, i) => (
                                <tr key={i}>
                                  <td className="px-2.5 py-1.5">
                                    <div className="font-medium text-slate-100">
                                      {String(t.label || shortHash(String(t.address || ""), 8, 6))}
                                    </div>
                                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
                                      <span>{shortHash(String(t.address || ""), 8, 6)}</span>
                                      {typeof t.source === "string" && t.source.startsWith("https://") && (
                                        <a
                                          href={t.source}
                                          target="_blank"
                                          rel="noreferrer"
                                          className="inline-flex items-center gap-0.5 text-sky-400 hover:underline"
                                        >
                                          source <ExternalLink size={9} />
                                        </a>
                                      )}
                                    </div>
                                  </td>
                                  <td className="px-2.5 py-1.5 font-mono text-[10px] text-slate-300">
                                    {String(t.category || "—")}
                                  </td>
                                  <td className="px-2.5 py-1.5 text-right font-mono text-emerald-300 tabular-nums">
                                    {String(t.shareDecimal || t.share || "—")}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    ) : (
                      <p className="text-[11px] text-slate-500">
                        No cited terminal destinations allocated under this rule.
                      </p>
                    )}

                    {/* Coverage gap buckets inside method */}
                    <div className="flex flex-wrap gap-1.5 pt-1 font-mono text-[10px]">
                      {Object.entries(covGaps).map(([bucket, info]) => {
                        const raw = String(info?.totalRaw ?? "0");
                        const nonZero = raw !== "0";
                        return (
                          <span
                            key={bucket}
                            className={`rounded border px-1.5 py-0.5 ${
                              nonZero
                                ? "border-amber-500/35 bg-amber-500/15 text-amber-200"
                                : "border-slate-800 bg-slate-900/50 text-slate-500"
                            }`}
                          >
                            {bucket}: {raw}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                );
              };

              return (
              <div className="space-y-5">
                {txResult.deduplicated && txResult.incident_id && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/40 bg-cyan-950/25 px-4 py-3 text-xs text-cyan-100">
                    <div>
                      <span className="font-semibold text-cyan-200">
                        Matched existing incident · new observation attached
                      </span>
                      <span className="ml-2 font-mono text-[11px] text-cyan-300/80">
                        ({txResult.incident_id}
                        {txResult.observation_id ? ` · obs ${txResult.observation_id}` : ""})
                      </span>
                    </div>
                    <Link
                      href={`/incidents/${encodeURIComponent(txResult.incident_id)}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/40 bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30"
                    >
                      Open Incident <ArrowRight size={12} />
                    </Link>
                  </div>
                )}
                <section className="obs-panel p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <CoverageBadge
                        status={cov?.status}
                        blocksObserved={cov?.blocks_observed}
                        blocksAttempted={cov?.blocks_attempted}
                      />
                      <PinBadge sha256={txResult.report_sha256} valid />
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                          conserved
                            ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                            : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {conserved ? "CONSERVATION PASS" : "CONSERVATION FAILED"}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-slate-300">
                      <span>
                        Principal: <strong className="text-slate-100">{seedFmt} {assetSym}</strong>
                      </span>
                      {txResult.incident_id && (
                        <button
                          type="button"
                          onClick={() =>
                            router.push(`/incidents/${encodeURIComponent(txResult.incident_id!)}`)
                          }
                          className="inline-flex items-center gap-1 font-sans text-xs font-semibold text-emerald-300 hover:underline"
                        >
                          Open Incident {txResult.incident_id} <ArrowRight size={12} />
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Side-by-Side FIFO vs Haircut Comparison */}
                  <div className="grid gap-4 lg:grid-cols-2">
                    {renderMethodCard(
                      "FIFO Allocation",
                      "text-sky-300",
                      "border-sky-500/25 bg-sky-950/15",
                      fifo,
                    )}
                    {renderMethodCard(
                      "Haircut (Proportional) Allocation",
                      "text-indigo-300",
                      "border-indigo-500/25 bg-indigo-950/15",
                      haircut,
                    )}
                  </div>

                  {/* Structured Coverage Audit & Explicit Gaps */}
                  <div className="rounded-xl border border-slate-800 bg-slate-950/65 p-4 space-y-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                        Coverage Audit &amp; Explicit Gaps
                      </h3>
                      <span className="font-mono text-[11px] text-slate-300 tabular-nums">
                        {cov?.blocks_observed ?? 0}/{cov?.blocks_attempted ?? 0} blocks observed ·{" "}
                        {cov?.blocks_failed ?? 0} failed
                      </span>
                    </div>

                    {gaps.length > 0 ? (
                      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                        {gaps.map((g, i) => {
                          const blk = g.block_number ?? g.block;
                          const addr = typeof g.address === "string" ? g.address : null;
                          const reason = typeof g.reason === "string" ? g.reason : "coverage_gap";
                          const detail =
                            typeof g.detail === "string"
                              ? g.detail
                              : typeof g.message === "string"
                                ? g.message
                                : null;
                          return (
                            <div
                              key={i}
                              className="rounded-md border border-amber-500/30 bg-amber-950/15 p-2.5 space-y-1"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono text-[11px] font-semibold text-amber-200">
                                  {blk !== undefined
                                    ? `Block #${Number(blk).toLocaleString()}`
                                    : addr
                                      ? shortHash(addr, 8, 6)
                                      : `Gap #${i + 1}`}
                                </span>
                                <code className="rounded border border-amber-500/30 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                                  {reason}
                                </code>
                              </div>
                              {detail && (
                                <p className="text-[11px] leading-relaxed text-amber-100/80">
                                  {detail}
                                </p>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    ) : (
                      <p className="text-[11px] text-emerald-300/90 flex items-center gap-1.5">
                        <CheckCircle2 size={13} />
                        Complete coverage — zero missing blocks or unserved accounts reported.
                      </p>
                    )}

                    <div className="flex flex-wrap gap-4 pt-1">
                      <details className="flex-1 min-w-[200px]">
                        <summary className="cursor-pointer font-mono text-[10px] text-slate-500 hover:text-slate-300">
                          View Raw Dual-Accounting JSON
                        </summary>
                        <pre className="obs-scroll mt-1.5 max-h-56 overflow-auto rounded border border-slate-800 bg-[#05080d] p-2 font-mono text-[10px] text-slate-300">
                          {JSON.stringify(txResult.accounting, null, 2)}
                        </pre>
                      </details>
                      <details className="flex-1 min-w-[200px]">
                        <summary className="cursor-pointer font-mono text-[10px] text-slate-500 hover:text-slate-300">
                          View Raw Coverage JSON
                        </summary>
                        <pre className="obs-scroll mt-1.5 max-h-56 overflow-auto rounded border border-slate-800 bg-[#05080d] p-2 font-mono text-[10px] text-slate-300">
                          {JSON.stringify(txResult.coverage, null, 2)}
                        </pre>
                      </details>
                    </div>
                  </div>
                </section>

                <DefensePlaybookPanel
                  plan={txResult.defense_plan}
                  contextTitle={`${txTitle} Forensics`}
                />
              </div>
              );
            })()}
          </div>
        )}
      </main>
    </div>
  );
}

export default function AnalyzePage() {
  return (
    <Suspense
      fallback={
        <div className="obs-shell flex min-h-screen items-center justify-center text-sm text-slate-400">
          Loading Drop-In Analyzer…
        </div>
      }
    >
      <AnalyzeConsoleInner />
    </Suspense>
  );
}
