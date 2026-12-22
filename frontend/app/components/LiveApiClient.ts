/**
 * Pure TypeScript client for BlockDawg's v2 Live Incident & Proactive Scanner API.
 * Compatible with Node 22 type-stripping (no enums or parameter properties).
 */

export type ChainId = 1 | 56 | 42161 | 8453 | 137;
export type Severity = "low" | "medium" | "high" | "critical";
export type FinalityMode = "provisional" | "finalized";

export interface ClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

export interface IncidentSeed {
  tx: string;
  asset: string;
  raw: string;
  recipient: string;
  blockNumber?: number;
}

export interface IncidentEvent {
  seq: number;
  incident_id: string;
  event_type: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

export interface ParsedSseEvent {
  id: string | null;
  event: string;
  data: string;
  json: unknown;
}

export interface WatchlistEntry {
  chain_id: number;
  address: string;
  source_sha256: string;
  finding_ids: string[];
  max_severity: Severity;
  file?: string;
  label?: string;
}

export interface WatchlistReport {
  version: string;
  notice: string;
  chain_id: number;
  source_report_sha256: string;
  entries: WatchlistEntry[];
  watchlist_sha256: string;
}

export interface ScanFinding {
  rule_id: string;
  title: string;
  severity: Severity;
  confidence: string;
  category: string;
  file: string;
  line: number;
  snippet: string;
  evidence_sha256: string;
  remediation: string;
}

export interface ScanReport {
  version: string;
  notice: string;
  chain_id: number;
  target: string;
  min_severity: Severity;
  files_scanned: Array<{ path: string; sha256: string; language: string; label?: string }>;
  findings: ScanFinding[];
  summary: {
    files_scanned: number;
    total_findings: number;
    by_severity: Record<Severity, number>;
  };
  report_sha256: string;
}

export interface ScanRequest {
  source: string;
  file_path: string;
  chain_id?: number;
  min_severity?: Severity;
  include_watchlist?: boolean;
  address?: string;
}

export interface ScanResponse {
  report: ScanReport;
  watchlist?: WatchlistReport;
}

export interface IncidentRecord {
  version: string;
  incident_id: string;
  chain_id: number;
  network?: string;
  seed: IncidentSeed;
  finality_mode: FinalityMode;
  status: string;
  manifest_pin: string;
  manifest?: Record<string, unknown>;
  trace: Record<string, unknown>;
  revision: number;
  created_at: string;
  scan_report_pin?: string | null;
  watchlist?: Record<string, unknown> | null;
  events?: IncidentEvent[];
}

export interface CreateIncidentRequest {
  incident_id?: string;
  chain_id: number;
  finality_mode?: FinalityMode;
  finality_depth?: number;
  seed: IncidentSeed;
  headers?: Array<{ blockNumber: number; blockHash: string; parentHash: string }>;
  bridge_source_legs?: Array<Record<string, unknown>>;
  bridge_dest_events?: Array<Record<string, unknown>>;
  pending_chains?: number[];
  conversion_lots?: Array<Record<string, unknown>>;
  conversion_events?: Array<Record<string, unknown>>;
  conversions?: Array<Record<string, unknown>>;
  max_hops?: number;
  watchlist?: Record<string, unknown>;
  scan_report_pin?: string;
}

export interface SliceReplayResponse {
  incident: IncidentRecord;
  scorecard?: Record<string, unknown>;
}

export class LiveApiError extends Error {
  status: number | null;
  detail: string;
  offline: boolean;

  constructor(message: string, status: number | null, detail: string, offline = false) {
    super(message);
    this.name = "LiveApiError";
    this.status = status;
    this.detail = detail;
    this.offline = offline;
  }
}

export const SUPPORTED_CHAINS: Array<{ id: ChainId; name: string; native: string }> = [
  { id: 1, name: "Ethereum", native: "ETH" },
  { id: 56, name: "BNB Chain", native: "BNB" },
  { id: 42161, name: "Arbitrum", native: "ETH" },
  { id: 8453, name: "Base", native: "ETH" },
  { id: 137, name: "Polygon", native: "POL" },
];

export function getApiBaseUrl(override?: string): string {
  if (override && override.trim()) {
    return override.trim().replace(/\/+$/, "");
  }
  const envUrl =
    typeof process !== "undefined" && process.env ? process.env.NEXT_PUBLIC_API_URL : undefined;
  return (envUrl || "http://localhost:8000").replace(/\/+$/, "");
}

function getFetch(opts?: ClientOptions): typeof fetch {
  if (opts?.fetchImpl) return opts.fetchImpl;
  if (typeof globalThis.fetch === "function") return globalThis.fetch;
  throw new LiveApiError("Fetch API is unavailable in this environment", null, "no fetch", true);
}

async function requestJson<T>(
  path: string,
  init: RequestInit,
  opts?: ClientOptions,
): Promise<T> {
  const baseUrl = getApiBaseUrl(opts?.baseUrl);
  const fetchFn = getFetch(opts);
  let res: Response;
  try {
    res = await fetchFn(`${baseUrl}${path}`, {
      ...init,
      signal: opts?.signal,
      headers: {
        "Content-Type": "application/json",
        ...(init.headers || {}),
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LiveApiError(
      `Unable to reach BlockDawg API at ${baseUrl}: ${msg}`,
      null,
      msg,
      true,
    );
  }

  const text = await res.text();
  if (!res.ok) {
    let detail = text || res.statusText;
    try {
      const parsed = JSON.parse(text) as { detail?: string; error?: string };
      detail = parsed.detail || parsed.error || detail;
    } catch {
      // Keep raw error text
    }
    throw new LiveApiError(`API request failed (${res.status}): ${detail}`, res.status, detail, false);
  }

  return JSON.parse(text) as T;
}

/**
 * Parse a Server-Sent Events (SSE) stream chunk into complete events and any
 * incomplete trailing frame buffer to prepend to the next chunk.
 */
export function parseSseChunk(chunk: string): { events: ParsedSseEvent[]; rest: string } {
  const normalized = chunk.replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  const rest = blocks.pop() ?? "";
  const events: ParsedSseEvent[] = [];

  for (const block of blocks) {
    if (!block.trim()) continue;
    let id: string | null = null;
    let event = "message";
    const dataLines: string[] = [];

    for (const rawLine of block.split("\n")) {
      if (rawLine.startsWith(":")) continue;
      const sep = rawLine.indexOf(":");
      const field = sep === -1 ? rawLine : rawLine.slice(0, sep);
      const rawValue = sep === -1 ? "" : rawLine.slice(sep + 1);
      const value = rawValue.startsWith(" ") ? rawValue.slice(1) : rawValue;

      if (field === "id") id = value;
      else if (field === "event") event = value || "message";
      else if (field === "data") dataLines.push(value);
    }

    if (dataLines.length === 0) continue;
    const data = dataLines.join("\n");
    let json: unknown = null;
    try {
      json = JSON.parse(data);
    } catch {
      json = null;
    }
    events.push({ id, event, data, json });
  }

  return { events, rest };
}

export function createIncident(
  payload: CreateIncidentRequest,
  opts?: ClientOptions,
): Promise<IncidentRecord> {
  return requestJson<IncidentRecord>(
    "/api/v2/incidents",
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function startLiveIncident(
  payload: Record<string, unknown>,
  opts?: ClientOptions,
): Promise<IncidentRecord> {
  return requestJson<IncidentRecord>(
    "/api/v2/incidents/live",
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function listIncidents(
  opts?: ClientOptions,
): Promise<{ count: number; incidents: IncidentRecord[] }> {
  return requestJson<{ count: number; incidents: IncidentRecord[] }>(
    "/api/v2/incidents",
    { method: "GET" },
    opts,
  );
}

export function getIncident(
  incidentId: string,
  opts?: ClientOptions,
): Promise<IncidentRecord> {
  return requestJson<IncidentRecord>(
    `/api/v2/incidents/${encodeURIComponent(incidentId)}`,
    { method: "GET" },
    opts,
  );
}

export async function fetchIncidentEvents(
  incidentId: string,
  sinceSeq = 0,
  opts?: ClientOptions,
): Promise<ParsedSseEvent[]> {
  const baseUrl = getApiBaseUrl(opts?.baseUrl);
  const fetchFn = getFetch(opts);
  const url = `${baseUrl}/api/v2/incidents/${encodeURIComponent(incidentId)}/events?since=${encodeURIComponent(String(sinceSeq))}`;
  let res: Response;
  try {
    res = await fetchFn(url, {
      method: "GET",
      signal: opts?.signal,
      headers: { Accept: "text/event-stream" },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LiveApiError(
      `Unable to stream events from ${baseUrl}: ${msg}`,
      null,
      msg,
      true,
    );
  }
  const body = await res.text();
  if (!res.ok) {
    throw new LiveApiError(`Event stream failed (${res.status}): ${body}`, res.status, body, false);
  }
  const trailing = body.endsWith("\n\n") ? body : `${body}\n\n`;
  return parseSseChunk(trailing).events;
}

export function replaySlice(
  slicePayload: Record<string, unknown>,
  opts?: ClientOptions,
): Promise<SliceReplayResponse> {
  return requestJson<SliceReplayResponse>(
    "/api/v2/incidents/replay-slice",
    { method: "POST", body: JSON.stringify(slicePayload) },
    opts,
  );
}

export function scanSourceCode(
  payload: ScanRequest,
  opts?: ClientOptions,
): Promise<ScanResponse> {
  return requestJson<ScanResponse>(
    "/api/v2/scan",
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function buildWatchlistSeedPayload(
  entry: WatchlistEntry,
  options?: { seedTx?: string; rawAmount?: string; blockNumber?: number; scanReportPin?: string },
): CreateIncidentRequest {
  const tx = options?.seedTx || `0x${entry.source_sha256.padEnd(64, "0").slice(0, 64)}`;
  return {
    chain_id: entry.chain_id,
    finality_mode: "provisional",
    seed: {
      tx,
      asset: "ETH",
      raw: options?.rawAmount || "0",
      recipient: entry.address || "0x0000000000000000000000000000000000000000",
      blockNumber: options?.blockNumber,
    },
    watchlist: {
      version: "watchlist-target/1",
      entries: [entry],
    },
    scan_report_pin: options?.scanReportPin,
  };
}

export function formatApiError(err: unknown): string {
  if (err instanceof LiveApiError) {
    return err.offline
      ? `${err.message} (Backend offline — use local demo mode or start the FastAPI server.)`
      : err.message;
  }
  return err instanceof Error ? err.message : String(err);
}

export function buildOfflineDemoIncident(): IncidentRecord {
  return {
    version: "incident-record/1",
    incident_id: "demo-offline-001",
    chain_id: 1,
    network: "Ethereum",
    seed: {
      tx: "0x" + "a1".repeat(32),
      asset: "ETH",
      raw: "10000000000000000000",
      recipient: "0x1111111111111111111111111111111111111111",
      blockNumber: 21895001,
    },
    finality_mode: "provisional",
    status: "active",
    manifest_pin: "d3m0" + "0".repeat(60),
    revision: 1,
    created_at: "2026-12-22T00:00:00Z",
    trace: {
      bridge_correlation: {
        counts: { matched: 1, pending: 0, unmatched: 0, ambiguous: 0 },
        hops: [
          {
            status: "matched",
            protocol: "stargate-v2-oft",
            source: { chain_id: 1, raw_amount: "5000000000000000000", asset: "ETH" },
            destination: { chain_id: 42161, raw_amount: "4995000000000000000", asset: "ETH" },
          },
        ],
      },
      post_conversion: {
        conserved: true,
        allocation: {
          flows: [{ hop: 1, from: "0x1111...1111", to: "0x2222...2222", asset: "USDC", raw: "15000000000" }],
          endpoints: [{ address: "0x3333333333333333333333333333333333333333", asset: "ETH", raw: "4995000000000000000", ending: "open" }],
        },
      },
      service_labels: {
        labels: {
          "0x3333333333333333333333333333333333333333": {
            category: "exchange",
            tier: "post-incident-corroborated",
            verified: true,
          },
        },
        excluded: {},
      },
    },
    events: [
      {
        seq: 1,
        incident_id: "demo-offline-001",
        event_type: "incident_created",
        timestamp: "2026-12-22T00:00:00Z",
        payload: { chain_id: 1, finality_mode: "provisional", note: "Offline preview data" },
      },
      {
        seq: 2,
        incident_id: "demo-offline-001",
        event_type: "bridge_correlated",
        timestamp: "2026-12-22T00:00:02Z",
        payload: { matched: 1, pending: 0, unmatched: 0 },
      },
      {
        seq: 3,
        incident_id: "demo-offline-001",
        event_type: "conversion_allocated",
        timestamp: "2026-12-22T00:00:04Z",
        payload: { conserved: true, flows: 1, endpoints: 1 },
      },
    ],
  };
}

export function buildOfflineDemoScan(): ScanResponse {
  return {
    report: {
      version: "scan-report/1",
      notice: "Defensive static analysis only. Findings guide remediation and incident triage; no exploit payloads are generated.",
      chain_id: 1,
      target: "SampleVault.sol",
      min_severity: "low",
      files_scanned: [{ path: "SampleVault.sol", sha256: "e".repeat(64), language: "solidity", label: "SampleVault" }],
      findings: [
        {
          rule_id: "SOL-001",
          title: "Permissionless state-changing function `setFee` lacks access control",
          severity: "high",
          confidence: "medium",
          category: "access-control",
          file: "SampleVault.sol",
          line: 8,
          snippet: "function setFee(uint256 v) external onlyValid(v) {",
          evidence_sha256: "f".repeat(64),
          remediation: "Restrict state-mutating external/public functions with explicit access control (`onlyOwner` or `AccessControl`).",
        },
      ],
      summary: {
        files_scanned: 1,
        total_findings: 1,
        by_severity: { low: 0, medium: 0, high: 1, critical: 0 },
      },
      report_sha256: "a".repeat(64),
    },
    watchlist: {
      version: "watchlist-target/1",
      notice: "Defensive static analysis only.",
      chain_id: 1,
      source_report_sha256: "a".repeat(64),
      entries: [
        {
          chain_id: 1,
          address: "0x2222222222222222222222222222222222222222",
          source_sha256: "e".repeat(64),
          finding_ids: ["SOL-001"],
          max_severity: "high",
          file: "SampleVault.sol",
          label: "SampleVault",
        },
      ],
      watchlist_sha256: "b".repeat(64),
    },
  };
}
