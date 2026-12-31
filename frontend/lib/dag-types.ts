export type DagNode = {
  node_id: string;
  entity_id: string;
  chain_id: number;
  address: string;
  layer: number;
  hop_min: number;
  hop_max: number;
  label: string;
  entity_class: string;
  label_source?: string;
  label_tier?: string;
  expandable: boolean;
  expanded?: boolean;
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
};
export type DagEdge = {
  edge_id: string;
  source_node_id: string;
  target_node_id: string;
  chain_id: number;
  tx_hash: string;
  log_index: number;
  timestamp_utc: string;
  leg_type: string;
  metadata?: Conversion;
  asset?: string;
  asset_symbol: string;
  decimals: number;
  raw_amount: string;
  fifo_allocated_raw: string;
  haircut_allocated_raw: string;
  accounting_delta_raw: string;
  bridge_protocol?: string;
  bridge_correlation_id?: string;
  pattern_tags: string[];
  [key: string]: unknown;
};
export type Dag = {
  dag_id: string;
  content_sha256: string;
  mode: string;
  provenance_class: string;
  seeds: unknown[];
  nodes: DagNode[];
  edges: DagEdge[];
  patterns: Array<{
    pattern_type: string;
    node_ids: string[];
    edge_ids: string[];
  }>;
  summary: {
    totals: unknown[];
    cex_targets: string[];
    coverage_gaps: unknown[];
    unresolved_bridges?: BridgeGap[];
    conservation_check?: Record<string, unknown>;
    [key: string]: unknown;
  };
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
};
export type Job = {
  job_id: string;
  request?: { mode: string; tape_id?: string; max_budget?: number };
  status: string;
  progress?: Record<string, unknown>;
  dag?: Dag;
  annotations?: Array<Record<string, unknown>>;
  error?: string;
};

export type Conversion = {
  protocol: string;
  pool_address: string;
  token_in: string;
  token_out: string;
  amount_in_raw: string;
  amount_out_raw: string;
  exact_ratio_num: string;
  exact_ratio_den: string;
  fifo_out_allocated_raw: string;
  haircut_out_allocated_raw: string;
  asset_out_symbol: string;
  decimals_out: number;
};
export type BridgeGap = {
  chain_id: number;
  detail?: string;
  bridge_protocol?: string;
  destination_chain?: string;
  destination_asset?: string;
  target_address?: string;
  memo?: { text?: string };
  tx_hash?: string;
};
export type FieldCase = {
  id: string;
  title: string;
  tape_sha256: string;
  dag_sha256: string;
  packet_sha256: string;
  fifo_conserved: boolean;
  haircut_conserved: boolean;
  reproducible: boolean;
  transactions?: Array<{ chain_id: number; tx_hash: string }>;
};
export type Scorecard = {
  content_sha256: string;
  historical_verified_tapes: FieldCase[];
  synthetic_scenarios: FieldCase[];
  historical_verified_tapes_sha256: string;
  synthetic_scenarios_sha256: string;
};
export type Provider = {
  chain_id: number;
  provider: string;
  kind: "indexer" | "rpc";
  mode: "keyless" | "keyed";
  state: "open" | "closed" | "half_open";
  requests: number;
  errors: number;
  backoff_ms: number;
};
