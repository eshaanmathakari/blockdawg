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
    conservation_check?: Record<string, unknown>;
    [key: string]: unknown;
  };
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
};
export type Job = {
  job_id: string;
  status: string;
  progress?: Record<string, unknown>;
  dag?: Dag;
  annotations?: Array<Record<string, unknown>>;
  error?: string;
};
