/**
 * Typed API client and pure domain helpers for BlockDawg Observatory (v2).
 * Compatible with Node 22 `--experimental-strip-types` (no TS enums, no
 * constructor parameter properties).
 */

export type IncidentStatus =
  | "monitoring"
  | "investigating"
  | "confirmed"
  | "mitigated"
  | "resolved"
  | "disputed"
  | "false_positive";

export type CoverageStatus = "complete" | "partial" | "unavailable";

export type FactType =
  | "on_chain_fact"
  | "static_observation"
  | "external_claim"
  | "analyst_inference";

export type ProvenanceType =
  | "synthetic_fixture"
  | "historical_reconstruction"
  | "historical_verified"
  | "user_submitted_unverified"
  | "live_observed"
  | "independently_confirmed"
  // Legacy display compatibility
  | "historical_documented"
  | "synthetic_scenario"
  | "live_watchdog"
  | "static_scan"
  | "trace_intake"
  | "analyst_submitted";

export const OPERATIONAL_PROVENANCES: readonly string[] = [
  "live_observed",
  "independently_confirmed",
];

export const DEMONSTRATION_PROVENANCES: readonly string[] = [
  "synthetic_fixture",
  "historical_reconstruction",
  "historical_verified",
  "user_submitted_unverified",
];

export type DefensePriority = "P0_IMMEDIATE" | "P1_URGENT" | "P2_FOLLOWUP";
export type DefenseCategory =
  | "containment"
  | "verification"
  | "forensics"
  | "communication";

export type GraphNodeType =
  | "incident"
  | "protocol"
  | "contract"
  | "address"
  | "transaction"
  | "attack_vector"
  | "disclosure"
  | "accounting_report"
  | "recovery_event"
  | "defensive_action";

export interface ObservatoryClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

export interface CoverageGap {
  block?: number;
  block_number?: number;
  reason?: string;
  message?: string;
  source?: string;
  [key: string]: unknown;
}

export interface CoverageSummary {
  status: CoverageStatus;
  blocks_attempted: number;
  blocks_observed: number;
  blocks_failed: number;
  gaps: CoverageGap[];
}

export interface NativeAmount {
  asset?: string;
  symbol?: string;
  raw_amount: string;
  decimals?: number;
  formatted_amount?: string;
  [key: string]: unknown;
}

export interface FinancialImpact {
  confirmed_loss_usd_exact: string;
  uncertain_exposure_usd_exact: string;
  recovered_usd_exact: string;
  net_loss_usd_exact: string;
  native_amounts: NativeAmount[];
  accounting_conventions: Record<string, unknown>;
  uncertainty_notes: string[];
}

export interface VectorDefinition {
  vector_id: string;
  label?: string;
  name?: string;
  description: string;
  severity_baseline?: string;
  severity_default?: string;
  indicators?: string[];
  aliases?: string[];
}

export interface VectorAssessment {
  vector_id: string;
  label: string;
  severity_baseline: string;
  confidence: number;
  primary: boolean;
  supporting_signals: string[];
  uncertainty_reasons: string[];
}

export interface EvidenceItem {
  evidence_id: string;
  kind: string;
  fact_type: FactType;
  source: string;
  observed_at: string;
  summary: string;
  data: Record<string, unknown>;
  sha256: string;
}

export interface AttributionRecord {
  entity: string;
  status: "confirmed" | "disputed" | "unknown";
  sources: string[];
  notes: string;
}

export interface DefensibleAction {
  action_id: string;
  priority: DefensePriority;
  category: DefenseCategory;
  title: string;
  rationale: string;
  preconditions: string[];
  verification_check: string;
  rollback_safety: string;
  applicable_vectors: string[];
  evidence_basis: string[];
}

export interface DefensePlan {
  version: string;
  notice: string;
  posture: string;
  summary: string;
  counts_by_category: Record<string, number>;
  counts_by_priority: Record<string, number>;
  actions: DefensibleAction[];
}

export interface RevisionEntry {
  revision_id: string;
  timestamp: string;
  actor: string;
  reason: string;
  changes: Record<string, unknown>;
  evidence_refs: string[];
  record_sha256: string;
}

export interface IncidentRecord {
  schema_version: string;
  incident_id: string;
  title: string;
  protocol: string;
  chain: string;
  status: IncidentStatus;
  first_observed_at: string;
  first_observed_ts: number;
  first_observed_block: number | null;
  provenance: ProvenanceType | string;
  coverage: CoverageSummary;
  attack_vectors: VectorAssessment[];
  financial_impact: FinancialImpact;
  evidence: EvidenceItem[];
  attributions: AttributionRecord[];
  defensive_plan: DefensePlan;
  revisions: RevisionEntry[];
  record_sha256: string;
  metadata: Record<string, unknown>;
}

export interface ObservatoryHealth {
  status: string;
  service: string;
  version: string;
  incident_count: number;
  operational_incidents?: number;
  demonstration_incidents?: number;
  synthetic_incidents?: number;
  by_provenance?: Record<string, number>;
  schema_version?: number;
  coverage_summary: Record<string, unknown>;
  db_path: string;
  modules: Record<string, unknown>;
}

export interface TaxonomyResponse {
  version: string;
  vectors: VectorDefinition[];
}

export interface IncidentFilters {
  status?: string;
  chain?: string;
  vector?: string;
  provenance?: string;
  q?: string;
}

export interface IncidentListResponse {
  count: number;
  incidents: IncidentRecord[];
}

export interface IncidentDetailResponse {
  incident: IncidentRecord;
  pin_valid: boolean;
}

export interface GraphNode {
  node_id: string;
  node_type: GraphNodeType;
  label: string;
  created_at: number;
  created_at_iso: string;
  provenance: string;
  attributes: Record<string, unknown>;
}

export interface GraphEdge {
  edge_id: string;
  source: string;
  target: string;
  edge_type: string;
  valid_from: number;
  valid_to: number | null;
  observed_at: number;
  observed_at_iso: string;
  confidence: number;
  provenance: string;
  revision_id: string;
  supersedes: string | null;
  attributes: Record<string, unknown>;
}

export interface GraphSnapshot {
  version?: string;
  as_of_ts: number;
  as_of_iso?: string;
  node_count: number;
  edge_count: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
  snapshot_sha256?: string;
}

export interface RevisionMilestone {
  revision_id: string;
  timestamp: string | number;
  timestamp_iso?: string;
  timestamp_ts?: number;
  ts?: number;
  status?: string;
  label?: string;
  reason?: string;
  actor?: string;
  [key: string]: unknown;
}

export interface SimilarityMatch {
  incident_id: string;
  title: string;
  protocol: string;
  chain: string;
  first_observed_ts: number;
  first_observed_at: string;
  similarity: number;
  shared_vectors: string[];
  shared_signals: string[];
  as_of_ts: number;
}

export interface IncidentGraphResponse {
  incident_id: string;
  as_of_ts: number;
  timeline_timestamps: number[];
  revision_milestones: RevisionMilestone[];
  snapshot: GraphSnapshot;
  similar_incidents: SimilarityMatch[];
}

export interface VerifiedFact {
  fact_id: string;
  statement: string;
  fact_type: "on_chain_fact" | "static_observation" | string;
  evidence_ids: string[];
  source: string;
  observed_at: string;
}

export interface InferenceItem {
  inference_id: string;
  statement: string;
  confidence: number;
  supporting_fact_ids: string[];
  uncertainty_reasons: string[];
}

export interface ClaimConflict {
  conflict_id: string;
  field: string;
  claim_evidence_id: string;
  claim_source: string;
  claimed_value: string;
  authoritative_value: string;
  discrepancy: string;
  explanation: string;
}

export interface UnsupportedClaim {
  evidence_id: string;
  source: string;
  summary: string;
  reason: string;
}

export interface ExplicitUnknown {
  unknown_id: string;
  category: string;
  description: string;
  impact: string;
}

export interface AccountingReconciliation {
  confirmed_loss_usd_exact: string;
  recovered_usd_exact: string;
  net_loss_usd_exact: string;
  uncertain_exposure_usd_exact: string;
  conservation_ok: boolean | null;
  discrepancies: Array<Record<string, unknown>>;
  status: "reconciled" | "discrepancy_detected" | "incomplete" | string;
}

export interface CalibrationSummary {
  total_evidence_items: number;
  primary_fact_count: number;
  external_claim_count: number;
  conflict_count: number;
  unsupported_claim_count: number;
  explicit_unknown_count: number;
  citation_coverage_pct: string;
  abstention_triggered: boolean;
  plugin_id: string | null;
}

export interface InvestigationBrief {
  version: string;
  incident_id: string;
  incident_record_sha256: string;
  generated_at: string;
  verified_facts: VerifiedFact[];
  inferences: InferenceItem[];
  conflicting_claims: ClaimConflict[];
  unsupported_claims: UnsupportedClaim[];
  explicit_unknowns: ExplicitUnknown[];
  accounting_reconciliation: AccountingReconciliation;
  calibration_summary: CalibrationSummary;
  plugin_annotations: Record<string, unknown>;
  brief_sha256: string;
}

export interface SubmitClaimRequest {
  summary: string;
  source: string;
  fact_type: FactType;
  claimed_loss_usd_exact?: string;
  claimed_recovered_usd_exact?: string;
  claimed_status?: string;
  claimed_attribution?: string;
  evidence_refs?: string[];
  actor?: string;
}

export interface SubmitClaimResponse {
  incident: IncidentRecord;
  pin_valid: boolean;
  brief: InvestigationBrief;
  revision_added: RevisionEntry | string;
}

export interface SubmitEvidenceRequest {
  kind: string;
  fact_type: FactType;
  source: string;
  summary: string;
  data?: Record<string, unknown>;
  actor?: string;
  new_status?: IncidentStatus;
}

export interface SubmitEvidenceResponse {
  incident: IncidentRecord;
  pin_valid: boolean;
  brief: InvestigationBrief;
}

export interface AnalyzeDeploymentRequest {
  chain: string;
  chain_id: number;
  block_number?: number;
  block_timestamp?: number;
  tx_hash?: string;
  deployer?: string;
  contract_address?: string;
  creation_bytecode: string;
  deployed_bytecode?: string;
  deployer_nonce?: number;
  deployer_balance_wei?: string;
  is_factory_clone?: boolean;
  factory_address?: string;
  protocol_name?: string;
  preset_id?: string;
  promote_to_incident?: boolean;
}

export interface AnalyzeDeploymentResponse {
  features: Record<string, unknown>;
  triage: Record<string, unknown>;
  contextual_verification: Record<string, unknown>;
  attack_vectors: VectorAssessment[];
  defense_plan: DefensePlan;
  similar_incidents: SimilarityMatch[];
  coverage: CoverageSummary;
  incident_id?: string | null;
  deduplicated?: boolean;
  observation_id?: string | null;
  event_fingerprint?: string | null;
}

export interface AnalyzeSourceRequest {
  source: string;
  filename?: string;
  chain_id?: number;
  min_severity?: string;
  protocol_name?: string;
  preset_id?: string;
  promote_to_incident?: boolean;
}

export interface AnalyzeSourceResponse {
  scan_report: Record<string, unknown>;
  attack_vectors: VectorAssessment[];
  defense_plan: DefensePlan;
  similar_incidents: SimilarityMatch[];
  incident_id?: string | null;
  deduplicated?: boolean;
  observation_id?: string | null;
  event_fingerprint?: string | null;
}

export interface TxBundleTransfer {
  tx_hash: string;
  block_number: number;
  timestamp?: number;
  from_address: string;
  to_address: string;
  amount_raw: string;
  asset?: string;
  tx_index?: number;
  location?: string;
  gas_fee_wei?: string;
  [key: string]: unknown;
}

export interface AnalyzeTxBundleRequest {
  incident_title?: string;
  protocol?: string;
  chain?: string;
  chain_id?: number;
  seed_tx_hash?: string;
  seed_address: string;
  seed_amount_raw: string;
  asset_symbol?: string;
  decimals?: number;
  transfers: TxBundleTransfer[];
  terminal_labels?: Record<string, Record<string, unknown>>;
  unserved_accounts?: Record<string, string>;
  missing_blocks?: number[];
  max_hops?: number;
  min_transfer_raw?: string;
  preset_id?: string;
  promote_to_incident?: boolean;
}

export interface AnalyzeTxBundleResponse {
  accounting: Record<string, unknown>;
  coverage: CoverageSummary;
  defense_plan: DefensePlan;
  report_sha256: string;
  incident_id?: string | null;
  deduplicated?: boolean;
  observation_id?: string | null;
  event_fingerprint?: string | null;
}

export interface CoverageBucketSummary {
  total: number;
  complete_count: number;
  partial_count: number;
  unavailable_count: number;
  open_gap_count: number;
}

export interface CoverageAuditResponse {
  total_incidents: number;
  operational_incidents?: number;
  demonstration_incidents?: number;
  synthetic_incidents?: number;
  by_provenance?: Record<string, number>;
  complete_count: number;
  partial_count: number;
  unavailable_count: number;
  operational_coverage?: CoverageBucketSummary;
  demonstration_coverage?: CoverageBucketSummary;
  open_gaps: Array<Record<string, unknown>>;
  fault_injection_verified: boolean;
}

export interface SeedDemoResponse {
  seeded: number;
  provenance_counts?: Record<string, unknown>;
  notice?: string;
}

export interface BenchmarksResponse {
  watchdog: Record<string, unknown>;
  scanner: Record<string, unknown>;
  coverage_fault_injection: Record<string, unknown>;
  investigator: Record<string, unknown>;
  generated_at: string;
  honest_limitations: string[];
}

export interface ObservatoryPresetItem {
  id?: string;
  preset_id?: string;
  label?: string;
  name?: string;
  title?: string;
  description?: string;
  payload?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface PresetsResponse {
  deployments: ObservatoryPresetItem[];
  sources: ObservatoryPresetItem[];
  tx_bundles: ObservatoryPresetItem[];
}

export interface TimeMachineEvidenceItem extends EvidenceItem {
  event_time: number | null;
  observation_time: number | null;
  publication_time: number | null;
}

export interface TimeMachineProgression {
  available_count: number;
  primary_onchain_count: number;
  disclosure_count: number;
  claims_count: number;
  coverage_status: CoverageStatus | string;
}

export interface TimeMachineFinancialReconciliation {
  confirmed_loss_usd_exact: string;
  uncertain_exposure_usd_exact: string;
  recovered_usd_exact: string;
  net_loss_usd_exact: string;
  conservation_ok: boolean | null;
  reconciliation_status: string;
  visible_claims: number;
}

export interface TimeMachineClaimItem {
  evidence_id: string;
  source: string;
  summary: string;
  publication_time: number | null;
  observation_time: number | null;
  claimed_loss_usd_exact?: string | null;
  claimed_recovered_usd_exact?: string | null;
  claimed_status?: string | null;
  evidence_refs: string[];
}

export interface TimeMachineRecoveryUpdate {
  evidence_id: string;
  source: string;
  observed_at: string;
  summary: string;
  recovered_usd_exact?: string | null;
}

export interface TimeMachineSnapshot {
  schema_version: string;
  incident_id: string;
  protocol: string;
  chain: string;
  provenance: string;
  cutoff_ts: number;
  cutoff_iso: string;
  status: string;
  available_evidence: TimeMachineEvidenceItem[];
  evidence_availability_progression: TimeMachineProgression;
  financial_reconciliation: TimeMachineFinancialReconciliation;
  claim_history: TimeMachineClaimItem[];
  source_conflicts: ClaimConflict[];
  recovery_updates: TimeMachineRecoveryUpdate[];
  knowledge_graph: GraphSnapshot;
  similar_incidents: SimilarityMatch[];
  investigation_brief: InvestigationBrief;
  revisions: RevisionMilestone[];
  snapshot_sha256: string;
}

export interface TimeMachineSnapshotsResponse {
  incident_id: string;
  count: number;
  snapshots: TimeMachineSnapshot[];
}

export interface TimeMachineDiff {
  schema_version: string;
  incident_id: string;
  from_cutoff_ts: number;
  to_cutoff_ts: number;
  from_sha256: string;
  to_sha256: string;
  status_transition: { from?: string; to?: string; changed?: boolean; [key: string]: unknown };
  evidence_added_ids: string[];
  financial_changes: Record<string, { from?: string; to?: string; delta?: string; [key: string]: string | undefined }>;
  new_conflicts: ClaimConflict[];
  resolved_conflicts: ClaimConflict[];
  recovery_changes: Array<Record<string, unknown>>;
  graph_nodes_added: string[];
  graph_edges_added: string[];
  claims_changed: Array<Record<string, unknown>>;
  diff_sha256: string;
}

export interface TimeMachineCompareResponse {
  from_snapshot: TimeMachineSnapshot;
  to_snapshot: TimeMachineSnapshot;
  diff: TimeMachineDiff;
}

export interface CorpusIncidentSummary {
  incident_id: string;
  title: string;
  protocol: string;
  chain: string;
  provenance: string;
  tier?: string;
  protocol_family?: string;
  attack_vectors?: unknown[];
  content_sha256?: string;
  [key: string]: unknown;
}

export interface CorpusIncidentsFilters {
  tier?: string;
  chain?: string;
  vector?: string;
  protocol_family?: string;
  provenance?: string;
  q?: string;
  limit?: number;
}

export interface CorpusIncidentsResponse {
  count: number;
  total_corpus_incidents?: number;
  total_matched?: number;
  synthetic_incidents?: number;
  incidents: CorpusIncidentSummary[];
}

// ---------------------------------------------------------------------------
// Phase 6: Observation, Envelopes, Evidence Bundles, Arena, Investigators, Admin
// ---------------------------------------------------------------------------

export interface ObservationStatusResponse {
  schema_version: string;
  chain_filter?: string | null;
  checkpoints: Record<string, unknown> | Array<Record<string, unknown>>;
  run_count: number;
  recoveries: number;
  blocks_attempted: number;
  blocks_observed: number;
  blocks_unavailable: number;
  blocks_skipped: number;
  deployments_observed: number;
  alerts_emitted: number;
  duplicates_skipped: number;
  reorgs_detected: number;
  reorg_superseded_envelopes: number;
  provider_errors: number;
  availability: number | null;
  blocks_per_sec: number | null;
  p50_latency_ms: number | null;
  p95_latency_ms: number | null;
  storage_bytes: number;
  stored_observations: number;
  stored_alerts: number;
  stored_evidence_envelopes: number;
  observation_coverage: Record<string, unknown>;
  incident_coverage: Record<string, unknown>;
  provenance_counts: Record<string, unknown>;
}

export interface CorpusManifestResponse {
  manifest: Record<string, unknown>;
  validation: Record<string, unknown>;
  synthetic_incidents: number;
  separation_notice?: string;
}

export interface EvidenceEnvelopeRecord {
  schema_version?: string;
  evidence_id?: string;
  envelope_id?: string;
  source_type: string;
  source_id?: string;
  source_reference?: string;
  chain?: string;
  chain_id?: number;
  incident_id?: string | null;
  verification_status: string;
  event_time?: number | string | null;
  observation_time?: number | string | null;
  publication_time?: number | string | null;
  content_sha256: string;
  parent_revision?: string | null;
  supersedes?: string | null;
  integrity_valid?: boolean;
  payload?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface EnvelopesListResponse {
  count: number;
  total_envelopes?: number;
  envelopes: EvidenceEnvelopeRecord[];
}

export interface EvidenceBundleResponse {
  schema_version?: string;
  incident?: IncidentRecord;
  revisions?: RevisionEntry[];
  evidence?: EvidenceItem[];
  observations?: Array<Record<string, unknown>>;
  envelopes?: EvidenceEnvelopeRecord[];
  review_state?: Record<string, unknown>;
  bundle_sha256: string;
  [key: string]: unknown;
}

export interface VerifyEvidenceResponse {
  valid: boolean;
  kind?: string;
  checked_pins?: Record<string, unknown> | Array<unknown>;
  errors?: string[];
  [key: string]: unknown;
}

export interface ArenaManifestResponse {
  manifest: {
    schema_version?: string;
    manifest_sha256?: string;
    sealed_partition_lock_sha256?: string;
    contamination_limitations?: string[];
    partitions?: Record<string, Record<string, unknown>>;
    [key: string]: unknown;
  };
  verification: {
    ok?: boolean;
    disjoint_ok?: boolean;
    reproducibility_ok?: boolean;
    errors?: string[];
    [key: string]: unknown;
  };
}

export interface ArenaMetricValue {
  value: number | null;
  numerator?: number;
  denominator?: number;
  ci_95?: [number, number] | null;
  excluded_count?: number;
  note?: string;
  [key: string]: unknown;
}

export interface ArenaScorecardResponse {
  schema_version: string;
  partition: string;
  investigator_name: string;
  investigator_version: string;
  manifest_sha256: string;
  partition_sha256: string;
  scorecard_sha256: string;
  cases_evaluated: number;
  cases_excluded: number;
  contamination_note?: string;
  metrics: Record<string, unknown>;
  case_summaries?: Array<Record<string, unknown>>;
}

export interface InvestigatorDescriptor {
  name: string;
  version: string;
  description: string;
  uses_llm: boolean;
  uses_graph: boolean;
  uses_accounting_guard: boolean;
  available: boolean;
}

export interface InvestigatorsListResponse {
  count: number;
  investigators: InvestigatorDescriptor[];
  adapters: Record<string, unknown>;
  paid_api_required: boolean;
}

export interface InvestigatorRunRequest {
  incident_id: string;
  investigator?: string;
  cutoff_ts?: number;
}

export interface InvestigatorRunResponse {
  schema_version: string;
  incident_id: string;
  investigator_name: string;
  investigator_version: string;
  cutoff_ts: number;
  verified_facts: Array<Record<string, unknown>>;
  inferences: Array<Record<string, unknown>>;
  disputed_claims: Array<Record<string, unknown>>;
  unknowns: Array<Record<string, unknown>>;
  contradictions: Array<Record<string, unknown>>;
  attributions: Array<Record<string, unknown>>;
  rejected_claims: Array<Record<string, unknown>>;
  citation_validation_report: Record<string, unknown>;
  financial_summary: Record<string, unknown>;
  backend_info: Record<string, unknown>;
  runtime_ms: number;
  estimated_tokens: number;
  usd_cost_exact: string;
  result_sha256: string;
}

export interface AblationSummaryRow {
  investigator: string;
  version: string;
  backend_mode: string;
  local_model_available: boolean;
  paid_api_used: boolean;
  metrics: Record<string, number>;
  deltas_vs_baseline: Record<string, number>;
}

export interface InvestigatorAblationResponse {
  schema_version: string;
  baseline: string;
  case_count: number;
  group_counts: Record<string, number>;
  summaries: AblationSummaryRow[];
  negative_or_neutral_findings: string[];
  report_sha256: string;
}

export type ReviewDecision =
  | "approve_public"
  | "keep_private"
  | "mark_false_positive"
  | "dispute";

export interface AdminStatusResponse {
  admin_configured: boolean;
  authenticated: boolean;
  public_access_mode: string;
}

export interface ReviewQueueItem {
  incident_id: string;
  title?: string;
  protocol?: string;
  chain?: string;
  provenance?: string;
  status?: string;
  first_observed_at?: string;
  evidence_count?: number;
  record_sha256?: string;
  visibility?: string;
  review_status?: string;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
  rationale?: string | null;
  updated_at?: string;
  review_state?: {
    visibility: string;
    review_status: string;
    reviewed_by?: string | null;
    reviewed_at?: string | null;
    rationale?: string | null;
    updated_at?: string;
  };
  [key: string]: unknown;
}

export interface ReviewAuditEntry {
  audit_id: string;
  incident_id: string;
  decision: string;
  prior_visibility: string;
  new_visibility: string;
  reviewer: string;
  rationale: string;
  created_at: string;
  audit_sha256: string;
}

export interface AdminReviewQueueResponse {
  count: number;
  items: ReviewQueueItem[];
  audit_log?: ReviewAuditEntry[];
}

export interface AdminReviewDecisionRequest {
  decision: ReviewDecision;
  reviewer: string;
  rationale: string;
}

export interface AdminReviewDecisionResponse {
  review_state: ReviewQueueItem;
  audit_entry: ReviewAuditEntry;
}

export interface AdminAuditLogResponse {
  count: number;
  entries?: ReviewAuditEntry[];
  audit_log?: ReviewAuditEntry[];
  items?: ReviewAuditEntry[];
}

export class ObservatoryApiError extends Error {
  status: number | null;
  detail: string;
  offline: boolean;

  constructor(message: string, status: number | null, detail: string, offline = false) {
    super(message);
    this.name = "ObservatoryApiError";
    this.status = status;
    this.detail = detail;
    this.offline = offline;
  }
}

export function getObservatoryBaseUrl(override?: string): string {
  if (override && override.trim()) {
    return override.trim().replace(/\/+$/, "");
  }
  const envUrl =
    typeof process !== "undefined" && process.env ? process.env.NEXT_PUBLIC_API_URL : undefined;
  return (envUrl || "http://127.0.0.1:8000").replace(/\/+$/, "");
}

function getFetch(opts?: ObservatoryClientOptions): typeof fetch {
  if (opts?.fetchImpl) return opts.fetchImpl;
  if (typeof globalThis.fetch === "function") return globalThis.fetch;
  throw new ObservatoryApiError(
    "Fetch API is unavailable in this environment",
    null,
    "no fetch",
    true,
  );
}

async function requestJson<T>(
  path: string,
  init: RequestInit,
  opts?: ObservatoryClientOptions,
): Promise<T> {
  const baseUrl = getObservatoryBaseUrl(opts?.baseUrl);
  const fetchFn = getFetch(opts);
  let res: Response;
  try {
    res = await fetchFn(`${baseUrl}${path}`, {
      ...init,
      signal: opts?.signal,
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(init.headers || {}),
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ObservatoryApiError(
      `Cannot reach Observatory API at ${baseUrl}: ${msg}`,
      null,
      msg,
      true,
    );
  }

  const text = await res.text();
  if (!res.ok) {
    let detail = text || res.statusText;
    try {
      const parsed = JSON.parse(text) as { detail?: unknown; error?: unknown };
      if (typeof parsed.detail === "string") {
        detail = parsed.detail;
      } else if (typeof parsed.error === "string") {
        detail = parsed.error;
      } else if (parsed.detail !== undefined) {
        detail = JSON.stringify(parsed.detail);
      }
    } catch {
      // Preserve raw error text
    }
    throw new ObservatoryApiError(
      `Observatory request failed (${res.status}): ${detail}`,
      res.status,
      detail,
      false,
    );
  }

  if (!text.trim()) {
    return {} as T;
  }
  return JSON.parse(text) as T;
}

const API_PREFIX = "/api/v2/observatory";

export function fetchHealth(opts?: ObservatoryClientOptions): Promise<ObservatoryHealth> {
  return requestJson<ObservatoryHealth>(`${API_PREFIX}/health`, { method: "GET" }, opts);
}

export function fetchTaxonomy(opts?: ObservatoryClientOptions): Promise<TaxonomyResponse> {
  return requestJson<TaxonomyResponse>(`${API_PREFIX}/taxonomy`, { method: "GET" }, opts);
}

export function buildIncidentQueryString(filters?: IncidentFilters): string {
  if (!filters) return "";
  const params = new URLSearchParams();
  if (filters.status && filters.status.trim()) params.set("status", filters.status.trim());
  if (filters.chain && filters.chain.trim()) params.set("chain", filters.chain.trim());
  if (filters.vector && filters.vector.trim()) params.set("vector", filters.vector.trim());
  if (filters.provenance && filters.provenance.trim()) {
    params.set("provenance", filters.provenance.trim());
  }
  if (filters.q && filters.q.trim()) params.set("q", filters.q.trim());
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

export function fetchIncidents(
  filters?: IncidentFilters,
  opts?: ObservatoryClientOptions,
): Promise<IncidentListResponse> {
  const qs = buildIncidentQueryString(filters);
  return requestJson<IncidentListResponse>(`${API_PREFIX}/incidents${qs}`, { method: "GET" }, opts);
}

export function seedDemoCorpus(opts?: ObservatoryClientOptions): Promise<SeedDemoResponse> {
  return requestJson<SeedDemoResponse>(`${API_PREFIX}/demo/seed`, { method: "POST" }, opts);
}

export function fetchIncidentDetail(
  incidentId: string,
  asOfOrOpts?: number | null | ObservatoryClientOptions,
  maybeOpts?: ObservatoryClientOptions,
): Promise<IncidentDetailResponse> {
  const isOpts = typeof asOfOrOpts === "object" && asOfOrOpts !== null;
  const asOfTs = isOpts ? null : asOfOrOpts;
  const opts = isOpts ? asOfOrOpts : maybeOpts;
  const suffix =
    typeof asOfTs === "number" && Number.isFinite(asOfTs)
      ? `?as_of=${encodeURIComponent(String(Math.floor(asOfTs)))}`
      : "";
  return requestJson<IncidentDetailResponse>(
    `${API_PREFIX}/incidents/${encodeURIComponent(incidentId)}${suffix}`,
    { method: "GET" },
    opts,
  );
}

export function fetchIncidentGraph(
  incidentId: string,
  asOfTs?: number | null,
  opts?: ObservatoryClientOptions,
): Promise<IncidentGraphResponse> {
  const suffix =
    typeof asOfTs === "number" && Number.isFinite(asOfTs)
      ? `?as_of=${encodeURIComponent(String(Math.floor(asOfTs)))}`
      : "";
  return requestJson<IncidentGraphResponse>(
    `${API_PREFIX}/incidents/${encodeURIComponent(incidentId)}/graph${suffix}`,
    { method: "GET" },
    opts,
  );
}

export function fetchIncidentInvestigation(
  incidentId: string,
  asOfOrOpts?: number | null | ObservatoryClientOptions,
  maybeOpts?: ObservatoryClientOptions,
): Promise<InvestigationBrief> {
  const isOpts = typeof asOfOrOpts === "object" && asOfOrOpts !== null;
  const asOfTs = isOpts ? null : asOfOrOpts;
  const opts = isOpts ? asOfOrOpts : maybeOpts;
  const suffix =
    typeof asOfTs === "number" && Number.isFinite(asOfTs)
      ? `?as_of=${encodeURIComponent(String(Math.floor(asOfTs)))}`
      : "";
  return requestJson<InvestigationBrief>(
    `${API_PREFIX}/incidents/${encodeURIComponent(incidentId)}/investigation${suffix}`,
    { method: "GET" },
    opts,
  );
}

export function submitIncidentClaim(
  incidentId: string,
  payload: SubmitClaimRequest,
  opts?: ObservatoryClientOptions,
): Promise<SubmitClaimResponse> {
  return requestJson<SubmitClaimResponse>(
    `${API_PREFIX}/incidents/${encodeURIComponent(incidentId)}/claims`,
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function submitIncidentEvidence(
  incidentId: string,
  payload: SubmitEvidenceRequest,
  opts?: ObservatoryClientOptions,
): Promise<SubmitEvidenceResponse> {
  return requestJson<SubmitEvidenceResponse>(
    `${API_PREFIX}/incidents/${encodeURIComponent(incidentId)}/evidence`,
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function analyzeDeployment(
  payload: AnalyzeDeploymentRequest,
  opts?: ObservatoryClientOptions,
): Promise<AnalyzeDeploymentResponse> {
  return requestJson<AnalyzeDeploymentResponse>(
    `${API_PREFIX}/analyze/deployment`,
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function analyzeSource(
  payload: AnalyzeSourceRequest,
  opts?: ObservatoryClientOptions,
): Promise<AnalyzeSourceResponse> {
  return requestJson<AnalyzeSourceResponse>(
    `${API_PREFIX}/analyze/source`,
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function analyzeTxBundle(
  payload: AnalyzeTxBundleRequest,
  opts?: ObservatoryClientOptions,
): Promise<AnalyzeTxBundleResponse> {
  return requestJson<AnalyzeTxBundleResponse>(
    `${API_PREFIX}/analyze/tx-bundle`,
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function fetchBenchmarks(
  refresh = false,
  opts?: ObservatoryClientOptions,
): Promise<BenchmarksResponse> {
  const qs = refresh ? "?refresh=true" : "";
  return requestJson<BenchmarksResponse>(`${API_PREFIX}/benchmarks${qs}`, { method: "GET" }, opts);
}

export function fetchCoverageSummary(
  opts?: ObservatoryClientOptions,
): Promise<CoverageAuditResponse> {
  return requestJson<CoverageAuditResponse>(`${API_PREFIX}/coverage`, { method: "GET" }, opts);
}

export function fetchPresets(opts?: ObservatoryClientOptions): Promise<PresetsResponse> {
  return requestJson<PresetsResponse>(`${API_PREFIX}/presets`, { method: "GET" }, opts);
}

export function fetchTimeMachineSnapshots(
  incidentId: string,
  opts?: ObservatoryClientOptions,
): Promise<TimeMachineSnapshotsResponse> {
  return requestJson<TimeMachineSnapshotsResponse>(
    `${API_PREFIX}/time-machine/${encodeURIComponent(incidentId)}/snapshots`,
    { method: "GET" },
    opts,
  );
}

export function fetchTimeMachineReplay(
  incidentId: string,
  cutoffTs: number,
  opts?: ObservatoryClientOptions,
): Promise<TimeMachineSnapshot> {
  return requestJson<TimeMachineSnapshot>(
    `${API_PREFIX}/time-machine/${encodeURIComponent(incidentId)}/replay?cutoff_ts=${encodeURIComponent(String(Math.floor(cutoffTs)))}`,
    { method: "GET" },
    opts,
  );
}

export function fetchTimeMachineCompare(
  incidentId: string,
  fromTs: number,
  toTs: number,
  opts?: ObservatoryClientOptions,
): Promise<TimeMachineCompareResponse> {
  const qs = `from_ts=${encodeURIComponent(String(Math.floor(fromTs)))}&to_ts=${encodeURIComponent(String(Math.floor(toTs)))}`;
  return requestJson<TimeMachineCompareResponse>(
    `${API_PREFIX}/time-machine/${encodeURIComponent(incidentId)}/compare?${qs}`,
    { method: "GET" },
    opts,
  );
}

export function fetchCorpusIncidents(
  filters?: CorpusIncidentsFilters,
  opts?: ObservatoryClientOptions,
): Promise<CorpusIncidentsResponse> {
  const params = new URLSearchParams();
  if (filters?.tier) params.set("tier", filters.tier);
  if (filters?.chain) params.set("chain", filters.chain);
  if (filters?.vector) params.set("vector", filters.vector);
  if (filters?.protocol_family) params.set("protocol_family", filters.protocol_family);
  if (filters?.provenance) params.set("provenance", filters.provenance);
  if (filters?.q) params.set("q", filters.q);
  if (typeof filters?.limit === "number" && Number.isFinite(filters.limit)) {
    params.set("limit", String(Math.floor(filters.limit)));
  }
  const qs = params.toString();
  return requestJson<CorpusIncidentsResponse>(
    `${API_PREFIX}/corpus/incidents${qs ? `?${qs}` : ""}`,
    { method: "GET" },
    opts,
  );
}

export function formatIntervalOffset(deltaSeconds: number): string {
  const s = Math.max(0, Math.floor(deltaSeconds));
  if (s === 0) return "T+0";
  if (s % 86400 === 0) return `T+${s / 86400}d`;
  if (s % 3600 === 0) return `T+${s / 3600}h`;
  if (s % 60 === 0) return `T+${s / 60}m`;
  if (s >= 86400) return `T+${Math.round(s / 86400)}d`;
  if (s >= 3600) return `T+${Math.round(s / 3600)}h`;
  if (s >= 60) return `T+${Math.round(s / 60)}m`;
  return `T+${s}s`;
}

// ---------------------------------------------------------------------------
// Phase 6 API Methods
// ---------------------------------------------------------------------------

export function fetchObservationStatus(
  chain?: string,
  opts?: ObservatoryClientOptions,
): Promise<ObservationStatusResponse> {
  const qs = chain ? `?chain=${encodeURIComponent(chain)}` : "";
  return requestJson<ObservationStatusResponse>(
    `${API_PREFIX}/observation/status${qs}`,
    { method: "GET" },
    opts,
  );
}

export function fetchObservationCoverage(
  opts?: ObservatoryClientOptions,
): Promise<Record<string, unknown>> {
  return requestJson<Record<string, unknown>>(
    `${API_PREFIX}/observation/coverage`,
    { method: "GET" },
    opts,
  );
}

export function fetchCorpusManifest(
  refresh = false,
  opts?: ObservatoryClientOptions,
): Promise<CorpusManifestResponse> {
  const qs = refresh ? "?refresh=true" : "";
  return requestJson<CorpusManifestResponse>(
    `${API_PREFIX}/corpus/manifest${qs}`,
    { method: "GET" },
    opts,
  );
}

export function fetchEnvelopes(
  filters?: { incident_id?: string; source_type?: string; chain?: string; limit?: number },
  opts?: ObservatoryClientOptions,
): Promise<EnvelopesListResponse> {
  const params = new URLSearchParams();
  if (filters?.incident_id) params.set("incident_id", filters.incident_id);
  if (filters?.source_type) params.set("source_type", filters.source_type);
  if (filters?.chain) params.set("chain", filters.chain);
  if (typeof filters?.limit === "number" && Number.isFinite(filters.limit)) {
    params.set("limit", String(Math.floor(filters.limit)));
  }
  const qs = params.toString();
  return requestJson<EnvelopesListResponse>(
    `${API_PREFIX}/envelopes${qs ? `?${qs}` : ""}`,
    { method: "GET" },
    opts,
  );
}

export function fetchEnvelopeDetail(
  envelopeId: string,
  opts?: ObservatoryClientOptions,
): Promise<EvidenceEnvelopeRecord> {
  return requestJson<EvidenceEnvelopeRecord>(
    `${API_PREFIX}/envelopes/${encodeURIComponent(envelopeId)}`,
    { method: "GET" },
    opts,
  );
}

export function fetchIncidentEvidenceBundle(
  incidentId: string,
  opts?: ObservatoryClientOptions,
): Promise<EvidenceBundleResponse> {
  return requestJson<EvidenceBundleResponse>(
    `${API_PREFIX}/incidents/${encodeURIComponent(incidentId)}/evidence-bundle`,
    { method: "GET" },
    opts,
  );
}

export function verifyEvidencePayload(
  payload: Record<string, unknown>,
  opts?: ObservatoryClientOptions,
): Promise<VerifyEvidenceResponse> {
  return requestJson<VerifyEvidenceResponse>(
    `${API_PREFIX}/evidence/verify`,
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function fetchArenaManifest(
  refresh = false,
  opts?: ObservatoryClientOptions,
): Promise<ArenaManifestResponse> {
  const qs = refresh ? "?refresh=true" : "";
  return requestJson<ArenaManifestResponse>(
    `${API_PREFIX}/arena/manifest${qs}`,
    { method: "GET" },
    opts,
  );
}

export function fetchArenaScorecard(
  params: { partition?: string; investigator?: string; refresh?: boolean; acknowledgeSealedEval?: boolean },
  opts?: ObservatoryClientOptions,
): Promise<ArenaScorecardResponse> {
  const sp = new URLSearchParams();
  sp.set("partition", params.partition || "dev");
  sp.set("investigator", params.investigator || "deterministic");
  if (params.refresh) sp.set("refresh", "true");
  if (params.acknowledgeSealedEval) sp.set("acknowledge_sealed_eval", "true");
  return requestJson<ArenaScorecardResponse>(
    `${API_PREFIX}/arena/scorecard?${sp.toString()}`,
    { method: "GET" },
    opts,
  );
}

export function fetchInvestigators(
  opts?: ObservatoryClientOptions,
): Promise<InvestigatorsListResponse> {
  return requestJson<InvestigatorsListResponse>(
    `${API_PREFIX}/investigators`,
    { method: "GET" },
    opts,
  );
}

export function runInvestigator(
  payload: InvestigatorRunRequest,
  opts?: ObservatoryClientOptions,
): Promise<InvestigatorRunResponse> {
  return requestJson<InvestigatorRunResponse>(
    `${API_PREFIX}/investigators/run`,
    { method: "POST", body: JSON.stringify(payload) },
    opts,
  );
}

export function fetchInvestigatorAblation(
  refresh = false,
  opts?: ObservatoryClientOptions,
): Promise<InvestigatorAblationResponse> {
  const qs = refresh ? "?refresh=true" : "";
  return requestJson<InvestigatorAblationResponse>(
    `${API_PREFIX}/investigators/ablation${qs}`,
    { method: "GET" },
    opts,
  );
}

function adminHeaders(token?: string): Record<string, string> {
  const trimmed = (token || "").trim();
  return trimmed ? { "X-BlockDawg-Admin-Token": trimmed } : {};
}

export function fetchAdminStatus(
  adminToken?: string,
  opts?: ObservatoryClientOptions,
): Promise<AdminStatusResponse> {
  return requestJson<AdminStatusResponse>(
    `${API_PREFIX}/admin/status`,
    { method: "GET", headers: adminHeaders(adminToken) },
    opts,
  );
}

export function fetchAdminReviewQueue(
  adminToken: string,
  opts?: ObservatoryClientOptions,
): Promise<AdminReviewQueueResponse> {
  return requestJson<AdminReviewQueueResponse>(
    `${API_PREFIX}/admin/review-queue`,
    { method: "GET", headers: adminHeaders(adminToken) },
    opts,
  );
}

export function submitAdminReviewDecision(
  incidentId: string,
  payload: AdminReviewDecisionRequest,
  adminToken: string,
  opts?: ObservatoryClientOptions,
): Promise<AdminReviewDecisionResponse> {
  return requestJson<AdminReviewDecisionResponse>(
    `${API_PREFIX}/admin/incidents/${encodeURIComponent(incidentId)}/review`,
    {
      method: "POST",
      headers: adminHeaders(adminToken),
      body: JSON.stringify(payload),
    },
    opts,
  );
}

export function fetchAdminAuditLog(
  adminToken: string,
  opts?: ObservatoryClientOptions,
): Promise<AdminAuditLogResponse> {
  return requestJson<AdminAuditLogResponse>(
    `${API_PREFIX}/admin/audit-log`,
    { method: "GET", headers: adminHeaders(adminToken) },
    opts,
  );
}

// ---------------------------------------------------------------------------
// Pure domain & formatting helpers (zero floating-point loss on USD strings)
// ---------------------------------------------------------------------------

/**
 * Formats an exact decimal USD string (e.g. "197420000.50") with thousands
 * separators using pure string manipulation — never binary floats.
 */
export function formatExactUsd(value: string | null | undefined, options?: { hideZeroCents?: boolean }): string {
  if (value === null || value === undefined || value === "") return "$0.00";
  const cleaned = String(value).trim().replace(/,/g, "").replace(/^\$/, "");
  if (!/^-?\d+(?:\.\d+)?$/.test(cleaned)) {
    return String(value);
  }
  const neg = cleaned.startsWith("-");
  const body = neg ? cleaned.slice(1) : cleaned;
  const parts = body.split(".");
  const rawInt = parts[0].replace(/^0+(?=\d)/, "") || "0";
  const withCommas = rawInt.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const rawFrac = parts[1] ?? "";
  let frac = rawFrac;
  if (options?.hideZeroCents && /^0*$/.test(rawFrac)) {
    frac = "";
  } else if (rawFrac.length === 0) {
    frac = "00";
  } else if (rawFrac.length === 1) {
    frac = `${rawFrac}0`;
  }
  return `${neg ? "-" : ""}$${withCommas}${frac ? `.${frac}` : ""}`;
}

export function shortHash(value: string | null | undefined, head = 8, tail = 6): string {
  if (!value) return "—";
  const s = String(value);
  if (s.length <= head + tail + 3) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

export function formatUtcTimestamp(ts: number | string | null | undefined): string {
  if (ts === null || ts === undefined || ts === "") return "—";
  const date = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
  if (Number.isNaN(date.getTime())) return String(ts);
  return date.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

export function formatVectorLabel(vector: Pick<VectorDefinition, "vector_id" | "label" | "name">): string {
  if (vector.label && vector.label.trim()) return vector.label.trim();
  if (vector.name && vector.name.trim()) return vector.name.trim();
  return vector.vector_id
    .split("_")
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}

export function formatVectorSeverity(
  vector: Pick<VectorDefinition, "severity_baseline" | "severity_default">,
): string {
  return (vector.severity_baseline || vector.severity_default || "medium").toLowerCase();
}

export function getCoverageMeta(status: string | undefined): {
  label: string;
  shortLabel: string;
  badgeClass: string;
  dotClass: string;
  description: string;
} {
  const s = (status || "unavailable").toLowerCase();
  if (s === "complete") {
    return {
      label: "Complete Coverage",
      shortLabel: "Complete",
      badgeClass: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
      dotClass: "bg-emerald-400",
      description: "All attempted blocks and trace sources were observed without RPC gaps.",
    };
  }
  if (s === "partial") {
    return {
      label: "Partial Coverage",
      shortLabel: "Partial",
      badgeClass: "bg-amber-500/15 text-amber-300 border-amber-500/35",
      dotClass: "bg-amber-400",
      description: "Some blocks or data sources failed; explicit gaps are logged.",
    };
  }
  return {
    label: "Unavailable",
    shortLabel: "Unavailable",
    badgeClass: "bg-rose-500/15 text-rose-300 border-rose-500/35",
    dotClass: "bg-rose-400",
    description: "Primary data source was unavailable; accounting and claims remain abstained.",
  };
}

export function isOperationalProvenance(provenance: string | undefined): boolean {
  const p = (provenance || "").toLowerCase();
  return OPERATIONAL_PROVENANCES.includes(p);
}

export function isDemonstrationProvenance(provenance: string | undefined): boolean {
  return !isOperationalProvenance(provenance);
}

export function getProvenanceMeta(provenance: string | undefined): {
  label: string;
  groupLabel: "Operational" | "Historical" | "Synthetic" | "Unverified";
  badgeClass: string;
  isOperational: boolean;
  isHistorical: boolean;
  isSynthetic: boolean;
  isUnverified: boolean;
} {
  const p = (provenance || "user_submitted_unverified").toLowerCase();
  if (p === "independently_confirmed") {
    return {
      label: "Independently Confirmed",
      groupLabel: "Operational",
      badgeClass: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
      isOperational: true,
      isHistorical: false,
      isSynthetic: false,
      isUnverified: false,
    };
  }
  if (p === "live_observed") {
    return {
      label: "Live Observed",
      groupLabel: "Operational",
      badgeClass: "bg-teal-500/15 text-teal-300 border-teal-500/40",
      isOperational: true,
      isHistorical: false,
      isSynthetic: false,
      isUnverified: false,
    };
  }
  if (p === "historical_verified") {
    return {
      label: "Historical Verified",
      groupLabel: "Historical",
      badgeClass: "bg-sky-500/15 text-sky-300 border-sky-500/40",
      isOperational: false,
      isHistorical: true,
      isSynthetic: false,
      isUnverified: false,
    };
  }
  if (p === "historical_reconstruction" || p === "historical_documented") {
    return {
      label: "Historical Reconstruction",
      groupLabel: "Historical",
      badgeClass: "bg-cyan-500/15 text-cyan-200 border-cyan-500/35",
      isOperational: false,
      isHistorical: true,
      isSynthetic: false,
      isUnverified: false,
    };
  }
  if (p === "synthetic_fixture" || p === "synthetic_scenario") {
    return {
      label: "Synthetic Fixture",
      groupLabel: "Synthetic",
      badgeClass: "bg-purple-500/15 text-purple-300 border-purple-500/35",
      isOperational: false,
      isHistorical: false,
      isSynthetic: true,
      isUnverified: false,
    };
  }
  if (p === "user_submitted_unverified") {
    return {
      label: "User-Submitted (Unverified)",
      groupLabel: "Unverified",
      badgeClass: "bg-amber-500/15 text-amber-200 border-amber-500/35",
      isOperational: false,
      isHistorical: false,
      isSynthetic: false,
      isUnverified: true,
    };
  }
  if (p === "live_watchdog") {
    return {
      label: "Watchdog Triage (Legacy)",
      groupLabel: "Unverified",
      badgeClass: "bg-cyan-500/15 text-cyan-300 border-cyan-500/35",
      isOperational: false,
      isHistorical: false,
      isSynthetic: false,
      isUnverified: true,
    };
  }
  if (p === "static_scan") {
    return {
      label: "Static Scan (Legacy)",
      groupLabel: "Unverified",
      badgeClass: "bg-indigo-500/15 text-indigo-300 border-indigo-500/35",
      isOperational: false,
      isHistorical: false,
      isSynthetic: false,
      isUnverified: true,
    };
  }
  if (p === "trace_intake") {
    return {
      label: "Trace Intake (Legacy)",
      groupLabel: "Unverified",
      badgeClass: "bg-teal-500/15 text-teal-300 border-teal-500/35",
      isOperational: false,
      isHistorical: false,
      isSynthetic: false,
      isUnverified: true,
    };
  }
  return {
    label: "User-Submitted (Unverified)",
    groupLabel: "Unverified",
    badgeClass: "bg-slate-500/20 text-slate-300 border-slate-500/40",
    isOperational: false,
    isHistorical: false,
    isSynthetic: false,
    isUnverified: true,
  };
}

export function getStatusMeta(status: string | undefined): {
  label: string;
  badgeClass: string;
} {
  const s = (status || "investigating").toLowerCase();
  switch (s) {
    case "confirmed":
      return {
        label: "Confirmed",
        badgeClass: "bg-rose-500/15 text-rose-300 border-rose-500/35",
      };
    case "disputed":
      return {
        label: "Disputed",
        badgeClass: "bg-amber-500/15 text-amber-300 border-amber-500/35",
      };
    case "mitigated":
      return {
        label: "Mitigated",
        badgeClass: "bg-sky-500/15 text-sky-300 border-sky-500/35",
      };
    case "resolved":
      return {
        label: "Resolved",
        badgeClass: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
      };
    case "monitoring":
      return {
        label: "Monitoring",
        badgeClass: "bg-cyan-500/15 text-cyan-300 border-cyan-500/35",
      };
    case "false_positive":
      return {
        label: "False Positive",
        badgeClass: "bg-slate-500/20 text-slate-300 border-slate-500/35",
      };
    default:
      return {
        label: "Investigating",
        badgeClass: "bg-indigo-500/15 text-indigo-300 border-indigo-500/35",
      };
  }
}

const PRIORITY_RANK: Record<string, number> = {
  P0_IMMEDIATE: 0,
  P1_URGENT: 1,
  P2_FOLLOWUP: 2,
};

const CATEGORY_RANK: Record<string, number> = {
  containment: 0,
  verification: 1,
  forensics: 2,
  communication: 3,
};

export function getPriorityRank(priority: string): number {
  return priority in PRIORITY_RANK ? PRIORITY_RANK[priority] : 99;
}

export function sortDefenseActions(actions: DefensibleAction[]): DefensibleAction[] {
  return [...actions].sort((a, b) => {
    const pDiff = getPriorityRank(a.priority) - getPriorityRank(b.priority);
    if (pDiff !== 0) return pDiff;
    const cA = a.category in CATEGORY_RANK ? CATEGORY_RANK[a.category] : 99;
    const cB = b.category in CATEGORY_RANK ? CATEGORY_RANK[b.category] : 99;
    if (cA !== cB) return cA - cB;
    return a.action_id.localeCompare(b.action_id);
  });
}

export function computeTimelineBounds(timestamps: number[]): {
  sorted: number[];
  min: number;
  max: number;
  length: number;
} {
  const unique = Array.from(
    new Set(timestamps.filter((t) => typeof t === "number" && Number.isFinite(t)).map((t) => Math.floor(t))),
  ).sort((a, b) => a - b);
  return {
    sorted: unique,
    min: unique.length > 0 ? unique[0] : 0,
    max: unique.length > 0 ? unique[unique.length - 1] : 0,
    length: unique.length,
  };
}

export function resolveTimelineMilestone(timestamps: number[], index: number): number | null {
  const { sorted } = computeTimelineBounds(timestamps);
  if (sorted.length === 0) return null;
  const clamped = Math.max(0, Math.min(sorted.length - 1, Math.floor(index)));
  return sorted[clamped];
}

export function getMilestoneTs(milestone: RevisionMilestone): number | null {
  if (typeof milestone.timestamp_ts === "number" && Number.isFinite(milestone.timestamp_ts)) {
    return milestone.timestamp_ts;
  }
  if (typeof milestone.ts === "number" && Number.isFinite(milestone.ts)) {
    return milestone.ts;
  }
  if (typeof milestone.timestamp === "number" && Number.isFinite(milestone.timestamp)) {
    return Math.floor(milestone.timestamp);
  }
  if (typeof milestone.timestamp === "string" && milestone.timestamp) {
    const parsed = Date.parse(milestone.timestamp);
    if (!Number.isNaN(parsed)) return Math.floor(parsed / 1000);
  }
  if (typeof milestone.timestamp_iso === "string" && milestone.timestamp_iso) {
    const parsed = Date.parse(milestone.timestamp_iso);
    if (!Number.isNaN(parsed)) return Math.floor(parsed / 1000);
  }
  return null;
}

export function formatDefensePlanMarkdown(plan: DefensePlan, title = "BlockDawg Defense Playbook"): string {
  const lines: string[] = [
    `# ${title}`,
    "",
    `> **Posture:** \`${plan.posture}\` · **Schema:** \`${plan.version}\``,
    `> ${plan.notice}`,
    "",
    plan.summary,
    "",
  ];
  const sorted = sortDefenseActions(plan.actions || []);
  for (const act of sorted) {
    lines.push(`## [${act.priority}] ${act.title} (\`${act.action_id}\`)`);
    lines.push(`- **Category:** ${act.category}`);
    lines.push(`- **Rationale:** ${act.rationale}`);
    if (act.preconditions.length > 0) {
      lines.push(`- **Preconditions:** ${act.preconditions.join("; ")}`);
    }
    lines.push(`- **Verification Check:** ${act.verification_check}`);
    lines.push(`- **Rollback Safety:** ${act.rollback_safety}`);
    if (act.evidence_basis.length > 0) {
      lines.push(`- **Evidence Basis:** ${act.evidence_basis.map((e) => `\`${e}\``).join(", ")}`);
    }
    lines.push("");
  }
  return lines.join("\n").trimEnd() + "\n";
}

export function formatObservatoryError(err: unknown): string {
  if (err instanceof ObservatoryApiError) {
    return err.offline
      ? `${err.message} — Start the FastAPI backend to load live SQLite data.`
      : err.message;
  }
  return err instanceof Error ? err.message : String(err);
}
