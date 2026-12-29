import test from "node:test";
import assert from "node:assert/strict";

import {
  ObservatoryApiError,
  analyzeDeployment,
  analyzeSource,
  analyzeTxBundle,
  buildIncidentQueryString,
  computeTimelineBounds,
  fetchAdminAuditLog,
  fetchAdminReviewQueue,
  fetchAdminStatus,
  fetchArenaManifest,
  fetchArenaScorecard,
  fetchBenchmarks,
  fetchCorpusIncidents,
  fetchCorpusManifest,
  fetchCoverageSummary,
  fetchEnvelopeDetail,
  fetchEnvelopes,
  fetchHealth,
  fetchIncidentDetail,
  fetchIncidentEvidenceBundle,
  fetchIncidentGraph,
  fetchIncidentInvestigation,
  fetchIncidents,
  fetchInvestigatorAblation,
  fetchInvestigators,
  fetchObservationCoverage,
  fetchObservationStatus,
  fetchPresets,
  fetchTaxonomy,
  fetchTimeMachineCompare,
  fetchTimeMachineReplay,
  fetchTimeMachineSnapshots,
  formatDefensePlanMarkdown,
  formatExactUsd,
  formatIntervalOffset,
  formatObservatoryError,
  formatUtcTimestamp,
  formatVectorLabel,
  formatVectorSeverity,
  getCoverageMeta,
  getMilestoneTs,
  getObservatoryBaseUrl,
  getPriorityRank,
  getProvenanceMeta,
  getStatusMeta,
  isDemonstrationProvenance,
  isOperationalProvenance,
  resolveTimelineMilestone,
  runInvestigator,
  seedDemoCorpus,
  shortHash,
  sortDefenseActions,
  submitAdminReviewDecision,
  submitIncidentClaim,
  submitIncidentEvidence,
  verifyEvidencePayload,
} from "../app/lib/ObservatoryClient.ts";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("getObservatoryBaseUrl strips trailing slashes and respects override", () => {
  assert.equal(getObservatoryBaseUrl("http://localhost:9001///"), "http://localhost:9001");
  assert.equal(getObservatoryBaseUrl("https://obs.blockdawg.test/"), "https://obs.blockdawg.test");
  assert.match(getObservatoryBaseUrl(), /^http:\/\/127\.0\.0\.1:8000$/);
});

test("formatExactUsd preserves exact integer precision without binary floats", () => {
  assert.equal(formatExactUsd("197420000.50"), "$197,420,000.50");
  assert.equal(formatExactUsd("999999999999999999999.99"), "$999,999,999,999,999,999,999.99");
  assert.equal(formatExactUsd("1000.00", { hideZeroCents: true }), "$1,000");
  assert.equal(formatExactUsd("1000.5"), "$1,000.50");
  assert.equal(formatExactUsd("-42.10"), "-$42.10");
  assert.equal(formatExactUsd("0"), "$0.00");
  assert.equal(formatExactUsd(null), "$0.00");
  assert.equal(formatExactUsd("unknown"), "unknown");
});

test("coverage, provenance, status, and vector metadata helpers distinguish states honestly", () => {
  assert.equal(getCoverageMeta("complete").shortLabel, "Complete");
  assert.equal(getCoverageMeta("partial").shortLabel, "Partial");
  assert.equal(getCoverageMeta("unavailable").shortLabel, "Unavailable");

  // All 6 strict Phase 0 provenance classes
  assert.equal(isOperationalProvenance("live_observed"), true);
  assert.equal(isOperationalProvenance("independently_confirmed"), true);
  assert.equal(isOperationalProvenance("historical_verified"), false);
  assert.equal(isOperationalProvenance("historical_reconstruction"), false);
  assert.equal(isOperationalProvenance("synthetic_fixture"), false);
  assert.equal(isOperationalProvenance("user_submitted_unverified"), false);
  assert.equal(isDemonstrationProvenance("synthetic_fixture"), true);
  assert.equal(isDemonstrationProvenance("live_observed"), false);

  const liveObs = getProvenanceMeta("live_observed");
  const indConf = getProvenanceMeta("independently_confirmed");
  const histVer = getProvenanceMeta("historical_verified");
  const histRec = getProvenanceMeta("historical_reconstruction");
  const synthFix = getProvenanceMeta("synthetic_fixture");
  const userUnv = getProvenanceMeta("user_submitted_unverified");

  assert.equal(liveObs.isOperational, true);
  assert.equal(indConf.isOperational, true);
  assert.equal(histVer.isHistorical, true);
  assert.equal(histVer.isOperational, false);
  assert.equal(histRec.isHistorical, true);
  assert.equal(histRec.isOperational, false);
  assert.equal(synthFix.isSynthetic, true);
  assert.equal(synthFix.isOperational, false);
  assert.equal(userUnv.isUnverified, true);
  assert.equal(userUnv.isOperational, false);

  // Legacy labels remain readable without breaking
  const histLegacy = getProvenanceMeta("historical_documented");
  const synthLegacy = getProvenanceMeta("synthetic_scenario");
  assert.equal(histLegacy.isHistorical, true);
  assert.equal(histLegacy.isSynthetic, false);
  assert.equal(synthLegacy.isHistorical, false);
  assert.equal(synthLegacy.isSynthetic, true);

  assert.equal(getStatusMeta("confirmed").label, "Confirmed");
  assert.equal(getStatusMeta("disputed").label, "Disputed");
  assert.equal(getStatusMeta("false_positive").label, "False Positive");

  // Handles both observatory/taxonomy.py `label`/`severity_baseline` and alias `name`/`severity_default`
  assert.equal(formatVectorLabel({ vector_id: "flash_loan_manipulation", label: "Flash Loan State Manipulation" }), "Flash Loan State Manipulation");
  assert.equal(formatVectorLabel({ vector_id: "oracle_manipulation", name: "Oracle Manipulation" }), "Oracle Manipulation");
  assert.equal(formatVectorLabel({ vector_id: "unknown_anomalous_behavior" }), "Unknown Anomalous Behavior");
  assert.equal(formatVectorSeverity({ severity_baseline: "critical" }), "critical");
  assert.equal(formatVectorSeverity({ severity_default: "high" }), "high");
  assert.equal(shortHash("0x1234567890abcdef1234567890abcdef", 6, 4), "0x1234…cdef");
  assert.equal(formatUtcTimestamp(1700000000), "2023-11-14 22:13:20 UTC");
});

test("timeline bounds and milestone resolution deduplicate, sort, and clamp safely", () => {
  const bounds = computeTimelineBounds([300, 100, 200, 200, Number.NaN]);
  assert.deepEqual(bounds.sorted, [100, 200, 300]);
  assert.equal(bounds.min, 100);
  assert.equal(bounds.max, 300);
  assert.equal(bounds.length, 3);

  assert.equal(resolveTimelineMilestone([300, 100, 200], -5), 100);
  assert.equal(resolveTimelineMilestone([300, 100, 200], 1), 200);
  assert.equal(resolveTimelineMilestone([300, 100, 200], 99), 300);
  assert.equal(resolveTimelineMilestone([], 0), null);

  assert.equal(getMilestoneTs({ revision_id: "rev-001", timestamp: "2023-03-13T08:50:00Z", timestamp_ts: 1678697400 }), 1678697400);
  assert.equal(getMilestoneTs({ revision_id: "rev-002", timestamp: "2023-03-13T08:50:00Z" }), 1678697400);
  assert.equal(
    getMilestoneTs({
      revision_id: "rev-001",
      timestamp: 1648049400,
      timestamp_iso: "2022-03-23T15:30:00Z",
      status: "investigating",
    }),
    1648049400,
  );
  assert.equal(
    getMilestoneTs({
      revision_id: "rev-003",
      timestamp: "",
      timestamp_iso: "2022-03-23T15:30:00Z",
    }),
    1648049400,
  );
});

test("defense playbook sorting and markdown export preserve strict priority ordering", () => {
  const actions = [
    {
      action_id: "DEF-COM-01",
      priority: "P2_FOLLOWUP",
      category: "communication",
      title: "Draft advisory",
      rationale: "Keep unknowns explicit.",
      preconditions: ["Pin verified"],
      verification_check: "Every claim cited.",
      rollback_safety: "Draft only.",
      applicable_vectors: ["flash_loan_manipulation"],
      evidence_basis: ["ev-1"],
    },
    {
      action_id: "DEF-CON-01",
      priority: "P0_IMMEDIATE",
      category: "containment",
      title: "Pause borrowing",
      rationale: "Stop atomic drain.",
      preconditions: ["Guardian key ready"],
      verification_check: "Call reverts paused.",
      rollback_safety: "Timelocked unpause.",
      applicable_vectors: ["flash_loan_manipulation"],
      evidence_basis: ["FLASHLOAN_CALLBACK"],
    },
    {
      action_id: "DEF-VER-01",
      priority: "P1_URGENT",
      category: "verification",
      title: "Check invariants",
      rationale: "Confirm pool backing.",
      preconditions: [],
      verification_check: "totalAssets >= totalLiabilities",
      rollback_safety: "Read-only.",
      applicable_vectors: ["flash_loan_manipulation"],
      evidence_basis: ["ev-1"],
    },
  ];

  const sorted = sortDefenseActions(actions);
  assert.deepEqual(
    sorted.map((a) => a.action_id),
    ["DEF-CON-01", "DEF-VER-01", "DEF-COM-01"],
  );
  assert.ok(getPriorityRank("P0_IMMEDIATE") < getPriorityRank("P1_URGENT"));

  const md = formatDefensePlanMarkdown(
    {
      version: "defense-plan/1",
      notice: "Strictly defensive only.",
      posture: "emergency_containment",
      summary: "3 defensive actions.",
      counts_by_category: {},
      counts_by_priority: {},
      actions,
    },
    "Euler Test",
  );
  assert.match(md, /# Euler Test/);
  assert.ok(md.indexOf("DEF-CON-01") < md.indexOf("DEF-VER-01"));
  assert.ok(md.indexOf("DEF-VER-01") < md.indexOf("DEF-COM-01"));
  assert.match(md, /`FLASHLOAN_CALLBACK`/);
});

test("buildIncidentQueryString encodes filters cleanly and omits empty keys", () => {
  assert.equal(buildIncidentQueryString(), "");
  assert.equal(buildIncidentQueryString({ status: "", q: "   " }), "");
  const qs = buildIncidentQueryString({
    status: "confirmed",
    chain: "ethereum",
    provenance: "historical_reconstruction",
    vector: "flash_loan_manipulation",
    q: "Euler Finance",
  });
  assert.match(qs, /^\?/);
  assert.match(qs, /status=confirmed/);
  assert.match(qs, /chain=ethereum/);
  assert.match(qs, /provenance=historical_reconstruction/);
  assert.match(qs, /vector=flash_loan_manipulation/);
  assert.match(qs, /q=Euler\+Finance|q=Euler%20Finance/);
});

test("ObservatoryClient hits all v2 observatory endpoints with exact paths and payloads", async () => {
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", body: init.body ? JSON.parse(init.body) : null });
    if (url.endsWith("/api/v2/observatory/health")) {
      return jsonResponse({ status: "ok", service: "blockdawg-observatory", version: "2.0", incident_count: 8, operational_incidents: 0, demonstration_incidents: 8, coverage_summary: {}, db_path: "obs.db", modules: {} });
    }
    if (url.endsWith("/api/v2/observatory/taxonomy")) {
      return jsonResponse({ version: "attack-taxonomy/1", vectors: [] });
    }
    if (url.endsWith("/api/v2/observatory/demo/seed")) {
      return jsonResponse({ seeded: 10, notice: "demo only" });
    }
    if (url.includes("/api/v2/observatory/incidents?")) {
      return jsonResponse({ count: 1, incidents: [{ incident_id: "euler-2023" }] });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023") || url.includes("/api/v2/observatory/incidents/euler-2023?as_of=1700000000")) {
      return jsonResponse({ incident: { incident_id: "euler-2023" }, pin_valid: true });
    }
    if (url.includes("/api/v2/observatory/incidents/euler-2023/graph?as_of=1700000000")) {
      return jsonResponse({ incident_id: "euler-2023", as_of_ts: 1700000000, timeline_timestamps: [1700000000], revision_milestones: [], snapshot: { as_of_ts: 1700000000, nodes: [], edges: [], node_count: 0, edge_count: 0 }, similar_incidents: [] });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023/investigation") || url.includes("/api/v2/observatory/incidents/euler-2023/investigation?as_of=1700000000")) {
      return jsonResponse({ incident_id: "euler-2023", verified_facts: [], brief_sha256: "abc" });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023/claims")) {
      return jsonResponse({ incident: { incident_id: "euler-2023" }, pin_valid: true, brief: { brief_sha256: "def" }, revision_added: "rev-002" });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023/evidence")) {
      return jsonResponse({ incident: { incident_id: "euler-2023" }, pin_valid: true, brief: { brief_sha256: "ghi" } });
    }
    if (url.endsWith("/api/v2/observatory/analyze/deployment")) {
      return jsonResponse({ features: {}, triage: { label: "ALERT" }, contextual_verification: {}, attack_vectors: [], defense_plan: { actions: [] }, similar_incidents: [], coverage: { status: "complete" }, deduplicated: true, incident_id: "wdg-1" });
    }
    if (url.endsWith("/api/v2/observatory/analyze/source")) {
      return jsonResponse({ scan_report: { findings: [] }, attack_vectors: [], defense_plan: { actions: [] }, similar_incidents: [] });
    }
    if (url.endsWith("/api/v2/observatory/analyze/tx-bundle")) {
      return jsonResponse({ accounting: {}, coverage: { status: "partial" }, defense_plan: { actions: [] }, report_sha256: "pin123" });
    }
    if (url.includes("/api/v2/observatory/benchmarks?refresh=true")) {
      return jsonResponse({ watchdog: {}, scanner: {}, coverage_fault_injection: {}, investigator: {}, generated_at: "2026-12-28T00:00:00Z", honest_limitations: [] });
    }
    if (url.endsWith("/api/v2/observatory/coverage")) {
      return jsonResponse({ total_incidents: 8, complete_count: 6, partial_count: 2, unavailable_count: 0, open_gaps: [], fault_injection_verified: true });
    }
    if (url.endsWith("/api/v2/observatory/presets")) {
      return jsonResponse({ deployments: [], sources: [], tx_bundles: [] });
    }
    return new Response("unexpected " + url, { status: 404 });
  };

  const opts = { baseUrl: "http://127.0.0.1:8000/", fetchImpl: mockFetch };
  assert.equal((await fetchHealth(opts)).incident_count, 8);
  assert.equal((await fetchTaxonomy(opts)).version, "attack-taxonomy/1");
  assert.equal((await seedDemoCorpus(opts)).seeded, 10);
  assert.equal((await fetchIncidents({ status: "confirmed" }, opts)).count, 1);
  assert.equal((await fetchIncidentDetail("euler-2023", opts)).pin_valid, true);
  assert.equal((await fetchIncidentDetail("euler-2023", 1700000000, opts)).pin_valid, true);
  assert.equal((await fetchIncidentGraph("euler-2023", 1700000000, opts)).as_of_ts, 1700000000);
  assert.equal((await fetchIncidentInvestigation("euler-2023", opts)).brief_sha256, "abc");
  assert.equal((await fetchIncidentInvestigation("euler-2023", 1700000000, opts)).brief_sha256, "abc");
  assert.equal(
    (await submitIncidentClaim("euler-2023", { summary: "Rumor", source: "x://1", fact_type: "external_claim", claimed_loss_usd_exact: "900000000" }, opts)).pin_valid,
    true,
  );
  assert.equal(
    (await submitIncidentEvidence("euler-2023", { kind: "on_chain_trace", fact_type: "on_chain_fact", source: "https://etherscan.io", summary: "Trace verified" }, opts)).pin_valid,
    true,
  );
  const dep = await analyzeDeployment({ chain: "ethereum", chain_id: 1, creation_bytecode: "0x6080", preset_id: "deploy-unknown-oracle-borrow" }, opts);
  assert.equal(dep.triage.label, "ALERT");
  assert.equal(dep.deduplicated, true);
  assert.deepEqual((await analyzeSource({ source: "pragma solidity ^0.8.0;" }, opts)).scan_report.findings, []);
  assert.equal((await analyzeTxBundle({ seed_address: "0x1", seed_amount_raw: "100", transfers: [], missing_blocks: [12] }, opts)).coverage.status, "partial");
  assert.equal((await fetchBenchmarks(true, opts)).generated_at, "2026-12-28T00:00:00Z");
  assert.equal((await fetchCoverageSummary(opts)).fault_injection_verified, true);
  assert.deepEqual((await fetchPresets(opts)).deployments, []);
  assert.equal(calls.length, 17);
  assert.equal(calls[5].url, "http://127.0.0.1:8000/api/v2/observatory/incidents/euler-2023?as_of=1700000000");
  assert.equal(calls[8].url, "http://127.0.0.1:8000/api/v2/observatory/incidents/euler-2023/investigation?as_of=1700000000");
  assert.equal(calls[11].body.preset_id, "deploy-unknown-oracle-borrow");
  assert.deepEqual(calls[9].body.claimed_loss_usd_exact, "900000000");
  assert.deepEqual(calls[13].body.missing_blocks, [12]);
});

test("ObservatoryClient distinguishes HTTP errors and offline network failures", async () => {
  await assert.rejects(
    () =>
      fetchIncidentDetail("nope", {
        baseUrl: "http://127.0.0.1:8000",
        fetchImpl: async () => jsonResponse({ detail: "Incident not found" }, 404),
      }),
    (err) => err instanceof ObservatoryApiError && err.status === 404 && !err.offline && /Incident not found/.test(err.message),
  );

  await assert.rejects(
    () =>
      fetchHealth({
        baseUrl: "http://127.0.0.1:8000",
        fetchImpl: async () => {
          throw new TypeError("ECONNREFUSED");
        },
      }),
    (err) =>
      err instanceof ObservatoryApiError &&
      err.offline === true &&
      /FastAPI backend/.test(formatObservatoryError(err)),
  );
});

test("Time Machine & Corpus API helpers hit exact paths and format interval offsets", async () => {
  assert.equal(formatIntervalOffset(0), "T+0");
  assert.equal(formatIntervalOffset(300), "T+5m");
  assert.equal(formatIntervalOffset(1800), "T+30m");
  assert.equal(formatIntervalOffset(3600), "T+1h");
  assert.equal(formatIntervalOffset(21600), "T+6h");
  assert.equal(formatIntervalOffset(86400), "T+1d");
  assert.equal(formatIntervalOffset(604800), "T+7d");
  assert.equal(formatIntervalOffset(45), "T+45s");

  const urls = [];
  const mockFetch = async (url) => {
    urls.push(url);
    if (url.endsWith("/api/v2/observatory/time-machine/hist-ronin-2022/snapshots")) {
      return jsonResponse({ incident_id: "hist-ronin-2022", count: 7, snapshots: [] });
    }
    if (url.includes("/api/v2/observatory/time-machine/hist-ronin-2022/replay?cutoff_ts=1648049400")) {
      return jsonResponse({ incident_id: "hist-ronin-2022", cutoff_ts: 1648049400, snapshot_sha256: "abc" });
    }
    if (url.includes("/api/v2/observatory/time-machine/hist-ronin-2022/compare?from_ts=100&to_ts=200")) {
      return jsonResponse({ from_snapshot: {}, to_snapshot: {}, diff: { diff_sha256: "def" } });
    }
    if (url.includes("/api/v2/observatory/corpus/incidents?tier=tier_10")) {
      return jsonResponse({ count: 10, incidents: [{ incident_id: "hist-ronin-2022" }] });
    }
    return new Response("unexpected " + url, { status: 404 });
  };

  const opts = { baseUrl: "http://127.0.0.1:8000", fetchImpl: mockFetch };
  assert.equal((await fetchTimeMachineSnapshots("hist-ronin-2022", opts)).count, 7);
  assert.equal((await fetchTimeMachineReplay("hist-ronin-2022", 1648049400, opts)).snapshot_sha256, "abc");
  assert.equal((await fetchTimeMachineCompare("hist-ronin-2022", 100, 200, opts)).diff.diff_sha256, "def");
  assert.equal((await fetchCorpusIncidents({ tier: "tier_10" }, opts)).count, 10);
  assert.equal(urls.length, 4);
});

test("Phase 6 client methods hit observation, envelopes, bundle/verify, arena, investigators, and admin endpoints with token header", async () => {
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", headers: init.headers || {}, body: init.body ? JSON.parse(init.body) : null });
    if (url.endsWith("/observation/status")) return jsonResponse({ schema_version: "obs-status/1", run_count: 1 });
    if (url.endsWith("/observation/coverage")) return jsonResponse({ ok: true });
    if (url.endsWith("/corpus/manifest?refresh=true")) return jsonResponse({ synthetic_incidents: 0 });
    if (url.includes("/envelopes?source_type=evm_rpc")) return jsonResponse({ count: 1, envelopes: [] });
    if (url.endsWith("/envelopes/env-1")) return jsonResponse({ evidence_id: "env-1", content_sha256: "abc" });
    if (url.endsWith("/incidents/hist-ronin-2022/evidence-bundle")) return jsonResponse({ bundle_sha256: "b123" });
    if (url.endsWith("/evidence/verify")) return jsonResponse({ valid: true, kind: "evidence_bundle" });
    if (url.endsWith("/arena/manifest")) return jsonResponse({ manifest: {}, verification: { ok: true } });
    if (url.includes("/arena/scorecard?partition=dev&investigator=combined&refresh=true")) return jsonResponse({ scorecard_sha256: "s123" });
    if (url.endsWith("/investigators")) return jsonResponse({ count: 5, investigators: [], paid_api_required: false });
    if (url.endsWith("/investigators/run")) return jsonResponse({ result_sha256: "r123" });
    if (url.endsWith("/investigators/ablation?refresh=true")) return jsonResponse({ report_sha256: "a123", summaries: [] });
    if (url.endsWith("/admin/status")) return jsonResponse({ admin_configured: true, authenticated: true, public_access_mode: "read_only_default" });
    if (url.endsWith("/admin/review-queue")) return jsonResponse({ count: 1, items: [{ incident_id: "scn-1", review_state: { visibility: "private_unreviewed", review_status: "unreviewed" } }] });
    if (url.endsWith("/admin/incidents/scn-1/review")) return jsonResponse({ review_state: { visibility: "public_reviewed", review_status: "approved_public" }, audit_entry: { audit_sha256: "aud1" } });
    if (url.endsWith("/admin/audit-log")) return jsonResponse({ count: 1, entries: [] });
    return new Response("unexpected " + url, { status: 404 });
  };

  const opts = { baseUrl: "http://127.0.0.1:8000", fetchImpl: mockFetch };
  assert.equal((await fetchObservationStatus(undefined, opts)).run_count, 1);
  assert.equal((await fetchObservationCoverage(opts)).ok, true);
  assert.equal((await fetchCorpusManifest(true, opts)).synthetic_incidents, 0);
  assert.equal((await fetchEnvelopes({ source_type: "evm_rpc" }, opts)).count, 1);
  assert.equal((await fetchEnvelopeDetail("env-1", opts)).evidence_id, "env-1");
  assert.equal((await fetchIncidentEvidenceBundle("hist-ronin-2022", opts)).bundle_sha256, "b123");
  assert.equal((await verifyEvidencePayload({ bundle_sha256: "b123" }, opts)).valid, true);
  assert.equal((await fetchArenaManifest(false, opts)).verification.ok, true);
  assert.equal((await fetchArenaScorecard({ partition: "dev", investigator: "combined", refresh: true }, opts)).scorecard_sha256, "s123");
  assert.equal((await fetchInvestigators(opts)).paid_api_required, false);
  assert.equal((await runInvestigator({ incident_id: "hist-ronin-2022", investigator: "combined" }, opts)).result_sha256, "r123");
  assert.equal((await fetchInvestigatorAblation(true, opts)).report_sha256, "a123");
  assert.equal((await fetchAdminStatus("secret-tok", opts)).authenticated, true);
  const rq = await fetchAdminReviewQueue("secret-tok", opts);
  assert.equal(rq.count, 1);
  assert.equal(rq.items[0].review_state.visibility, "private_unreviewed");
  assert.equal(
    (await submitAdminReviewDecision("scn-1", { decision: "approve_public", reviewer: "alice", rationale: "reviewed ok" }, "secret-tok", opts)).review_state.visibility,
    "public_reviewed",
  );
  assert.equal((await fetchAdminAuditLog("secret-tok", opts)).count, 1);
  assert.equal(calls.length, 16);
  assert.equal(calls[12].headers["X-BlockDawg-Admin-Token"], "secret-tok");
  assert.equal(calls[14].headers["X-BlockDawg-Admin-Token"], "secret-tok");
  assert.equal(calls[14].body.decision, "approve_public");
});
