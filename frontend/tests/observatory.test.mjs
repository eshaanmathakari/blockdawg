import test from "node:test";
import assert from "node:assert/strict";

import {
  ObservatoryApiError,
  analyzeDeployment,
  analyzeSource,
  analyzeTxBundle,
  buildIncidentQueryString,
  computeTimelineBounds,
  fetchBenchmarks,
  fetchCoverageSummary,
  fetchHealth,
  fetchIncidentDetail,
  fetchIncidentGraph,
  fetchIncidentInvestigation,
  fetchIncidents,
  fetchPresets,
  fetchTaxonomy,
  formatDefensePlanMarkdown,
  formatExactUsd,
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
  resolveTimelineMilestone,
  shortHash,
  sortDefenseActions,
  submitIncidentClaim,
  submitIncidentEvidence,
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

  const hist = getProvenanceMeta("historical_documented");
  const synth = getProvenanceMeta("synthetic_scenario");
  assert.equal(hist.isHistorical, true);
  assert.equal(hist.isSynthetic, false);
  assert.equal(synth.isHistorical, false);
  assert.equal(synth.isSynthetic, true);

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
    provenance: "historical_documented",
    vector: "flash_loan_manipulation",
    q: "Euler Finance",
  });
  assert.match(qs, /^\?/);
  assert.match(qs, /status=confirmed/);
  assert.match(qs, /chain=ethereum/);
  assert.match(qs, /provenance=historical_documented/);
  assert.match(qs, /vector=flash_loan_manipulation/);
  assert.match(qs, /q=Euler\+Finance|q=Euler%20Finance/);
});

test("ObservatoryClient hits all v2 observatory endpoints with exact paths and payloads", async () => {
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", body: init.body ? JSON.parse(init.body) : null });
    if (url.endsWith("/api/v2/observatory/health")) {
      return jsonResponse({ status: "ok", service: "blockdawg-observatory", version: "2.0", incident_count: 8, coverage_summary: {}, db_path: "obs.db", modules: {} });
    }
    if (url.endsWith("/api/v2/observatory/taxonomy")) {
      return jsonResponse({ version: "attack-taxonomy/1", vectors: [] });
    }
    if (url.includes("/api/v2/observatory/incidents?")) {
      return jsonResponse({ count: 1, incidents: [{ incident_id: "euler-2023" }] });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023")) {
      return jsonResponse({ incident: { incident_id: "euler-2023" }, pin_valid: true });
    }
    if (url.includes("/api/v2/observatory/incidents/euler-2023/graph?as_of=1700000000")) {
      return jsonResponse({ incident_id: "euler-2023", as_of_ts: 1700000000, timeline_timestamps: [1700000000], revision_milestones: [], snapshot: { as_of_ts: 1700000000, nodes: [], edges: [], node_count: 0, edge_count: 0 }, similar_incidents: [] });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023/investigation")) {
      return jsonResponse({ incident_id: "euler-2023", verified_facts: [], brief_sha256: "abc" });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023/claims")) {
      return jsonResponse({ incident: { incident_id: "euler-2023" }, pin_valid: true, brief: { brief_sha256: "def" }, revision_added: "rev-002" });
    }
    if (url.endsWith("/api/v2/observatory/incidents/euler-2023/evidence")) {
      return jsonResponse({ incident: { incident_id: "euler-2023" }, pin_valid: true, brief: { brief_sha256: "ghi" } });
    }
    if (url.endsWith("/api/v2/observatory/analyze/deployment")) {
      return jsonResponse({ features: {}, triage: { label: "ALERT" }, contextual_verification: {}, attack_vectors: [], defense_plan: { actions: [] }, similar_incidents: [], coverage: { status: "complete" } });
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
  assert.equal((await fetchIncidents({ status: "confirmed" }, opts)).count, 1);
  assert.equal((await fetchIncidentDetail("euler-2023", opts)).pin_valid, true);
  assert.equal((await fetchIncidentGraph("euler-2023", 1700000000, opts)).as_of_ts, 1700000000);
  assert.equal((await fetchIncidentInvestigation("euler-2023", opts)).brief_sha256, "abc");
  assert.equal(
    (await submitIncidentClaim("euler-2023", { summary: "Rumor", source: "x://1", fact_type: "external_claim", claimed_loss_usd_exact: "900000000" }, opts)).pin_valid,
    true,
  );
  assert.equal(
    (await submitIncidentEvidence("euler-2023", { kind: "on_chain_trace", fact_type: "on_chain_fact", source: "https://etherscan.io", summary: "Trace verified" }, opts)).pin_valid,
    true,
  );
  assert.equal((await analyzeDeployment({ chain: "ethereum", chain_id: 1, creation_bytecode: "0x6080" }, opts)).triage.label, "ALERT");
  assert.deepEqual((await analyzeSource({ source: "pragma solidity ^0.8.0;" }, opts)).scan_report.findings, []);
  assert.equal((await analyzeTxBundle({ seed_address: "0x1", seed_amount_raw: "100", transfers: [], missing_blocks: [12] }, opts)).coverage.status, "partial");
  assert.equal((await fetchBenchmarks(true, opts)).generated_at, "2026-12-28T00:00:00Z");
  assert.equal((await fetchCoverageSummary(opts)).fault_injection_verified, true);
  assert.deepEqual((await fetchPresets(opts)).deployments, []);
  assert.equal(calls.length, 14);
  assert.deepEqual(calls[6].body.claimed_loss_usd_exact, "900000000");
  assert.deepEqual(calls[10].body.missing_blocks, [12]);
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
