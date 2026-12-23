import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { parseLocal } from "../app/evidence/incident.ts";
import { canonical, verify, amount, raw, delta, add, percent, maxBytes } from "../app/evidence/dual.ts";

const demo = () =>
  parseLocal(readFileSync(new URL("../app/evidence/synthetic-demo.json", import.meta.url), "utf8"));
const hash = (value) => createHash("sha256").update(canonical(value)).digest("hex");
function pin(input, key = "reportSha256") {
  delete input[key];
  input[key] = hash(input);
  return input;
}
function score() {
  const d = demo();
  const none = { numerator: "0", denominator: "0", fraction: null, percent: null };
  const metric = (n) => ({
    numerator: n,
    denominator: "100",
    fraction: n + "/100",
    percent: n + ".0000%",
  });
  const method = (n) => ({
    conserved: true,
    accountingCheck: true,
    labeledTerminalTotalRaw: n,
    valueWeightedTerminalCoverage: metric(n),
    groundTruthTerminalCoverage: { overall: metric(n), nonCircular: metric(n) },
    endpointRecall: { overall: none, nonCircular: none },
    intermediateClusterRecall: none,
    coverageGaps: Object.fromEntries(
      ["unserved_by_rpc", "unknown_service", "still_in_wallet", "hop_limit", "gas_fees"].map((k, i) => {
        const value = i === 0 ? (n === "60" ? "40" : "70") : "0";
        return [k, { totalRaw: value, shareOfPrincipal: metric(value), accountCount: 0 }];
      }),
    ),
    terminalCount: 1,
    edgeCount: 3,
  });
  return pin(
    {
      version: "real-hack-scorecard/1",
      incidentId: "SYNTHETIC DEMO",
      asset: d.asset,
      chainId: d.chainId,
      sliceSha256: d.sliceSha256,
      reportSha256: d.reportSha256,
      seedPrincipalRaw: "100",
      circularity: { circularLabelsDetected: false },
      falseAttributionCount: 0,
      methods: { fifo: method("60"), haircut: method("30") },
      sampleAuditEdges: d.methods.fifo.edges,
    },
    "scorecardSha256",
  );
}
function arena() {
  const c = score();
  const row = {
    incidentId: c.incidentId,
    window: "48h",
    chainId: c.chainId,
    asset: c.asset,
    reportSha256: c.reportSha256,
    sliceSha256: c.sliceSha256,
    scorecardSha256: c.scorecardSha256,
    fifoCoveragePct: "60.0000%",
    haircutCoveragePct: "30.0000%",
    fifoCoverageFraction: "3/5",
    haircutCoverageFraction: "3/10",
    fifoConserved: true,
    haircutConserved: true,
    clusterRecallFraction: null,
    clusterRecallPct: null,
    clusterMatchedCount: 0,
    clusterTotalCount: 0,
    falseAttributionCount: 0,
    circularLabelsDetected: false,
    fifoUnservedRpcPct: "40.0000%",
    haircutUnservedRpcPct: "70.0000%",
    outOfCoverageChains: ["example"],
  };
  return pin(
    {
      version: "arena-scorecard/1",
      entryCount: 1,
      totalFalseAttributions: 0,
      anyCircularLabels: false,
      allConserved: true,
      budgetMs: 600000,
      entries: [row],
    },
    "arenaScorecardSha256",
  );
}

test("Python-produced synthetic demo has both conserved methods and different credits", async () => {
  const r = await verify(demo());
  assert.equal(r.kind, "dual");
  assert.equal(r.demo, true);
  assert.equal(raw(r.principal), "100");
  assert.equal(raw(delta(r.hair.total, r.fifo.total)), "-30");
  assert.equal(r.edges.length, 3);
});
test("canonical Python ordering, ASCII escapes, surrogate pairs and compact separators", () => {
  assert.equal(
    canonical({ 10: "ü😀\x7f", 2: null, a: [false, true] }),
    String.raw`{"10":"\u00fc\ud83d\ude00\u007f","2":null,"a":[false,true]}`,
  );
  assert.equal(canonical({ "😀": 1, "\ue000": 2 }), String.raw`{"\ue000":2,"\ud83d\ude00":1}`);
});
test("exact uint256 and rational raw amounts", () => {
  const huge = (2n ** 256n - 1n).toString();
  assert.equal(raw(amount(huge)), huge);
  const f = amount("315458012423386359878079929630692147777/62500000000000000");
  assert.equal(raw(add(f, delta(amount(huge), f))), huge);
  assert.equal(percent(amount("1"), amount("3"), 6), "33.333333%");
  for (const x of [3.4, "1/0", "01", "-1", "1e9", (2n ** 256n).toString(), "9".repeat(4097)])
    assert.throws(() => amount(x));
});
test("independent rational conservation and optional chain gap", async () => {
  const d = demo(),
    g = d.methods.haircut.coverageGaps;
  g.still_in_wallet.totalRaw = g.still_in_wallet.accounts[0].amountRaw = "149/3";
  g.out_of_coverage_chain = { totalRaw: "1/3", chains: ["other"] };
  assert.equal((await verify(pin(d))).hair.rows.length, 6);
  g.out_of_coverage_chain.totalRaw = "2/3";
  await assert.rejects(verify(pin(d)), /Conservation/);
});
test("repinning cannot hide incorrect terminal, account, edge, share or date", async () => {
  for (const mutate of [
    (m) => (m.terminals[0].amountRaw = "5"),
    (m) => (m.coverageGaps.unknown_service.accounts[0].amountRaw = "8"),
    (m) => (m.terminals[0].date = "2025-02-30"),
    (m) => (m.labeledTerminalShare = "1/7"),
    (m) => (m.edges[0].raw = "01"),
    (m) => (m.edges[0].to = "other"),
  ]) {
    const d = demo();
    mutate(d.methods.fifo);
    await assert.rejects(verify(pin(d)));
  }
});
test("unsafe citations are rejected even with a consistent label set", async () => {
  for (const url of [
    "http://example.org",
    "https://usr@example.org",
    "https://@example.org",
    "https://example.org/ x",
    "javascript:alert(0)",
    "https://example.org\\x",
  ]) {
    const d = demo();
    d.labelSources = [url];
    for (const m of Object.values(d.methods)) m.terminals[0].source = url;
    await assert.rejects(verify(pin(d)));
  }
});
test("reject inherited fields, prototype keys, unsafe numeric and oversized structures", async () => {
  assert.throws(() => parseLocal('{"__proto__":{}}'));
  assert.throws(() => canonical(JSON.parse('{"constructor":"x"}')));
  await assert.rejects(verify(Object.create(demo())));
  assert.throws(() => canonical([Number.MAX_SAFE_INTEGER + 1]));
  assert.throws(() => canonical(Array(100001).fill(null)));
  assert.throws(() => canonical("x".repeat(16385)));
  assert.equal(maxBytes, 96000000);
  const d = demo();
  d.methods.fifo.edges[0] = Object.create(d.methods.fifo.edges[0]);
  await assert.rejects(verify(d));
});
test("all three content pins fail on tamper", async () => {
  for (const doc of [demo(), score(), arena()]) {
    await verify(doc);
    if (doc.entries) doc.entries[0].window = "later";
    else doc.asset = "DIFFERENT";
    await assert.rejects(verify(doc), /SHA-256 mismatch/);
  }
});
test("scorecard excludes command, permits short sample, rejects excess and inconsistent percent", async () => {
  const c = score();
  c.reproduceCommand = "ignored";
  const s = await verify(c);
  assert.equal(s.sample.length, 3);
  assert.equal(s.fifo.recall.overall, "N/A");
  assert.equal(Object.hasOwn(s, "reproduceCommand"), false);
  delete c.reproduceCommand;
  c.sampleAuditEdges = Array(31).fill(c.sampleAuditEdges[0]);
  await assert.rejects(verify(pin(c, "scorecardSha256")));
  const bad = score();
  bad.methods.haircut.valueWeightedTerminalCoverage.percent = "100.0000%";
  await assert.rejects(verify(pin(bad, "scorecardSha256")));
});
test("arena excludes wall clock and gates only, verifies stable summary", async () => {
  const s = arena();
  s.entries[0].wallMs = 42;
  s.withinBudget = false;
  s.totalWallMs = 99;
  s.passedIntegrityGates = false;
  const a = await verify(s);
  assert.equal(a.entries[0].wall, 42);
  assert.equal(a.entries[0].recall, "N/A");
  s.budgetMs = 1;
  await assert.rejects(verify(s), /SHA-256 mismatch/);
  const bad = arena();
  bad.entryCount = 2;
  await assert.rejects(verify(pin(bad, "arenaScorecardSha256")));
});
test("scaled Haircut metadata and exact conservation survive a fractional raw unit", async () => {
  const d = demo();
  d.haircutMode = "scaled";
  Object.assign(d.methods.haircut, {
    haircutMode: "scaled",
    haircutScale: "1000000000000000000",
    roundingDustSubWei: "1",
    roundingDustWei: "1/1000000000000000000",
  });
  const g = d.methods.haircut.coverageGaps;
  g.still_in_wallet.totalRaw = g.still_in_wallet.accounts[0].amountRaw =
    "49999999999999999999/1000000000000000000";
  g.gas_fees.totalRaw = "1/1000000000000000000";
  assert.equal((await verify(pin(d))).mode, "scaled");
  g.gas_fees.totalRaw = "0";
  await assert.rejects(verify(pin(d)), /Conservation/);
  delete d.haircutMode;
  await assert.rejects(verify(pin(d)));
});
test("repeated account rows and mistyped versions do not pass as a valid report", async () => {
  const d = demo();
  const gap = d.methods.fifo.coverageGaps.unknown_service;
  gap.accounts[0].amountRaw = "10";
  gap.accounts.push({ ...gap.accounts[0] });
  await assert.rejects(verify(pin(d)), /Duplicate account/);
  const s = score();
  s.version = [s.version];
  await assert.rejects(verify(pin(s, "scorecardSha256")), /Unsupported/);
});
test("external sanity comparisons check tolerance, direction and link", async () => {
  const s = score();
  const check = {
    metric: "addressCount",
    observed: "5",
    expected: "10",
    deviationPercent: "50.00%",
    tolerancePct: 20,
    withinTolerance: false,
  };
  s.externalSanity = { url: "https://example.org/", needsExplanation: true, checks: [check] };
  assert.equal((await verify(pin(s, "scorecardSha256"))).sanity.flag, true);
  check.withinTolerance = true;
  await assert.rejects(verify(pin(s, "scorecardSha256")));
  check.withinTolerance = false;
  s.externalSanity.url = "javascript:alert(0)";
  await assert.rejects(verify(pin(s, "scorecardSha256")));
});
