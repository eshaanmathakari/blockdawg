// Offline projection of the three Python producers. No framework, wallet or network.
type Obj = Record<string, unknown>;
export type Q = readonly [bigint, bigint];
const zero = BigInt(0),
  one = BigInt(1);
export const ZERO: Q = [zero, one];
export const maxBytes = 96_000_000;
export const kinds = ["dual-trace-report/1", "real-hack-scorecard/1", "arena-scorecard/1"];
export const buckets = [
  "unserved_by_rpc",
  "unknown_service",
  "still_in_wallet",
  "hop_limit",
  "gas_fees",
  "out_of_coverage_chain",
];
function check(ok: unknown, msg = "Invalid evidence structure or inconsistent totals"): asserts ok {
  if (!ok) throw Error(msg);
}
function obj(x: unknown): Obj {
  check(x && typeof x === "object" && Object.getPrototypeOf(x) === Object.prototype);
  return x as Obj;
}
function fields(x: unknown, required: string, optional = "") {
  const o = obj(x),
    keys = required.split(" "),
    valid = [...keys, ...optional.split(" ")];
  check(keys.every((k) => Object.hasOwn(o, k)) && Object.keys(o).every((k) => k && valid.includes(k)));
  return o;
}
function list(x: unknown, cap = 10000): unknown[] {
  check(Array.isArray(x) && x.length <= cap);
  return x;
}
function text(x: unknown, max = 200) {
  check(
    typeof x === "string" &&
      x.length <= max &&
      x.trim() &&
      !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(x),
  );
  return x;
}
function uint(x: unknown, min = 0, max = Number.MAX_SAFE_INTEGER) {
  check(typeof x === "number" && Number.isSafeInteger(x) && x >= min && x <= max);
  return x;
}
function bool(x: unknown) {
  check(typeof x === "boolean");
  return x;
}
function hex(x: unknown, size = 40) {
  const s = text(x);
  check(s.length === size + 2 && /^0x[a-f0-9]+$/.test(s));
  return s;
}
function pin(x: unknown) {
  const s = text(x);
  check(/^[a-f0-9]{64}$/.test(s), "Invalid SHA-256 pin");
  return s;
}
function source(x: unknown) {
  const s = text(x, 2048);
  check(/^https:\/\/[^/?#@]+(?:[/?#]|$)/.test(s) && !/[\s<>\\]/.test(s), "Unsafe citation");
  let url: URL;
  try {
    url = new URL(s);
  } catch {
    throw Error("Unsafe citation");
  }
  check(url.hostname && !url.username && !url.password, "Unsafe citation");
  return s;
}
function date(x: unknown) {
  const s = text(x, 64);
  check(
    /^\d{4}-\d\d-\d\d(?:T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z)?$/.test(s) &&
      !s.startsWith("0000") &&
      !Number.isNaN(Date.parse(s)) &&
      new Date(s).toISOString().slice(0, 10) === s.slice(0, 10),
    "Invalid source date",
  );
  return s;
}
function reduce(n: bigint, d: bigint): Q {
  check(d > zero);
  let a = n < zero ? -n : n,
    b = d;
  while (b !== zero) [a, b] = [b, a % b];
  check((d / a).toString().length <= 8192, "Fraction precision exceeds local limit");
  return [n / a, d / a];
}
export function amount(x: unknown, integer = false): Q {
  const s = text(x, integer ? 78 : 8193);
  check(/^(0|[1-9]\d*)(\/[1-9]\d*)?$/.test(s) && (!integer || !s.includes("/")), "Invalid raw amount");
  const [a, b = "1"] = s.split("/");
  check(a.length <= 4096 && b.length <= 4096);
  const n = BigInt(a),
    d = BigInt(b);
  check(n < (one << BigInt(256)) * d, "Amount exceeds uint256");
  return [n, d];
}
export function add([a, b]: Q, [c, d]: Q): Q {
  return reduce(a * d + c * b, b * d);
}
export function delta([a, b]: Q, [c, d]: Q): Q {
  return reduce(a * d - c * b, b * d);
}
function equal([a, b]: Q, [c, d]: Q) {
  return a * d === b * c;
}
export function raw([a, b]: Q) {
  return a.toString() + (b === one ? "" : "/" + b);
}
function divide([a, b]: Q, [c, d]: Q): Q {
  check(c > zero);
  return [a * d, b * c];
}
export function decimal([n, d]: Q, digits = 4) {
  uint(digits, 0, 36);
  const scale = BigInt(10) ** BigInt(digits);
  const v = (((n < zero ? -n : n) * scale + d / BigInt(2)) / d).toString().padStart(digits + 1, "0");
  return (n < zero ? "−" : "") + (digits ? v.slice(0, -digits) + "." + v.slice(-digits) : v);
}
export function percent(a: Q, b: Q, places = 2) {
  const [n, d] = divide(a, b);
  return decimal([n * BigInt(100), d], places) + "%";
}
function ratio(a: Q, b: Q, x: unknown, dec: unknown) {
  if (b[0] === zero) {
    check(x === null && dec === null);
    return "N/A";
  }
  const f = divide(a, b);
  check(equal(amount(x), f) && dec === percent(a, b, 4), "Inconsistent score ratio");
  return String(dec);
}

// Python sort_keys orders Unicode code points. JSON.stringify alone also
// reorders integer-looking keys, so serialize sorted members explicitly.
function compare(a: string, b: string) {
  if (/^[\x00-\x7f]*$/.test(a + b)) return a < b ? -1 : a > b ? 1 : 0;
  const left = Array.from(a),
    right = Array.from(b);
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    const diff = left[i].codePointAt(0)! - right[i].codePointAt(0)!;
    if (diff) return diff;
  }
  return left.length - right.length;
}
function quoted(s: string) {
  return JSON.stringify(s).replace(
    /[\u007f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}
export function canonical(input: unknown) {
  let remaining = 128_000_000,
    nodes = 4_000_000;
  function encode(v: unknown, depth: number): string {
    check(depth <= 24 && --nodes >= 0 && remaining >= 0, "Evidence exceeds verification limits");
    if (typeof v === "string") {
      check(v.length <= 16384);
      const s = quoted(v);
      remaining -= s.length;
      return s;
    }
    if (v === null || typeof v === "boolean" || typeof v === "number") {
      check(typeof v !== "number" || (Number.isSafeInteger(v) && !Object.is(v, -0)));
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) {
      check(v.length <= 100000 && Object.getPrototypeOf(v) === Array.prototype);
      return "[" + v.map((item) => encode(item, depth + 1)).join(",") + "]";
    }
    const o = obj(v),
      keys = Object.keys(o);
    check(keys.length <= 128);
    return (
      "{" +
      keys
        .sort(compare)
        .map((k) => {
          check(k.length <= 128 && !["__proto__", "prototype", "constructor"].includes(k));
          remaining -= k.length + 3;
          return quoted(k) + ":" + encode(o[k], depth + 1);
        })
        .join(",") +
      "}"
    );
  }
  const result = encode(input, 0);
  check(result.length <= 128_000_000 && remaining >= 0);
  return result;
}
export async function digest(value: unknown) {
  check(globalThis.crypto?.subtle, "WebCrypto requires HTTPS or localhost");
  const bytes = new TextEncoder().encode(canonical(value));
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), (n) => n.toString(16).padStart(2, "0")).join("");
}
function chains(x: unknown) {
  return list(x, 64).map((v) => text(v, 80));
}
function header(v: Obj) {
  return { chain: uint(v.chainId, 1), asset: text(v.asset, 80), slice: pin(v.sliceSha256) };
}
function edge(x: unknown, asset: string) {
  const e = fields(
    x,
    "tx block txIndex location from to asset raw fifoTaintedRaw haircutTaintedFraction hop",
    "routerOperation",
  );
  const gross = amount(e.raw, true),
    fifo = amount(e.fifoTaintedRaw, true),
    hair = amount(e.haircutTaintedFraction);
  check(
    e.asset === asset &&
      gross[0] > zero &&
      delta(gross, fifo)[0] >= zero &&
      delta(gross, hair)[0] >= zero,
  );
  const op = Object.hasOwn(e, "routerOperation") ? text(e.routerOperation, 32) : "";
  check(["", "deposit-call", "deposit-event", "payout", "unresolved"].includes(op));
  return {
    tx: hex(e.tx, 64),
    block: uint(e.block, 1),
    index: uint(e.txIndex),
    location: text(e.location, 256),
    from: hex(e.from),
    to: hex(e.to),
    gross: raw(gross),
    fifo: raw(fifo),
    hair: raw(hair),
    hop: uint(e.hop, 1, 64),
    op,
  };
}
export type Edge = ReturnType<typeof edge>;
function method(x: unknown, name: string, principal: Q, labels: Set<string>, sources: Set<string>) {
  const m = fields(
    x,
    "method terminals coverageGaps labeledTerminalTotalRaw labeledTerminalShare labeledTerminalShareDecimal conserved unobservedPriorCleanRaw edges",
    "haircutMode haircutScale roundingDustSubWei roundingDustWei",
  );
  check(m.method === name && m.conserved === true, "Conservation not reported");
  const whole = name === "fifo";
  if (whole)
    check(
      !["haircutMode", "haircutScale", "roundingDustSubWei", "roundingDustWei"].some((k) =>
        Object.hasOwn(m, k),
      ),
    );
  const total = amount(m.labeledTerminalTotalRaw, whole);
  amount(m.unobservedPriorCleanRaw, whole);
  const share = divide(total, principal);
  check(
    equal(share, amount(m.labeledTerminalShare)) && decimal(share, 6) === m.labeledTerminalShareDecimal,
  );
  const seen = new Set<string>();
  let sum = ZERO;
  const terminals = list(m.terminals, 5000).map((x) => {
    const t = fields(
      x,
      "address label category source date labelSetId amountRaw share shareDecimal txCount firstBlock lastBlock",
    );
    const address = hex(t.address),
      value = amount(t.amountRaw, whole),
      r = divide(value, principal);
    check(
      !seen.has(address) &&
        value[0] > zero &&
        equal(r, amount(t.share)) &&
        decimal(r, 6) === t.shareDecimal,
    );
    seen.add(address);
    sum = add(sum, value);
    const citation = source(t.source),
      set = text(t.labelSetId),
      first = uint(t.firstBlock, 1);
    check(labels.has(set) && sources.has(citation));
    const category = text(t.category);
    check(
      ["exchange", "bridge", "mixer", "coinjoin", "sanctioned_service", "defi_pool"].includes(category),
    );
    return {
      address,
      value,
      citation,
      set,
      first,
      last: uint(t.lastBlock, first),
      category,
      label: text(t.label),
      date: date(t.date),
      count: uint(t.txCount, 1),
    };
  });
  check(equal(sum, total), "Terminal amounts do not reconcile");
  const gaps = fields(m.coverageGaps, buckets.slice(0, 5).join(" "), buckets[5]);
  const rows = buckets
    .filter((k) => Object.hasOwn(gaps, k))
    .map((k) => {
      const g = fields(gaps[k], "totalRaw", "accounts chains");
      const value = amount(g.totalRaw, whole);
      sum = add(sum, value);
      let subtotal = ZERO;
      const addresses = new Set<string>();
      const accounts = list(g.accounts ?? [], 50000).map((item) => {
        const a = fields(item, "address amountRaw", "txCount hop reason chain");
        const address = hex(a.address);
        check(!addresses.has(address), "Duplicate account in gap");
        addresses.add(address);
        const v = amount(a.amountRaw, whole);
        subtotal = add(subtotal, v);
        return {
          address,
          value: v,
          reason:
            a.reason !== undefined
              ? text(a.reason, 1024)
              : a.hop !== undefined
                ? "Hop " + uint(a.hop)
                : a.txCount !== undefined
                  ? uint(a.txCount) + " transactions"
                  : "",
        };
      });
      if (k !== "gas_fees" && k !== "out_of_coverage_chain") check(Array.isArray(g.accounts));
      if (Object.hasOwn(g, "accounts")) check(equal(subtotal, value), "Gap detail does not reconcile");
      return { key: k, value, accounts, chains: chains(g.chains ?? []) };
    });
  check(equal(sum, principal), "Conservation failed: credited value plus gaps differs from principal");
  return { total, rows, terminals };
}
function dual(v: Obj) {
  fields(
    v,
    "version reportSha256 sliceSha256 chainId asset seedPrincipalRaw seedTxCount maxHops filteredDustCount labelSetIds labelSources methods conserved",
    "haircutMode",
  );
  const h = header(v),
    principal = amount(v.seedPrincipalRaw, true);
  check(v.conserved === true && principal[0] > zero, "Conservation not established");
  uint(v.seedTxCount, 1);
  uint(v.maxHops, 1, 64);
  uint(v.filteredDustCount);
  const labels = new Set(list(v.labelSetIds).map((x) => text(x))),
    sources = new Set(list(v.labelSources).map(source));
  const m = fields(v.methods, "fifo haircut"),
    f = obj(m.fifo),
    c = obj(m.haircut);
  const fifo = method(f, "fifo", principal, labels, sources),
    hair = method(c, "haircut", principal, labels, sources);
  const mode = v.haircutMode ?? "exact";
  check(mode === "exact" || mode === "scaled");
  if (mode === "exact")
    check(
      !Object.hasOwn(c, "haircutMode") &&
        !Object.hasOwn(c, "haircutScale") &&
        !Object.hasOwn(c, "roundingDustSubWei") &&
        !Object.hasOwn(c, "roundingDustWei"),
    );
  if (mode === "scaled") {
    check(
      c.haircutMode === "scaled" &&
        c.haircutScale === "1000000000000000000" &&
        equal(
          divide(amount(c.roundingDustSubWei, true), amount(c.haircutScale, true)),
          amount(c.roundingDustWei),
        ),
    );
  }
  const references = new Map(fifo.terminals.map((t) => [t.address, t]));
  for (const t of hair.terminals) {
    const a = references.get(t.address);
    check(
      !a ||
        (a.label === t.label &&
          a.citation === t.citation &&
          a.set === t.set &&
          a.date === t.date &&
          a.category === t.category),
    );
  }
  const other = list(c.edges, 100000),
    first = list(f.edges, 100000);
  check(first.length === other.length);
  const edges = first.map((e, i) => {
    const row = obj(e),
      peer = obj(other[i]),
      keys = Object.keys(row);
    check(
      keys.length === Object.keys(peer).length &&
        keys.every((k) => Object.hasOwn(peer, k) && peer[k] === row[k]),
      "The two edge lists disagree",
    );
    return edge(row, h.asset);
  });
  return {
    ...h,
    kind: "dual" as const,
    hash: pin(v.reportSha256),
    principal,
    mode,
    fifo,
    hair,
    edges,
    demo: labels.has("SYNTHETIC DEMO") || h.chain === 31337,
  };
}
export type Dual = ReturnType<typeof dual>;

function metric(x: unknown) {
  const o = fields(x, "numerator denominator fraction percent", "matched missed meets50PctMilestone");
  const a = amount(o.numerator),
    b = amount(o.denominator);
  check(delta(b, a)[0] >= zero);
  return { pct: ratio(a, b, o.fraction, o.percent), a, b };
}
function scoredMethod(x: unknown, principal: Q) {
  const m = fields(
    x,
    "conserved accountingCheck labeledTerminalTotalRaw valueWeightedTerminalCoverage groundTruthTerminalCoverage endpointRecall intermediateClusterRecall coverageGaps terminalCount edgeCount",
    "firstTerminalBlockDelta",
  );
  const coverage = metric(m.valueWeightedTerminalCoverage);
  check(equal(coverage.b, principal) && equal(coverage.a, amount(m.labeledTerminalTotalRaw)));
  function split(item: unknown) {
    const p = fields(item, "overall nonCircular", "matchedOverall matchedNonCircular circularTerminals");
    const overall = metric(p.overall),
      independent = metric(p.nonCircular);
    check(equal(overall.b, independent.b) && delta(overall.a, independent.a)[0] >= zero);
    return { overall: overall.pct, independent: independent.pct, denominator: overall.b };
  }
  const truth = split(m.groundTruthTerminalCoverage),
    recall = split(m.endpointRecall);
  check(equal(truth.denominator, principal));
  const cluster = metric(m.intermediateClusterRecall);
  let sum = coverage.a;
  const gaps = fields(m.coverageGaps, buckets.slice(0, 5).join(" "), buckets[5]);
  for (const item of Object.values(gaps)) {
    const g = fields(item, "totalRaw shareOfPrincipal accountCount");
    const share = metric(g.shareOfPrincipal);
    uint(g.accountCount);
    check(equal(share.a, amount(g.totalRaw)) && equal(share.b, principal));
    sum = add(sum, share.a);
  }
  check(bool(m.accountingCheck) === equal(sum, principal), "Inconsistent accounting check");
  return {
    truth,
    recall,
    cluster: cluster.pct,
    coverage: coverage.pct,
    edgeCount: uint(m.edgeCount),
    conserved: bool(m.conserved),
    accounting: bool(m.accountingCheck),
    terminals: uint(m.terminalCount),
  };
}
function sanity(x: unknown) {
  if (x == null) return null;
  const s = fields(x, "url checks needsExplanation", "unit source referenceTotal tolerancePct");
  const checks = list(s.checks, 30).map((item) => {
    const c = fields(item, "metric observed expected deviationPercent tolerancePct withinTolerance");
    const expected = amount(c.expected),
      seen = amount(c.observed);
    const [n, d] = delta(expected, seen),
      abs: Q = [n < zero ? -n : n, d];
    const tol = uint(c.tolerancePct);
    check(expected[0] > zero && percent(abs, expected) === c.deviationPercent);
    const ok = bool(c.withinTolerance);
    check(ok === abs[0] * BigInt(100) * expected[1] <= BigInt(tol) * expected[0] * abs[1]);
    return { name: text(c.metric), deviation: text(c.deviationPercent), tol, ok };
  });
  check(bool(s.needsExplanation) === checks.some((c) => !c.ok));
  return { checks, url: source(s.url), flag: s.needsExplanation as boolean };
}
function score(v: Obj) {
  fields(
    v,
    "version scorecardSha256 incidentId chainId asset seedPrincipalRaw reportSha256 sliceSha256 circularity falseAttributionCount methods",
    "keySetId answerKeySha256 outOfCoverageChains falseAttributions externalSanity sampleAuditEdges sampleAuditRule reproduceCommand",
  );
  const h = header(v),
    principal = amount(v.seedPrincipalRaw, true);
  check(principal[0] > zero);
  const m = fields(v.methods, "fifo haircut"),
    fifo = scoredMethod(m.fifo, principal),
    hair = scoredMethod(m.haircut, principal);
  const c = fields(
    v.circularity,
    "circularLabelsDetected",
    "overlappingKeySetIds overlappingSources keySetId",
  );
  if (c.overlappingSources !== undefined) list(c.overlappingSources).forEach(source);
  if (v.answerKeySha256 != null) pin(v.answerKeySha256);
  const falseCount = uint(v.falseAttributionCount);
  if (v.falseAttributions != null) check(list(v.falseAttributions).length === falseCount);
  const sample = list(v.sampleAuditEdges ?? [], 30).map((x) => edge(x, h.asset));
  check(sample.length <= fifo.edgeCount);
  return {
    ...h,
    kind: "score" as const,
    hash: pin(v.scorecardSha256),
    report: pin(v.reportSha256),
    principal,
    id: text(v.incidentId),
    fifo,
    hair,
    circular: bool(c.circularLabelsDetected),
    falseCount,
    sample,
    outside: chains(v.outOfCoverageChains ?? []),
    sanity: sanity(v.externalSanity),
  };
}
function pct(x: unknown) {
  if (x === null) return "N/A";
  const s = text(x);
  check(/^(?:100\.0000|(?:0|[1-9]\d?)\.\d{4})%$/.test(s));
  return s;
}
function pair(x: unknown, p: unknown) {
  if (x === null) {
    check(p === null);
    return "N/A";
  }
  const q = amount(x);
  check(q[0] <= q[1] && percent(q, [one, one], 4) === pct(p));
  return text(p);
}
function arena(v: Obj) {
  const entries = list(v.entries, 2000).map((x) => {
    const r = fields(
      x,
      "incidentId window chainId asset sliceSha256 reportSha256 scorecardSha256 fifoCoveragePct fifoCoverageFraction haircutCoveragePct haircutCoverageFraction fifoConserved haircutConserved clusterRecallPct clusterRecallFraction clusterMatchedCount clusterTotalCount falseAttributionCount circularLabelsDetected fifoUnservedRpcPct haircutUnservedRpcPct outOfCoverageChains",
      "answerKeySha256 nonCircularGtRecallPct nonCircularGtRecallFraction nonCircularGtCoveragePct firstTerminalBlockDelta externalSanityNeedsExplanation auditSampleCount wallMs",
    );
    const matched = uint(r.clusterMatchedCount),
      total = uint(r.clusterTotalCount);
    check(matched <= total);
    if (r.answerKeySha256 != null) pin(r.answerKeySha256);
    if (r.nonCircularGtRecallPct !== undefined)
      pair(r.nonCircularGtRecallFraction, r.nonCircularGtRecallPct);
    if (r.nonCircularGtCoveragePct !== undefined) pct(r.nonCircularGtCoveragePct);
    const recall = ratio(
      [BigInt(matched), one],
      [BigInt(total), one],
      r.clusterRecallFraction,
      r.clusterRecallPct,
    );
    const fifoOk = bool(r.fifoConserved),
      hairOk = bool(r.haircutConserved);
    return {
      ...header(r),
      report: pin(r.reportSha256),
      card: pin(r.scorecardSha256),
      id: text(r.incidentId),
      window: text(r.window),
      wall: r.wallMs === undefined ? null : uint(r.wallMs),
      conserved: fifoOk && hairOk,
      fifo: pair(r.fifoCoverageFraction, r.fifoCoveragePct),
      hair: pair(r.haircutCoverageFraction, r.haircutCoveragePct),
      matched,
      total,
      recall,
      falseCount: uint(r.falseAttributionCount),
      circular: bool(r.circularLabelsDetected),
      rpc: [pct(r.fifoUnservedRpcPct), pct(r.haircutUnservedRpcPct)],
      outside: chains(r.outOfCoverageChains),
    };
  });
  check(
    entries.length === uint(v.entryCount, 1) &&
      entries.reduce((s, e) => s + e.falseCount, 0) === uint(v.totalFalseAttributions) &&
      entries.some((e) => e.circular) === v.anyCircularLabels &&
      entries.every((e) => e.conserved) === v.allConserved,
  );
  uint(v.budgetMs);
  if (v.withinBudget !== undefined) bool(v.withinBudget);
  if (v.passedIntegrityGates !== undefined) bool(v.passedIntegrityGates);
  if (v.totalWallMs !== undefined) uint(v.totalWallMs);
  return { kind: "arena" as const, entries, hash: pin(v.arenaScorecardSha256) };
}
export async function verify(input: unknown) {
  const v = obj(input);
  check(
    Object.hasOwn(v, "version") && typeof v.version === "string" && kinds.includes(v.version),
    "Unsupported evidence version",
  );
  let body: Obj, expected: string;
  if (v.version === "arena-scorecard/1") {
    const keys =
      "version entryCount totalFalseAttributions anyCircularLabels allConserved budgetMs entries";
    fields(v, keys + " arenaScorecardSha256", "totalWallMs withinBudget passedIntegrityGates");
    expected = pin(v.arenaScorecardSha256);
    // arena_runner hashes the stable projection, excluding all timing and gate results.
    body = Object.fromEntries(keys.split(" ").map((k) => [k, v[k]]));
    body.entries = list(v.entries, 2000).map((x) => {
      const row = { ...obj(x) };
      delete row.wallMs;
      return row;
    });
  } else {
    const key = v.version === "dual-trace-report/1" ? "reportSha256" : "scorecardSha256";
    expected = pin(v[key]);
    body = { ...v };
    delete body[key];
    if (key === "scorecardSha256") delete body.reproduceCommand;
  }
  check(
    (await digest(body)) === expected,
    "SHA-256 mismatch. File contents differ from the embedded pin.",
  );
  if (v.version === "dual-trace-report/1") return dual(v);
  if (v.version === "arena-scorecard/1") return arena(v);
  return score(v);
}
export type Artifact = Awaited<ReturnType<typeof verify>>;
