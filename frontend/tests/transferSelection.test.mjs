import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verify } from "../app/evidence/dual.ts";
import {
  differingEdges, initialFilter, selectTransfers, selectionDocument,
} from "../app/evidence/transferSelection.ts";

const report = await verify(JSON.parse(readFileSync(
  new URL("../app/evidence/synthetic-demo.json", import.meta.url), "utf8",
)));
const [first, second, third] = report.edges;
const select = (items, filters) => selectTransfers(
  items, differingEdges(items), { ...initialFilter, ...filters },
);

test("pivots search addresses only, even if a tx hash starts with an address", () => {
  const other = { ...second, tx: first.to + "0".repeat(24) };
  const query = " " + first.to.toUpperCase() + " ";
  assert.deepEqual(select([first, other], { query, direction: "address" }).rows, [first]);
  assert.equal(select([first, other], { query }).rows.length, 2);
  assert.equal(select(report.edges, { query, direction: "from" }).rows.length, 0);
  assert.deepEqual(select(report.edges, { query, direction: "to" }).rows, [first]);
  assert.deepEqual(select(report.edges, { query: first.tx }).rows, [first]);
});

test("compare fractions exactly, even beyond safe integers and with unreduced ratios", () => {
  const equal = { ...first, hair: "120/2" };
  const large = { ...second, fifo: "9007199254740992", hair: "18014398509481985/2" };
  const result = select([equal, large], { differences: true });
  assert.deepEqual(result.rows, [large]);
  assert.equal(result.differences, 1);
});

test("counts transfers separately from transactions, keeping other hops available", () => {
  const other = { ...second, tx: first.tx, hop: 2 };
  const rows = [third, other, first];
  const all = select(rows, {});
  assert.equal(all.transactions, 2);
  assert.deepEqual(all.blocks, [first.block, third.block]);
  const one = select(rows, { hop: 2 });
  assert.deepEqual(one.hops, [[1, 2], [2, 1]]);
  assert.deepEqual(one.rows, [other]);
  assert.equal(select(rows, { query: "missing" }).blocks, null);
});

test("export preserves selection order across pages, raw fields and source limitations", () => {
  const rows = Array.from({ length: 51 }, (_, i) => ({ ...first, index: i }));
  const filter = { ...initialFilter, differences: true };
  const copy = JSON.parse(JSON.stringify(selectionDocument({ ...report, edges: rows }, filter, rows)));
  assert.equal(copy.source.synthetic, true);
  assert.equal(copy.source.reportSha256, report.hash);
  assert.equal(copy.source.sliceSha256, report.slice);
  assert.equal(copy.transfers[50].txIndex, 50);
  assert.equal(copy.transfers[50].haircutTaintedFraction, first.hair);
  assert.deepEqual(copy.filter, filter);
  assert.equal(copy.version, "transfer-selection/1");
});
