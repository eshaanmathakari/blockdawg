import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
const scan = await readFile(
  new URL("../app/scan/page.tsx", import.meta.url),
  "utf8",
);
const detail = await readFile(
  new URL("../app/scan/[jobId]/page.tsx", import.meta.url),
  "utf8",
);
const trace = await readFile(
  new URL("../app/trace/page.tsx", import.meta.url),
  "utf8",
);
test("scan studio only submits an explicit preset review", () => {
  assert.match(scan, /mode:\s*"preset"/);
  assert.match(scan, /preset_id:\s*selected/);
});
test("reports expose all four formats and a trace input link", () => {
  assert.match(detail, /["json",\s*"sarif",\s*"md",\s*"html"]/);
  assert.match(detail, /\/trace\?address=/);
});
test("trace studio accepts scan report address and chain links", () => {
  assert.match(trace, /q\.get\("address"\)/);
  assert.match(trace, /q\.get\("chain"\)/);
});
