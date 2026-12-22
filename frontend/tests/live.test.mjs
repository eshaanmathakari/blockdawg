import test from "node:test";
import assert from "node:assert/strict";

import {
  LiveApiError,
  buildOfflineDemoIncident,
  buildOfflineDemoScan,
  buildWatchlistSeedPayload,
  createIncident,
  fetchIncidentEvents,
  formatApiError,
  getIncident,
  listIncidents,
  parseSseChunk,
  replaySlice,
  scanSourceCode,
  startLiveIncident,
} from "../app/components/LiveApiClient.ts";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("parseSseChunk parses complete frames, CRLF, comments, and retains trailing partial frame", () => {
  const chunk = [
    ": heartbeat",
    "id: 1\r\nevent: incident_created\r\ndata: {\"chain_id\":1}",
    "id: 2\nevent: bridge_correlated\ndata: {\"matched\":1}",
    "id: 3\nevent: partial\ndata: {\"incomplete\":",
  ].join("\n\n");

  const { events, rest } = parseSseChunk(chunk);
  assert.equal(events.length, 2);
  assert.equal(events[0].id, "1");
  assert.equal(events[0].event, "incident_created");
  assert.deepEqual(events[0].json, { chain_id: 1 });
  assert.equal(events[1].id, "2");
  assert.equal(events[1].event, "bridge_correlated");
  assert.deepEqual(events[1].json, { matched: 1 });
  assert.match(rest, /incomplete/);
});

test("LiveApiClient calls expected v2 endpoints and parses SSE responses", async () => {
  const seen = [];
  const mockFetch = async (url, init = {}) => {
    seen.push({ url, method: init.method || "GET", body: init.body });
    if (url.endsWith("/api/v2/incidents") && init.method === "POST") {
      return jsonResponse({ incident_id: "inc-1", status: "active", manifest_pin: "a".repeat(64) });
    }
    if (url.endsWith("/api/v2/incidents/live") && init.method === "POST") {
      return jsonResponse({ incident_id: "inc-live", status: "active", manifest_pin: "b".repeat(64) });
    }
    if (url.endsWith("/api/v2/incidents") && init.method === "GET") {
      return jsonResponse({ count: 1, incidents: [{ incident_id: "inc-1" }] });
    }
    if (url.endsWith("/api/v2/incidents/inc-1") && init.method === "GET") {
      return jsonResponse({ incident_id: "inc-1", status: "active" });
    }
    if (url.includes("/api/v2/incidents/inc-1/events?since=2")) {
      return new Response("id: 3\nevent: bridge_matched\ndata: {\"ok\":true}\n\n", {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    }
    if (url.endsWith("/api/v2/incidents/replay-slice") && init.method === "POST") {
      return jsonResponse({ incident: { incident_id: "inc-slice" }, scorecard: { endpointF1: 1 } });
    }
    if (url.endsWith("/api/v2/scan") && init.method === "POST") {
      return jsonResponse(buildOfflineDemoScan());
    }
    return new Response("not found", { status: 404 });
  };

  const opts = { baseUrl: "https://api.example.test/", fetchImpl: mockFetch };
  const created = await createIncident(
    { chain_id: 1, seed: { tx: "0x" + "1".repeat(64), asset: "ETH", raw: "10", recipient: "0x" + "2".repeat(40) } },
    opts,
  );
  assert.equal(created.incident_id, "inc-1");

  const live = await startLiveIncident({ chain_id: 8453 }, opts);
  assert.equal(live.incident_id, "inc-live");

  const listed = await listIncidents(opts);
  assert.equal(listed.count, 1);

  const fetched = await getIncident("inc-1", opts);
  assert.equal(fetched.incident_id, "inc-1");

  const events = await fetchIncidentEvents("inc-1", 2, opts);
  assert.equal(events.length, 1);
  assert.equal(events[0].event, "bridge_matched");
  assert.deepEqual(events[0].json, { ok: true });

  const replayed = await replaySlice({ version: "blockchain-slice/1" }, opts);
  assert.equal(replayed.scorecard.endpointF1, 1);

  const scan = await scanSourceCode({ source: "pragma solidity ^0.8.0;", file_path: "A.sol" }, opts);
  assert.equal(scan.report.version, "scan-report/1");
  assert.equal(seen[0].url, "https://api.example.test/api/v2/incidents");
});

test("LiveApiClient handles HTTP and offline network errors cleanly", async () => {
  await assert.rejects(
    () =>
      getIncident("missing", {
        baseUrl: "http://127.0.0.1:9999",
        fetchImpl: async () => jsonResponse({ detail: "Incident not found" }, 404),
      }),
    (err) => err instanceof LiveApiError && err.status === 404 && !err.offline && /Incident not found/.test(err.message),
  );

  await assert.rejects(
    () =>
      listIncidents({
        baseUrl: "http://127.0.0.1:9999",
        fetchImpl: async () => {
          throw new TypeError("fetch failed");
        },
      }),
    (err) => err instanceof LiveApiError && err.offline && /offline/i.test(formatApiError(err)),
  );
});

test("buildWatchlistSeedPayload bridges scanner WatchlistEntry into incident seed", () => {
  const demoScan = buildOfflineDemoScan();
  const entry = demoScan.watchlist.entries[0];
  const payload = buildWatchlistSeedPayload(entry, {
    rawAmount: "5000000000000000000",
    blockNumber: 21895005,
    scanReportPin: demoScan.report.report_sha256,
  });

  assert.equal(payload.chain_id, 1);
  assert.equal(payload.finality_mode, "provisional");
  assert.equal(payload.seed.recipient, entry.address);
  assert.equal(payload.seed.raw, "5000000000000000000");
  assert.equal(payload.seed.blockNumber, 21895005);
  assert.equal(payload.scan_report_pin, demoScan.report.report_sha256);
  assert.equal(payload.watchlist.entries.length, 1);

  const demoIncident = buildOfflineDemoIncident();
  assert.equal(demoIncident.version, "incident-record/1");
  assert.ok(demoIncident.events.length >= 3);
});
