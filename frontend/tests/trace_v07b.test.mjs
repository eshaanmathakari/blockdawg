import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import {
  edgeLabel,
  protocol,
  bridgeRoute,
  explorer,
  verifyCard,
} from "../app/trace/presentation.ts";

test("only verified DEX metadata yields an asset conversion pill", () => {
  const edge = { asset_symbol: "WETH", leg_type: "dex_swap" };
  assert.equal(edgeLabel(edge), "");
  edge.metadata = { protocol: "uniswap_v3", asset_out_symbol: "USDC" };
  assert.equal(edgeLabel(edge), "Uniswap V3 · WETH → USDC");
});

test("bridge labels and routes require the matching protocol and correlation ID", () => {
  assert.deepEqual(
    ["across-v3", "cctp-v1", "layerzero-oft-v2", "thorchain"].map(protocol),
    ["Across V3", "CCTP", "LayerZero OFT", "THORChain"],
  );
  const src = {
    chain_id: 1,
    leg_type: "bridge_out",
    bridge_protocol: "cctp-v1",
    bridge_correlation_id: "0:6:2",
  };
  const dst = { ...src, leg_type: "bridge_in", chain_id: 8453 };
  assert.deepEqual(
    bridgeRoute(
      {
        edges: [
          src,
          { ...dst, bridge_correlation_id: "different" },
          { ...dst, bridge_protocol: "other" },
        ],
      },
      src,
    ),
    ["Ethereum", "Unresolved"],
  );
  assert.deepEqual(bridgeRoute({ edges: [src, dst] }, dst), [
    "Ethereum",
    "Base",
  ]);
});

test("explorer links require a full transaction hash on a known chain", () => {
  const hash = "0x" + "a".repeat(64);
  assert.equal(explorer(8453, hash), "https://basescan.org/tx/" + hash);
  assert.equal(explorer(5, hash), undefined);
  assert.equal(explorer(1, hash + "?x=1"), undefined);
});

test("canonical scorecard verification detects modified rows and mismatched collection pins", async () => {
  const sha = (x) =>
    createHash("sha256").update(JSON.stringify(x)).digest("hex");
  const a = [{ id: "α" }],
    b = [{ id: "synthetic" }];
  const body = {
    historical_verified_tapes: a,
    historical_verified_tapes_sha256: sha(a),
    synthetic_scenarios: b,
    synthetic_scenarios_sha256: sha(b),
  };
  const card = { content_sha256: sha(body), ...body };
  assert.equal(await verifyCard(card), true);
  card.synthetic_scenarios[0].id = "forged";
  assert.equal(await verifyCard(card), false);
  assert.equal(await verifyCard({ ...body, content_sha256: sha(body) }), false);
});
