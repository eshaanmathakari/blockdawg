import type { Dag, DagEdge, Scorecard } from "../../lib/dag-types";
const names: Record<string, string> = {
  uniswap_v2: "Uniswap V2",
  uniswap_v3: "Uniswap V3",
  curve: "Curve",
  curve_underlying: "Curve",
  balancer_v2: "Balancer V2",
  "across-v3": "Across V3",
  across_v3: "Across V3",
  "cctp-v1": "CCTP",
  cctp: "CCTP",
  "layerzero-oft-v2": "LayerZero OFT",
  layerzero_oft: "LayerZero OFT",
  thorchain: "THORChain",
};
export const bridgeNames = ["Across V3", "CCTP", "LayerZero OFT", "THORChain"];
export const protocol = (key: string) =>
  Object.hasOwn(names, key) ? names[key] : key;
export const chainName = (id: number) =>
  ({
    1: "Ethereum",
    42161: "Arbitrum",
    8453: "Base",
    137: "Polygon",
    56: "BNB",
  })[id] || "Chain " + id;
export function explorer(id: number, hash: string) {
  const host = {
    1: "etherscan.io",
    42161: "arbiscan.io",
    8453: "basescan.org",
    137: "polygonscan.com",
    56: "bscscan.com",
  }[id];
  return host && /^0x[0-9a-f]{64}$/i.test(hash)
    ? "https://" + host + "/tx/" + hash
    : undefined;
}
export function edgeLabel(edge: DagEdge) {
  if (edge.leg_type === "dex_swap" && edge.metadata)
    return (
      protocol(edge.metadata.protocol) +
      " · " +
      edge.asset_symbol +
      " → " +
      edge.metadata.asset_out_symbol
    );
  return edge.bridge_protocol ? protocol(edge.bridge_protocol) : "";
}
export function bridgeRoute(dag: Dag, edge: DagEdge) {
  const same = dag.edges.filter(
    (x) =>
      x.bridge_protocol === edge.bridge_protocol &&
      edge.bridge_correlation_id &&
      x.bridge_correlation_id === edge.bridge_correlation_id,
  );
  const source = same.find((x) => x.leg_type === "bridge_out"),
    dest = same.find((x) => x.leg_type === "bridge_in");
  return [
    source ? chainName(source.chain_id) : "Unknown",
    dest ? chainName(dest.chain_id) : "Unresolved",
  ];
}
function canonical(x: unknown): string {
  if (Array.isArray(x)) return "[" + x.map(canonical).join(",") + "]";
  if (x && typeof x === "object")
    return (
      "{" +
      Object.entries(x)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([k, v]) => JSON.stringify(k) + ":" + canonical(v))
        .join(",") +
      "}"
    );
  return JSON.stringify(x);
}
async function sha(x: unknown) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical(x)),
  );
  return Array.from(new Uint8Array(digest), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
}
export async function verifyCard(card: Scorecard) {
  const { content_sha256, ...body } = card;
  return (
    (await sha(body)) === content_sha256 &&
    (await sha(card.historical_verified_tapes)) ===
      card.historical_verified_tapes_sha256 &&
    (await sha(card.synthetic_scenarios)) === card.synthetic_scenarios_sha256
  );
}
