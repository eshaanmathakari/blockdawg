import type { Dag, DagNode } from "./dag-types";

export type Point = { x: number; y: number };
const CHAIN_ORDER = [1, 42161, 8453, 137, 56];
export function layoutDag(
  dag: Dag,
  width = 1100,
  height = 620,
): Map<string, Point> {
  const lanes = [...new Set(dag.nodes.map((n) => n.chain_id))].sort(
    (a, b) => CHAIN_ORDER.indexOf(a) - CHAIN_ORDER.indexOf(b),
  );
  const groups = new Map<number, DagNode[]>();
  for (const n of dag.nodes) {
    const l = n.layer ?? n.hop_min ?? 0;
    const g = groups.get(l) ?? [];
    g.push(n);
    groups.set(l, g);
  }
  const layers = [...groups.keys()].sort((a, b) => a - b);
  const layerById = new Map(
    dag.nodes.map((n) => [n.node_id, n.layer ?? n.hop_min ?? 0]),
  );
  const rank = new Map<string, number>();
  const refreshRanks = () => {
    for (const key of layers)
      (groups.get(key) ?? []).forEach((n, i) => rank.set(n.node_id, i));
  };
  refreshRanks();
  // Barycentric sweeps reorder each chain lane around already placed neighbors.
  // Stable address tie-breaks keep the result deterministic across replays.
  for (let sweep = 0; sweep < 4; sweep++) {
    for (const [layerIndex, key] of layers.slice(1).entries()) {
      const priorLayer = layers[layerIndex]!;
      const group = groups.get(key)!;
      group.sort((a, b) => {
        const lane = lanes.indexOf(a.chain_id) - lanes.indexOf(b.chain_id);
        if (lane) return lane;
        const score = (node: DagNode) => {
          const ns = dag.edges
            .flatMap((e) => {
              if (
                e.target_node_id === node.node_id &&
                layerById.get(e.source_node_id) === priorLayer
              )
                return [rank.get(e.source_node_id)];
              if (
                e.source_node_id === node.node_id &&
                layerById.get(e.target_node_id) === priorLayer
              )
                return [rank.get(e.target_node_id)];
              return [];
            })
            .filter((x): x is number => x !== undefined);
          return ns.length
            ? ns.reduce((x, y) => x + y, 0) / ns.length
            : Number.POSITIVE_INFINITY;
        };
        return score(a) - score(b) || a.address.localeCompare(b.address);
      });
      refreshRanks();
    }
  }
  const out = new Map<string, Point>();
  const x0 = 86,
    x1 = Math.max(x0 + 180, width - 60),
    y0 = 54,
    y1 = Math.max(y0 + 180, height - 50);
  for (let li = 0; li < layers.length; li++) {
    const nodes = groups.get(layers[li]!)!;
    nodes.sort(
      (a, b) =>
        lanes.indexOf(a.chain_id) - lanes.indexOf(b.chain_id) ||
        a.address.localeCompare(b.address),
    );
    nodes.forEach((n) => {
      const lane = Math.max(0, lanes.indexOf(n.chain_id));
      const laneH = (y1 - y0) / Math.max(1, lanes.length);
      const stack = nodes.filter((x) => x.chain_id === n.chain_id);
      const si = stack.indexOf(n);
      out.set(n.node_id, {
        x:
          layers.length < 2
            ? (x0 + x1) / 2
            : x0 + (li * (x1 - x0)) / (layers.length - 1),
        y: y0 + lane * laneH + (laneH * (si + 1)) / (stack.length + 1),
      });
    });
  }
  return out;
}
