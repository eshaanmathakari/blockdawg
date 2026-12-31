import test from "node:test";
import assert from "node:assert/strict";
import { layoutDag } from "../lib/dag-layout.ts";

const node = (id, chain_id, layer, address = `0x${id}`) => ({
  node_id: id,
  entity_id: id,
  chain_id,
  address,
  layer,
  hop_min: layer,
  hop_max: layer,
  label: id,
  entity_class: "unlabelled",
  expandable: false,
});

test("trace DAG layout is deterministic and preserves flow layers", () => {
  const dag = {
    nodes: [node("a", 1, 0), node("b", 1, 1), node("c", 42161, 1)],
    edges: [
      { source_node_id: "a", target_node_id: "b" },
      { source_node_id: "a", target_node_id: "c" },
    ],
  };
  const first = layoutDag(dag);
  const second = layoutDag(dag);
  assert.deepEqual([...first], [...second]);
  assert.ok(first.get("a").x < first.get("b").x);
  assert.ok(first.get("a").x < first.get("c").x);
});
