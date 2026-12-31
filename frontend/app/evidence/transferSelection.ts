import type { Dual, Edge } from "./dual";

export type TransferFilter = {
  query: string;
  direction: "either" | "address" | "from" | "to";
  differences: boolean;
  hop: number | null;
};

export const initialFilter: TransferFilter = {
  query: "",
  direction: "either",
  differences: false,
  hop: null,
};

// Verified amounts may be unreduced fractions. Compare exactly once per report.
export function differingEdges(items: Edge[]) {
  return new Set(items.filter(({ fifo, hair }) => {
    if (!hair.includes("/")) return fifo !== hair;
    const [n, d] = hair.split("/");
    return BigInt(fifo) * BigInt(d) !== BigInt(n);
  }));
}

export function selectTransfers(items: Edge[], differing: Set<Edge>, filter: TransferFilter) {
  const q = filter.query.trim().toLowerCase();
  const rows: Edge[] = [];
  const hops = new Map<number, number>();
  const transactions = new Set<string>();
  let firstBlock = Infinity;
  let lastBlock = -Infinity;
  let differences = 0;
  for (const item of items) {
    if (filter.differences && !differing.has(item)) continue;
    if (q) {
      const match = filter.direction === "from" || filter.direction === "to"
        ? item[filter.direction].includes(q)
        : item.from.includes(q) || item.to.includes(q)
          || (filter.direction === "either" && item.tx.includes(q));
      if (!match) continue;
    }
    // Preserve the distribution when drilling into a single hop.
    hops.set(item.hop, (hops.get(item.hop) ?? 0) + 1);
    if (filter.hop !== null && item.hop !== filter.hop) continue;
    rows.push(item);
    transactions.add(item.tx);
    if (differing.has(item)) differences++;
    firstBlock = Math.min(firstBlock, item.block);
    lastBlock = Math.max(lastBlock, item.block);
  }
  return {
    rows, differences, transactions: transactions.size,
    blocks: rows.length ? [firstBlock, lastBlock] : null,
    hops: [...hops.entries()].sort(([a], [b]) => a - b),
  };
}

export function selectionDocument(report: Dual, filter: TransferFilter, rows: Edge[]) {
  return {
    version: "transfer-selection/1",
    notice: "Derived review copy. The source digest covers the original report only. Do not sum transfers across hops.",
    source: {
      reportSha256: report.hash, sliceSha256: report.slice, chainId: report.chain,
      asset: report.asset, synthetic: report.demo, haircutMode: report.mode,
      totalTransfers: report.edges.length,
    },
    filter,
    transfers: rows.map(({ fifo, hair, gross, index, op, ...edge }) => ({
      ...edge, txIndex: index, raw: gross, fifoTaintedRaw: fifo,
      haircutTaintedFraction: hair, ...(op ? { routerOperation: op } : {}),
    })),
  };
}
