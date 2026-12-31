import { useDeferredValue, useMemo, useState, type ReactNode } from "react";
import { Download } from "lucide-react";
import type { Dual, Edge } from "./dual";
import {
  differingEdges, initialFilter, selectTransfers, selectionDocument, type TransferFilter,
} from "./transferSelection";

function download(report: Dual, filter: TransferFilter, rows: Edge[]) {
  const json = JSON.stringify(selectionDocument(report, filter, rows));
  const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "transfers-" + report.hash.slice(0, 12) + ".json";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

export default function TransferInspector({ report, filter, onChange, children }: {
  report: Dual;
  filter: TransferFilter;
  onChange: (next: TransferFilter) => void;
  children: (rows: Edge[], differences: Set<Edge>, key: string) => ReactNode;
}) {
  const [failed, setFailed] = useState(false);
  const differences = useMemo(() => differingEdges(report.edges), [report]);
  const deferred = useDeferredValue(filter);
  const { rows, transactions, blocks, hops, differences: changed } = useMemo(
    () => selectTransfers(report.edges, differences, deferred), [report, differences, deferred],
  );
  const max = Math.max(1, ...hops.map(([, count]) => count));
  const busy = deferred !== filter;

  return (
    <section aria-labelledby="transfer-title" aria-busy={busy}>
      <h2 tabIndex={-1} id="transfer-title">Transfer inspector</h2>
      <p>Values are raw base units. Several hops can carry the same principal. Do not sum these rows.</p>
      <div className="transferFilters">
        <div className="transferSearch">
          <select
            aria-label="Search field"
            value={filter.direction}
            onChange={(e) => onChange({ ...filter, hop: null, direction: e.target.value as TransferFilter["direction"] })}
          >
            <option value="either">Any address or transaction</option>
            <option value="address">Either address</option>
            <option value="from">From address</option>
            <option value="to">To address</option>
          </select>
          <input className="search" aria-label="Search by address or transaction" type="search"
            placeholder={filter.direction === "either" ? "Filter by address or transaction hash" : "Filter by address"}
            value={filter.query} maxLength={66}
            onChange={(e) => onChange({ ...filter, query: e.target.value, hop: null })} />
          <button onClick={() => onChange(initialFilter)}>Reset filters</button>
        </div>
        {filter.query.length > 28 && <code className="fullQuery">{filter.query}</code>}
        <label>
          <input type="checkbox" checked={filter.differences}
            onChange={(e) => onChange({ ...filter, hop: null, differences: e.target.checked })} />
          {" "}Only transfers where FIFO and Haircut differ
        </label>
        {hops.length > 0 && (
          <div className="hopList" role="group" aria-label="Transfer counts by hop">
            <button aria-pressed={filter.hop === null} onClick={() => onChange({ ...filter, hop: null })}>
              All hops
            </button>
            {hops.map(([hop, count]) => (
              <button key={hop} aria-pressed={filter.hop === hop}
                onClick={() => onChange({ ...filter, hop })}>
                Hop {hop} · <strong>{count}</strong>
                <span aria-hidden="true" style={{ width: (count / max * 100) + "%" }} />
              </button>
            ))}
          </div>
        )}
        <div className="transferSummary">
          <div role="status">
            <strong>{rows.length} of {report.edges.length} transfers</strong>
            {" · "}{transactions} unique tx · {changed} with different allocations
            {blocks && <small>Blocks {blocks[0]}–{blocks[1]}</small>}
          </div>
          <button disabled={busy || !rows.length} onClick={() => {
            try {
              download(report, deferred, rows);
              setFailed(false);
            } catch {
              setFailed(true);
            }
          }}><Download size={14} aria-hidden="true" /> Export matches as JSON</button>
        </div>
        {failed && <p role="alert">Could not export. Try narrowing the selection.</p>}
      </div>
      <div className="transferResults">
        {children(rows, differences, JSON.stringify(deferred))}
      </div>
    </section>
  );
}
