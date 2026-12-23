import { useDeferredValue, useMemo, useState, type ReactNode } from "react";
import { Check, Copy, ExternalLink } from "lucide-react";
import { ZERO, delta, percent, raw, type Q, type Artifact, type Dual, type Edge } from "./dual";
import demo from "./synthetic-demo.json";
import "./arena.css";

const compact = (x: string) => x.slice(0, 9) + "…" + x.slice(-6);
const gaps: Record<string, string> = {
  unserved_by_rpc: "Unserved history",
  unknown_service: "Unknown service",
  still_in_wallet: "Wallet residual",
  hop_limit: "Hop limit",
  gas_fees: "Gas fees",
  out_of_coverage_chain: "Outside chain coverage",
};
const explorers = new Map([
  [1, "etherscan.io"],
  [56, "bscscan.com"],
  [137, "polygonscan.com"],
  [8453, "basescan.org"],
  [42161, "arbiscan.io"],
]);

function Hash({ value, chain }: { value: string; chain?: number }) {
  const [status, set] = useState("");
  const host = chain && explorers.get(chain);
  return (
    <span className="digest">
      <code title={value}>
        {host ? (
          <a href={"https://" + host + "/tx/" + value} target="_blank" rel="noopener noreferrer">
            {compact(value)} ↗
          </a>
        ) : (
          compact(value)
        )}
      </code>
      <button
        aria-label={"Copy " + value}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            set("Copied");
          } catch {
            set("Select below");
          }
        }}
      >
        {status === "Copied" ? <Check size={14} /> : <Copy size={14} />}
      </button>
      <span aria-live="polite">{status}</span>
      {status === "Select below" && <code>{value}</code>}
    </span>
  );
}
function Pin({ label, value }: { label: string; value: string }) {
  return (
    <div>
      {label} <Hash value={value} />
      <details>
        <summary>Full digest</summary>
        <code>{value}</code>
      </details>
    </div>
  );
}
function Pages<T>({
  items,
  draw,
  columns,
}: {
  items: T[];
  draw: (row: T, i: number) => ReactNode;
  columns: string[];
}) {
  const [start, setStart] = useState(0);
  const i = start >= items.length ? 0 : start;
  return (
    <>
      {items.length > 50 && (
        <div className="toolbar">
          <span>
            {i + 1}–{Math.min(items.length, i + 50)} of {items.length}
          </span>
          <button disabled={!i} onClick={() => setStart(i - 50)}>
            Previous
          </button>
          <button disabled={i + 50 >= items.length} onClick={() => setStart(i + 50)}>
            Next
          </button>
        </div>
      )}
      {!items.length ? (
        <p>No rows in this selection.</p>
      ) : (
        <div className="scroll" tabIndex={0}>
          <table>
            <thead>
              <tr>
                {columns.map((h) => (
                  <th key={h}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {items.slice(i, i + 50).map((r, j) => (
                <tr key={i + j}>{draw(r, i + j)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
function diff(a: Q, b: Q) {
  const n = delta(b, a);
  return (n[0] > BigInt(0) ? "+" : "") + raw(n);
}
function Bar({ v, p, secondary = false }: { v: Q; p: Q; secondary?: boolean }) {
  return (
    <div className={"track" + (secondary ? " secondary" : "")}>
      <div style={{ width: percent(v, p, 6) }} />
    </div>
  );
}
function Edges({ items, chain, audit = false }: { items: Edge[]; chain: number; audit?: boolean }) {
  const [filter, setFilter] = useState("");
  const q = useDeferredValue(filter.trim().toLowerCase());
  const rows = useMemo(
    () => (q ? items.filter((e) => e.tx.includes(q) || e.from.includes(q) || e.to.includes(q)) : items),
    [q, items],
  );
  return (
    <section>
      <h2>
        {audit ? "Human audit checklist" : "Transfer inspector"} · {items.length}
      </h2>
      {audit ? (
        <p>
          {items.length ? "Up to 30 edges sampled by the producer." : "No audit edges supplied."} Check
          each transfer against its source. This file alone cannot verify the draw or the full graph.
          Checks reset on reload.
        </p>
      ) : (
        <>
          <p>
            Values are raw base units. A transfer can carry the same principal across several hops. Do
            not sum these rows.
          </p>
          <input
            className="search"
            aria-label="Search by address or transaction"
            placeholder="Filter by address or transaction hash"
            value={filter}
            maxLength={66}
            onChange={(e) => setFilter(e.target.value)}
          />
        </>
      )}
      <Pages
        key={q}
        items={rows}
        columns={[
          ...(audit ? ["Review"] : []),
          "Transaction",
          "Block · position",
          "From → To",
          "Gross",
          "FIFO",
          "Haircut",
          "Hop",
        ]}
        draw={(e, i) => (
          <>
            {audit && (
              <td>
                <input aria-label={"Check sample " + (i + 1)} type="checkbox" />
              </td>
            )}
            <td>
              <Hash value={e.tx} chain={chain} />
              {e.op && (
                <div>
                  <span className="tag">{e.op}</span>
                </div>
              )}
            </td>
            <td>
              {e.block} · {e.index}
              <small>{e.location}</small>
            </td>
            <td>
              <Hash value={e.from} />
              <br />→ <Hash value={e.to} />
            </td>
            <td>{e.gross}</td>
            <td>{e.fifo}</td>
            <td>{e.hair}</td>
            <td>{e.hop}</td>
          </>
        )}
      />
    </section>
  );
}
function DualReportView({ d }: { d: Dual }) {
  const sides = [d.fifo, d.hair];
  const [left, right] = sides.map((m) => new Map(m.terminals.map((t) => [t.address, t])));
  const destinations = Array.from(new Set([...left.keys(), ...right.keys()]));
  return (
    <>
      <div className="tags">
        <span className="verified">✓ Both totals conserved</span>
        <span>
          Chain {d.chain} · {d.asset}
        </span>
        <span>Haircut · {d.mode}</span>
      </div>
      {d.demo && (
        <p className="notice">
          SYNTHETIC DEMO · Illustrative data only. Do not use as evidence of mainnet activity.
        </p>
      )}
      {d.hash === demo.reportSha256 && (
        <p>
          The example combines 100 selected units with 100 unrelated units. A payment of 60 carries 60
          selected units under FIFO and 30 under Haircut.
        </p>
      )}
      <p>
        Selected principal <strong>{raw(d.principal)}</strong>{" "}
        {d.asset === "ETH" ? "wei" : "raw " + d.asset + " units"}. Allocations do not establish legal
        ownership, identity or coin provenance.
      </p>
      <div className="pair">
        {sides.map((m, i) => (
          <article key={i}>
            <h3>{i ? "Haircut · proportional" : "FIFO · earliest credits first"}</h3>
            <b className="big">{percent(m.total, d.principal, 4)}</b>
            <Bar v={m.total} p={d.principal} secondary={!!i} />
            <p>
              <strong>{raw(m.total)}</strong> labelled · {raw(delta(d.principal, m.total))} in gaps
            </p>
          </article>
        ))}
      </div>
      <section>
        <h2>Cited destinations · {destinations.length}</h2>
        <p>
          Haircut minus FIFO, in raw units. A valid citation link and date do not verify the source’s
          claims.
        </p>
        <Pages
          items={destinations}
          columns={["Label · category", "FIFO", "Haircut", "Δ units", "Transactions · blocks", "Source"]}
          draw={(address) => {
            const a = left.get(address),
              b = right.get(address),
              t = (a ?? b)!;
            const u = a?.value ?? ZERO,
              v = b?.value ?? ZERO;
            return (
              <>
                <td>
                  <strong>{t.label}</strong>
                  <small>{t.category}</small>
                  <Hash value={address} />
                </td>
                <td>
                  {raw(u)}
                  <small>{percent(u, d.principal, 4)}</small>
                </td>
                <td>
                  {raw(v)}
                  <small>{percent(v, d.principal, 4)}</small>
                </td>
                <td>{diff(u, v)}</td>
                <td>
                  {[a, b].map((r, i) => (
                    <small key={i}>
                      {i ? "Haircut" : "FIFO"} {r ? r.count + " · " + r.first + "–" + r.last : "—"}
                    </small>
                  ))}
                </td>
                <td>
                  {d.demo ? (
                    "Illustrative only"
                  ) : (
                    <a href={t.citation} target="_blank" rel="noopener noreferrer">
                      {new URL(t.citation).hostname} <ExternalLink size={12} />
                    </a>
                  )}
                  <small>
                    {t.date} · {t.set}
                  </small>
                </td>
              </>
            );
          }}
        />
      </section>
      <section>
        <h2>Coverage gaps</h2>
        <p>
          Each bar shows a share of principal. Wallet residual is modelled at cutoff and cannot prove
          dormancy or control.
        </p>
        {Object.entries(gaps).map(([key, label]) => {
          const r = sides.map((m) => m.rows.find((g) => g.key === key));
          if (!r.some(Boolean)) return null;
          const u = r[0]?.value ?? ZERO,
            v = r[1]?.value ?? ZERO;
          return (
            <details key={key} className="gap">
              <summary>
                <strong>{label}</strong> · Δ {diff(u, v)}
                <div className="pair">
                  {[u, v].map((n, i) => (
                    <div key={i}>
                      {i ? "Haircut" : "FIFO"} · {raw(n)} ({percent(n, d.principal, 4)})
                      <Bar v={n} p={d.principal} secondary={!!i} />
                    </div>
                  ))}
                </div>
              </summary>
              {r.map(
                (g, i) =>
                  g && (
                    <div key={i}>
                      <h3>
                        {i ? "Haircut" : "FIFO"} · {g.key}
                      </h3>
                      {g.chains.join(", ")}
                      {g.accounts.length ? (
                        <Pages
                          items={g.accounts}
                          columns={["Account", "Raw units", "Detail"]}
                          draw={(a) => (
                            <>
                              <td>
                                <Hash value={a.address} />
                              </td>
                              <td>{raw(a.value)}</td>
                              <td>{a.reason || "—"}</td>
                            </>
                          )}
                        />
                      ) : (
                        <p>No account breakdown.</p>
                      )}
                    </div>
                  ),
              )}
            </details>
          );
        })}
      </section>
      <Edges items={d.edges} chain={d.demo ? 0 : d.chain} />
    </>
  );
}
function Score({ s }: { s: Extract<Artifact, { kind: "score" }> }) {
  return (
    <>
      <h2>
        {s.id} · Chain {s.chain} · {s.asset}
      </h2>
      <p>
        Selected principal {raw(s.principal)} raw units. False attributions {s.falseCount} · Circular
        labels {s.circular ? "detected" : "not reported"}
      </p>
      <div className="pair">
        {[s.fifo, s.hair].map((m, i) => (
          <article key={i}>
            <h3>{i ? "Haircut" : "FIFO"} · value coverage</h3>
            <b className="big">{m.coverage}</b>
            <p>
              Ground truth value · {m.truth.overall} overall / {m.truth.independent} non-circular
            </p>
            <p>
              Endpoint recall · {m.recall.overall} overall / {m.recall.independent} non-circular
            </p>
            <p>Cluster recall · {m.cluster}</p>
            <p>
              {m.terminals} terminals · {m.edgeCount} edges ·{" "}
              {m.conserved && m.accounting ? "Totals reconcile" : "Accounting warning"}
            </p>
          </article>
        ))}
      </div>
      <p>
        Non-circular scores exclude matches that reuse reference sources. Outside coverage ·{" "}
        {s.outside.join(", ") || "none listed"}
      </p>
      <section>
        <h2>External sanity check</h2>
        {s.sanity ? (
          <>
            <a href={s.sanity.url} target="_blank" rel="noopener noreferrer">
              {new URL(s.sanity.url).hostname} ↗
            </a>
            <p>
              {s.sanity.flag
                ? "Explanation required"
                : s.sanity.checks.length
                  ? "Within stated tolerance"
                  : "No comparisons"}
            </p>
            {s.sanity.checks.map((c, i) => (
              <p key={i}>
                {c.name} · deviation {c.deviation} · tolerance {c.tol}% · {c.ok ? "within" : "outside"}
              </p>
            ))}
          </>
        ) : (
          <p>Not supplied.</p>
        )}
      </section>
      <Edges items={s.sample} chain={s.chain} audit />
    </>
  );
}
function ArenaScorecardView({ s }: { s: Extract<Artifact, { kind: "arena" }> }) {
  return (
    <section>
      <h2>Replay Arena · {s.entries.length} entries</h2>
      <p>
        Reported coverage and recall. Timing and gate decisions are outside the digest. N/A means no
        denominator.
      </p>
      <Pages
        items={s.entries}
        columns={[
          "Incident",
          "FIFO · Haircut",
          "Cluster recall",
          "False · circular",
          "Unserved RPC",
          "Outside coverage",
          "Time",
          "References",
        ]}
        draw={(r) => (
          <>
            <td>
              <strong>{r.id}</strong>
              <small>
                {r.window} · {r.chain} · {r.asset}
              </small>
            </td>
            <td>
              {r.fifo} / {r.hair}
              <small>{r.conserved ? "Reported conserved" : "Conservation warning"}</small>
            </td>
            <td>
              {r.recall}
              <small>
                {r.matched} / {r.total}
              </small>
            </td>
            <td>
              {r.falseCount} · {r.circular ? "Yes" : "No"}
            </td>
            <td>{r.rpc.join(" / ")}</td>
            <td>{r.outside.join(", ") || "None listed"}</td>
            <td>{r.wall === null ? "—" : r.wall + " ms"}</td>
            <td>
              <Pin label="Slice" value={r.slice} />
              <Pin label="Report" value={r.report} />
              <Pin label="Score" value={r.card} />
            </td>
          </>
        )}
      />
    </section>
  );
}
export default function ArenaView({ data: d }: { data: Artifact }) {
  return (
    <div className="arenaView">
      {d.kind !== "dual" &&
        (d.kind === "score" ? d.chain === 31337 : d.entries.some((e) => e.chain === 31337)) && (
          <p className="notice">SYNTHETIC DEMO</p>
        )}
      <div className="tags">
        <span className="verified">✓ SHA-256 matched</span>
        <Pin label={d.kind === "dual" ? "Report" : "Scorecard"} value={d.hash} />
        {d.kind !== "arena" && <Pin label="Slice · reference only" value={d.slice} />}
        {d.kind === "score" && <Pin label="Report · reference only" value={d.report} />}
      </div>
      <p>
        The embedded digest checks content integrity. It cannot authenticate the author, verify
        referenced files or establish the accuracy of the evidence.
      </p>
      {d.kind === "dual" ? (
        <DualReportView d={d} />
      ) : d.kind === "score" ? (
        <Score s={d} />
      ) : (
        <ArenaScorecardView s={d} />
      )}
    </div>
  );
}
