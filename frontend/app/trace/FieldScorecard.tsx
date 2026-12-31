"use client";
import { useEffect, useRef, useState } from "react";
import { ArrowUpRight, X } from "lucide-react";
import type { Scorecard } from "../../lib/dag-types";
import { chainName, explorer, verifyCard } from "./presentation";

const api = "/api/v2/observatory/trace";
export default function FieldScorecard() {
  const dialog = useRef<HTMLDialogElement>(null);
  const [card, setCard] = useState<Scorecard>(),
    [history, setHistory] = useState(true),
    [pin, setPin] = useState("Checking SHA-256…"),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    fetch(api + "/field-scorecard", { signal: controller.signal })
      .then(async (r) => {
        if (!r.ok) throw Error("Scorecard unavailable");
        const data: Scorecard = await r.json();
        setCard(data);
        try {
          setPin(
            (await verifyCard(data)) ? "SHA-256 verified" : "SHA-256 mismatch",
          );
        } catch {
          setPin("SHA-256 check unavailable");
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setError("Scorecard unavailable");
      });
    return () => controller.abort();
  }, []);
  async function openTape(id: string) {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(
        api +
          (history ? "/historical/" : "/synthetic/") +
          encodeURIComponent(id),
        { method: "POST" },
      );
      if (!response.ok) throw Error();
      location.href = "/trace/" + (await response.json()).job_id;
    } catch {
      setError("Unable to open this tape.");
      setBusy(false);
    }
  }
  return (
    <section className="rounded-2xl border border-slate-800 bg-[#0b111b] p-5">
      <h2 className="font-medium">Field replay scorecard</h2>
      {!card ? (
        <p className="mt-2 text-xs text-slate-400">
          {error || "Loading pinned observations…"}
        </p>
      ) : (
        <>
          <div className="my-4 grid grid-cols-2 gap-3 text-xs text-slate-400">
            <div>
              <b className="mr-2 text-xl text-cyan-200">
                {card.historical_verified_tapes.length}
              </b>
              Historical tapes
            </div>
            <div>
              <b className="mr-2 text-xl text-violet-200">
                {card.synthetic_scenarios.length}
              </b>
              Synthetic scenarios
            </div>
          </div>
          <button
            className="flex w-full items-center justify-between rounded-lg border border-slate-700 px-3 py-2 text-xs text-cyan-200 hover:bg-cyan-400/10"
            onClick={() => dialog.current?.showModal()}
          >
            Inspect replay results <ArrowUpRight size={16} />
          </button>
          <dialog
            ref={dialog}
            aria-labelledby="scorecard-heading"
            className="m-auto max-h-[90dvh] w-[min(94vw,720px)] overflow-y-auto rounded-2xl border border-slate-700 bg-[#0b111b] text-slate-100 backdrop:bg-black/70"
          >
            <header className="sticky top-0 z-10 border-b border-slate-700 bg-[#0b111b] p-4">
              <div className="mb-3 flex items-center justify-between">
                <h2 id="scorecard-heading" className="text-lg font-medium">
                  Field replay scorecard
                </h2>
                <button
                  className="dag-tool"
                  aria-label="Close scorecard"
                  onClick={() => dialog.current?.close()}
                >
                  <X size={16} />
                </button>
              </div>
              <div
                className="grid grid-cols-2 rounded-xl bg-[#070b12] p-1"
                aria-label="Evidence type"
              >
                {["Historical Verified Tapes", "Synthetic Scenarios"].map(
                  (tab, i) => (
                    <button
                      key={tab}
                      aria-pressed={history === (i === 0)}
                      className="rounded-lg px-2 py-2 text-xs text-slate-400 aria-pressed:bg-cyan-400/15 aria-pressed:text-cyan-200"
                      onClick={() => {
                        setHistory(i === 0);
                        dialog.current?.scrollTo(0, 0);
                      }}
                    >
                      {tab}
                    </button>
                  ),
                )}
              </div>
            </header>
            <div className="space-y-3 p-4 text-xs leading-5">
              <p className="text-slate-400">
                {history
                  ? "Selected public receipts replayed offline. Coverage is limited to captured observations."
                  : "Generated transfer histories for testing allocation methods. No public transactions."}
              </p>
              <p
                className={
                  pin === "SHA-256 verified"
                    ? "text-emerald-300"
                    : "text-amber-200"
                }
              >
                {pin} · Integrity only
              </p>
              {error && <p role="alert">{error}</p>}
              {(history
                ? card.historical_verified_tapes
                : card.synthetic_scenarios
              ).map((row) => (
                <article
                  key={row.id}
                  className="rounded-xl border border-slate-800 bg-[#080d15] p-3"
                >
                  <h3 className="text-sm font-medium">{row.title}</h3>
                  <div className="my-2 flex flex-wrap gap-3">
                    {[
                      ["FIFO", row.fifo_conserved],
                      ["Haircut", row.haircut_conserved],
                      ["Replay", row.reproducible],
                    ].map(([k, v]) => (
                      <span
                        key={String(k)}
                        className={v ? "text-emerald-300" : "text-rose-300"}
                      >
                        {k} {v ? "✓" : "failed"}
                      </span>
                    ))}
                  </div>
                  {history &&
                    row.transactions?.map((tx) => (
                      <a
                        key={tx.chain_id + tx.tx_hash}
                        className="my-1 block break-all font-mono text-[11px] text-cyan-200"
                        href={explorer(tx.chain_id, tx.tx_hash)}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {chainName(tx.chain_id)} ↗ {tx.tx_hash}
                      </a>
                    ))}
                  <details className="my-2 text-slate-400">
                    <summary className="cursor-pointer">SHA-256 pins</summary>
                    {Object.entries({
                      Tape: row.tape_sha256,
                      DAG: row.dag_sha256,
                      Packet: row.packet_sha256,
                    }).map(([k, v]) => (
                      <p key={k} className="break-all">
                        {k} · <code>{v}</code>
                      </p>
                    ))}
                  </details>
                  <button
                    disabled={busy || pin === "SHA-256 mismatch"}
                    className="dag-action"
                    onClick={() => void openTape(row.id)}
                  >
                    Open trace →
                  </button>
                </article>
              ))}
              <p className="break-all text-slate-400">
                Collection SHA-256 ·{" "}
                <code>
                  {history
                    ? card.historical_verified_tapes_sha256
                    : card.synthetic_scenarios_sha256}
                </code>
              </p>
              <p className="break-all text-slate-400">
                Scorecard SHA-256 · <code>{card.content_sha256}</code>
              </p>
              <a className="text-cyan-300" href={api + "/field-scorecard"}>
                View scorecard JSON →
              </a>
            </div>
          </dialog>
        </>
      )}
    </section>
  );
}
