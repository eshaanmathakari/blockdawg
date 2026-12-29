"use client";

import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  History,
  Radio,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  getCoverageMeta,
  getProvenanceMeta,
  getStatusMeta,
  shortHash,
} from "../lib/ObservatoryClient";

export function StatusBadge({ status }: { status: string | undefined }) {
  const meta = getStatusMeta(status);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

export function ProvenanceBadge({ provenance }: { provenance: string | undefined }) {
  const meta = getProvenanceMeta(provenance);
  const title = meta.isOperational
    ? `Operational evidence (${provenance}): verified by runtime or independent corroboration`
    : meta.isSynthetic
      ? `Synthetic fixture (${provenance}): demonstration/test case — excluded from operational metrics`
      : meta.isUnverified
        ? `User-submitted unverified (${provenance}): awaiting runtime or independent verification`
        : provenance === "historical_verified"
          ? "Historical incident verified against live archive RPC receipts"
          : `Historical reconstruction (${provenance}): curated from public post-mortems, not live archive RPC`;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${meta.badgeClass}`}
      title={title}
    >
      {meta.isOperational ? (
        <Radio size={11} className="shrink-0" />
      ) : meta.isSynthetic ? (
        <FlaskConical size={11} className="shrink-0" />
      ) : meta.isUnverified ? (
        <AlertCircle size={11} className="shrink-0" />
      ) : meta.isHistorical ? (
        <History size={11} className="shrink-0" />
      ) : null}
      {meta.label}
    </span>
  );
}

export function CoverageBadge({
  status,
  blocksObserved,
  blocksAttempted,
  compact = false,
}: {
  status: string | undefined;
  blocksObserved?: number;
  blocksAttempted?: number;
  compact?: boolean;
}) {
  const meta = getCoverageMeta(status);
  const ratio =
    typeof blocksObserved === "number" &&
    typeof blocksAttempted === "number" &&
    blocksAttempted > 0
      ? ` ${blocksObserved}/${blocksAttempted}`
      : "";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium ${meta.badgeClass}`}
      title={meta.description}
    >
      {status === "complete" ? (
        <CheckCircle2 size={11} className="shrink-0" />
      ) : status === "partial" ? (
        <AlertTriangle size={11} className="shrink-0" />
      ) : (
        <XCircle size={11} className="shrink-0" />
      )}
      <span>
        {compact ? meta.shortLabel : meta.label}
        {ratio && <span className="font-mono opacity-85">{ratio}</span>}
      </span>
    </span>
  );
}

export function PinBadge({
  sha256,
  valid,
}: {
  sha256: string | undefined;
  valid?: boolean | null;
}) {
  const isInvalid = valid === false;
  const isVerified = valid === true;
  const cls = isInvalid
    ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
    : isVerified
      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
      : "border-slate-700 bg-slate-900/70 text-slate-300";

  const short = shortHash(sha256, 6, 4);
  const label = isInvalid
    ? `PIN INVALID · ${short}`
    : isVerified
      ? `PIN VERIFIED · ${short}`
      : short;

  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 font-mono text-[11px] ${cls}`}
      title={
        sha256
          ? `SHA-256 content pin: ${sha256}${
              isVerified ? " — cryptographically verified against canonical record JSON" : isInvalid ? " — PIN MISMATCH detected" : ""
            }`
          : "No content pin"
      }
    >
      {isInvalid ? (
        <ShieldAlert size={11} className="shrink-0" />
      ) : (
        <ShieldCheck size={11} className="shrink-0" />
      )}
      <span>{label}</span>
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string | undefined }) {
  const s = (severity || "medium").toLowerCase();
  const cls =
    s === "critical"
      ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
      : s === "high"
        ? "border-orange-500/40 bg-orange-500/15 text-orange-300"
        : s === "medium"
          ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
          : "border-slate-600/50 bg-slate-700/30 text-slate-300";
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${cls}`}
    >
      {s}
    </span>
  );
}

export function VectorTag({
  vectorId,
  label,
  confidence,
  primary,
  fullLabel = false,
}: {
  vectorId: string;
  label?: string;
  confidence?: number;
  primary?: boolean;
  fullLabel?: boolean;
}) {
  const isUnknown = vectorId === "unknown_anomalous_behavior";
  const cls = isUnknown
    ? "border-amber-500/35 bg-amber-500/10 text-amber-200"
    : primary
      ? "border-sky-500/40 bg-sky-500/15 text-sky-200"
      : "border-slate-700/90 bg-slate-800/70 text-slate-300";

  const display =
    label ||
    vectorId
      .split("_")
      .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
      .join(" ");

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium ${cls}`}
      title={`${display} (${vectorId})`}
    >
      <span className={fullLabel ? "whitespace-normal" : "max-w-[260px] truncate"}>
        {display}
      </span>
      {typeof confidence === "number" && (
        <span className="shrink-0 font-mono text-[10px] opacity-80">
          {Math.round(confidence * 100)}%
        </span>
      )}
    </span>
  );
}
