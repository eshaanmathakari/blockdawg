"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  BarChart3,
  FileSearch,
  Fingerprint,
  FlaskConical,
  History,
  Lock,
  RefreshCw,
  ScanSearch,
  ServerOff,
  Shield,
  Wifi,
} from "lucide-react";
import {
  fetchHealth,
  getObservatoryBaseUrl,
  type ObservatoryHealth,
} from "../lib/ObservatoryClient";

export interface HealthState {
  status: "checking" | "online" | "offline";
  health: ObservatoryHealth | null;
  error: string | null;
  baseUrl: string;
  lastChecked: string | null;
  refresh: () => void;
}

export function useObservatoryHealth(): HealthState {
  const [status, setStatus] = useState<"checking" | "online" | "offline">("checking");
  const [health, setHealth] = useState<ObservatoryHealth | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastChecked, setLastChecked] = useState<string | null>(null);
  const baseUrl = getObservatoryBaseUrl();

  const check = useCallback(async (isInitial = false) => {
    if (!isInitial) {
      setStatus((prev) => (prev === "online" ? "online" : "checking"));
    }
    try {
      const data = await fetchHealth();
      setHealth(data);
      setError(null);
      setStatus("online");
      setLastChecked(new Date().toISOString());
    } catch (err) {
      setHealth(null);
      setError(err instanceof Error ? err.message : String(err));
      setStatus("offline");
      setLastChecked(new Date().toISOString());
    }
  }, []);

  useEffect(() => {
    let active = true;
    fetchHealth()
      .then((data) => {
        if (!active) return;
        setHealth(data);
        setError(null);
        setStatus("online");
        setLastChecked(new Date().toISOString());
      })
      .catch((err) => {
        if (!active) return;
        setHealth(null);
        setError(err instanceof Error ? err.message : String(err));
        setStatus("offline");
        setLastChecked(new Date().toISOString());
      });
    return () => {
      active = false;
    };
  }, []);

  return { status, health, error, baseUrl, lastChecked, refresh: () => void check(false) };
}

const NAV_ITEMS = [
  { href: "/", label: "Observatory", icon: Shield },
  { href: "/time-machine", label: "Time Machine", icon: History },
  { href: "/evidence-explorer", label: "Evidence Explorer", icon: FileSearch },
  { href: "/arena", label: "Research Arena", icon: FlaskConical },
  { href: "/analyze", label: "Analyzer", icon: ScanSearch },
  { href: "/benchmark", label: "Benchmarks", icon: BarChart3 },
  { href: "/admin", label: "Admin", icon: Lock },
];

export function OfflineBanner({
  baseUrl,
  error,
  onRetry,
}: {
  baseUrl?: string;
  error?: string | null;
  onRetry?: () => void;
}) {
  const target = baseUrl || getObservatoryBaseUrl();
  return (
    <div
      role="alert"
      className="rounded-xl border border-rose-500/40 bg-rose-950/35 px-4 py-3 text-sm text-rose-100"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-3">
          <ServerOff size={18} className="mt-0.5 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold text-rose-200">
              Backend Offline — Live Observatory data unavailable
            </p>
            <p className="mt-0.5 text-xs text-rose-200/80">
              Could not reach <code className="font-mono text-rose-100">{target}/api/v2/observatory/health</code>.
              No fabricated fallback numbers are displayed. Start the FastAPI server and retry.
            </p>
            {error && (
              <p className="mt-1 font-mono text-[11px] text-rose-300/80 break-all">{error}</p>
            )}
          </div>
        </div>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 text-xs font-semibold text-rose-100 transition hover:bg-rose-500/30"
          >
            <RefreshCw size={13} />
            Retry Connection
          </button>
        )}
      </div>
    </div>
  );
}

function ObservatoryNavInner({
  state,
  onRefresh,
}: {
  state: HealthState;
  onRefresh?: () => void;
}) {
  const pathname = usePathname();
  const triggerRefresh = () => {
    state.refresh();
    onRefresh?.();
  };

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/90 bg-[#070b12]/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-6">
          <Link href="/" className="group flex items-center gap-2.5 text-slate-100">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-sky-500/35 bg-sky-500/10 text-sky-400 transition group-hover:border-sky-400/60 group-hover:bg-sky-500/15">
              <Fingerprint size={18} strokeWidth={2.2} />
            </span>
            <div className="leading-tight">
              <div className="flex items-center gap-1.5 text-sm font-bold tracking-tight">
                BlockDawg
                <span className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-300">
                  OBSERVATORY
                </span>
              </div>
              <p className="text-[10px] font-medium uppercase tracking-widest text-slate-400">
                Forensic Intelligence &amp; Defense
              </p>
            </div>
          </Link>

          <nav className="hidden md:flex items-center gap-1" aria-label="Observatory Navigation">
            {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
              const active =
                href === "/"
                  ? pathname === "/" || pathname.startsWith("/incidents")
                  : pathname.startsWith(href);
              return (
                <Link
                  key={href}
                  href={href}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? "bg-sky-500/15 text-sky-200 border border-sky-500/30"
                      : "text-slate-400 border border-transparent hover:bg-slate-800/70 hover:text-slate-200"
                  }`}
                >
                  <Icon size={13} />
                  {label}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-2">
          {state.status === "online" && state.health ? (
            <button
              type="button"
              onClick={triggerRefresh}
              title={`Connected to ${state.baseUrl} (${state.health.db_path || "SQLite"}). Click to refresh health.`}
              className="inline-flex items-center gap-2 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-[11px] font-semibold text-emerald-300 transition hover:bg-emerald-500/15"
            >
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
              </span>
              <Wifi size={12} />
              <span className="tabular-nums">
                {typeof state.health.operational_incidents === "number" &&
                typeof state.health.demonstration_incidents === "number"
                  ? `LIVE · ${state.health.operational_incidents} live / ${state.health.demonstration_incidents} demo · SQLite`
                  : `LIVE · ${state.health.incident_count} incidents · SQLite`}
              </span>
            </button>
          ) : state.status === "checking" ? (
            <span className="inline-flex items-center gap-2 rounded-full border border-slate-700 bg-slate-800/80 px-3 py-1 text-[11px] font-medium text-slate-300">
              <Activity size={12} className="animate-pulse text-sky-400" />
              Checking backend…
            </span>
          ) : (
            <button
              type="button"
              onClick={triggerRefresh}
              title={`Cannot reach ${state.baseUrl}. Click to retry.`}
              className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/45 bg-rose-500/15 px-3 py-1 text-[11px] font-semibold text-rose-300 transition hover:bg-rose-500/25"
            >
              <ServerOff size={12} />
              BACKEND OFFLINE · Retry
            </button>
          )}
        </div>
      </div>

      {/* Mobile navigation strip */}
      <nav
        className="flex md:hidden items-center gap-1 overflow-x-auto border-t border-slate-800/80 px-3 py-2"
        aria-label="Mobile Observatory Navigation"
      >
        {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
          const active =
            href === "/"
              ? pathname === "/" || pathname.startsWith("/incidents")
              : pathname.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium ${
                active
                  ? "bg-sky-500/15 text-sky-200 border border-sky-500/30"
                  : "text-slate-400 border border-transparent hover:text-slate-200"
              }`}
            >
              <Icon size={12} />
              {label}
            </Link>
          );
        })}
      </nav>
    </header>
  );
}

function ObservatoryNavWithHook({ onRefresh }: { onRefresh?: () => void }) {
  const internalHealth = useObservatoryHealth();
  return <ObservatoryNavInner state={internalHealth} onRefresh={onRefresh} />;
}

export default function ObservatoryNav({
  healthState,
  onRefresh,
}: {
  healthState?: HealthState;
  onRefresh?: () => void;
}) {
  if (healthState) {
    return <ObservatoryNavInner state={healthState} onRefresh={onRefresh} />;
  }
  return <ObservatoryNavWithHook onRefresh={onRefresh} />;
}
