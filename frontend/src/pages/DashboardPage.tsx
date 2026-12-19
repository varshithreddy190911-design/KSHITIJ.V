import {
  Activity,
  ArrowRight,
  ChevronRight,
  History,
  Info,
  Loader2,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ApiStatusBanner } from "../components/features/ApiStatusBanner";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { RiskBadge } from "../components/ui/RiskBadge";
import { APP_NAV_ITEMS } from "../config/navigation";
import { useAuth } from "../context/AuthContext";
import { isSupabaseConfigured } from "../lib/supabase";
import { listScanHistory } from "../services/scanHistory";
import type { ScanHistoryRecord } from "../types/history";

function formatShortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function truncateText(text: string, max = 72): string {
  const clean = text.replace(/\s+/g, " ").trim();
  return clean.length <= max ? clean : `${clean.slice(0, max).trimEnd()}…`;
}

export function DashboardPage() {
  const { user } = useAuth();
  const [records, setRecords] = useState<ScanHistoryRecord[]>([]);
  const [historyState, setHistoryState] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [historyError, setHistoryError] = useState<string | null>(null);

  useEffect(() => {
    if (!user?.id || !isSupabaseConfigured) {
      setHistoryState("idle");
      return;
    }
    let active = true;
    setHistoryState("loading");
    setHistoryError(null);
    listScanHistory(user.id)
      .then((items) => {
        if (!active) return;
        setRecords(items);
        setHistoryState("ready");
      })
      .catch((err) => {
        if (!active) return;
        setHistoryError(err instanceof Error ? err.message : "Could not load saved scan activity.");
        setHistoryState("error");
      });
    return () => {
      active = false;
    };
  }, [user?.id]);

  const totalScans = records.length;
  const highCount = records.filter((r) => r.risk_level === "HIGH").length;
  const medCount = records.filter((r) => r.risk_level === "MEDIUM").length;
  const lowCount = records.filter((r) => r.risk_level === "LOW").length;
  const recentScans = records.slice(0, 6);

  const modules = APP_NAV_ITEMS.filter((item) => item.to !== "/dashboard");

  return (
    <AppShell
      title="Security Operations Dashboard"
      subtitle="Live service telemetry, private scan activity (RLS), and analyzer launchpad"
    >
      <div className="space-y-4">
        {/* Compact live subsystem telemetry strip */}
        <ApiStatusBanner />

        {/* Seamless hairline-divided real KPI telemetry bar (strictly real data only) */}
        <div className="grid grid-cols-2 divide-y divide-slate-800 overflow-hidden rounded-lg border border-slate-800 bg-navy-900 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          <KpiCell
            label="Saved Scans (Account)"
            value={historyState === "ready" ? String(totalScans) : "—"}
            hint={
              historyState === "loading"
                ? "Syncing from Supabase…"
                : historyState === "ready"
                  ? "Explicit opt-in RLS records"
                  : "Sign in & save scans to track"
            }
            accent="teal"
          />
          <KpiCell
            label="High Risk Flagged"
            value={historyState === "ready" ? String(highCount) : "—"}
            hint={
              historyState === "ready" && totalScans > 0
                ? `${Math.round((highCount / totalScans) * 100)}% of saved scans`
                : "Score 60–100 heuristic"
            }
            accent={highCount > 0 ? "rose" : "neutral"}
          />
          <KpiCell
            label="Suspicious (Medium)"
            value={historyState === "ready" ? String(medCount) : "—"}
            hint={
              historyState === "ready" && totalScans > 0
                ? `${Math.round((medCount / totalScans) * 100)}% of saved scans`
                : "Score 30–59 heuristic"
            }
            accent={medCount > 0 ? "amber" : "neutral"}
          />
          <KpiCell
            label="Few Indicators (Low)"
            value={historyState === "ready" ? String(lowCount) : "—"}
            hint="Does not guarantee safety"
            accent="neutral"
          />
        </div>

        {/* Asymmetric SOC command centre split */}
        <div className="grid gap-4 md:grid-cols-12">
          {/* Left main panel: Real Recent Scan Activity Table + Risk Distribution Bar */}
          <section className="flex min-w-0 flex-col overflow-hidden rounded-lg border border-slate-800 bg-navy-900 md:col-span-7 xl:col-span-8">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2">
                <Activity className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-white">
                  Recent Scan Activity
                </h2>
              </div>
              <Link
                to="/history"
                className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-teal-400 hover:text-teal-300"
              >
                Full History
                <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>

            {historyState === "ready" && totalScans > 0 && (
              <div className="border-b border-slate-800 bg-navy-950/60 px-4 py-3">
                <div className="mb-1.5 flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <span>Saved Scan Risk Distribution</span>
                  <span className="tabular-nums">
                    H:{highCount} · M:{medCount} · L:{lowCount}
                  </span>
                </div>
                <div className="flex h-2 w-full overflow-hidden rounded-sm bg-navy-900">
                  {highCount > 0 && (
                    <div
                      className="h-full bg-rose-500"
                      style={{ width: `${(highCount / totalScans) * 100}%` }}
                      title={`High Risk: ${highCount}`}
                    />
                  )}
                  {medCount > 0 && (
                    <div
                      className="h-full bg-amber-400"
                      style={{ width: `${(medCount / totalScans) * 100}%` }}
                      title={`Suspicious: ${medCount}`}
                    />
                  )}
                  {lowCount > 0 && (
                    <div
                      className="h-full bg-teal-400"
                      style={{ width: `${(lowCount / totalScans) * 100}%` }}
                      title={`Few Indicators: ${lowCount}`}
                    />
                  )}
                </div>
              </div>
            )}

            <div className="flex-1">
              {historyState === "loading" && (
                <div className="flex items-center justify-center gap-2.5 py-14 text-xs text-slate-400">
                  <Loader2 className="h-4 w-4 animate-spin text-teal-400" aria-hidden="true" />
                  Loading your private scan activity…
                </div>
              )}

              {historyState === "error" && (
                <div className="p-6 text-xs text-slate-400">
                  <p className="font-semibold text-amber-300">Scan History Unavailable</p>
                  <p className="mt-1">{historyError}</p>
                </div>
              )}

              {(historyState === "idle" || (historyState === "ready" && totalScans === 0)) && (
                <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-slate-700 bg-navy-950 text-teal-400">
                    <History className="h-[18px] w-[18px]" aria-hidden="true" />
                  </div>
                  <p className="mt-3 text-sm font-semibold text-white">No saved scan activity yet</p>
                  <p className="mt-1 max-w-sm text-xs leading-relaxed text-slate-400">
                    Scans are stateless by default. Run a message or screenshot scan and opt in to
                    save it privately under Row Level Security.
                  </p>
                  <Link
                    to="/scanner"
                    className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-teal-400/60 bg-teal-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-teal-400"
                  >
                    Launch Text Scanner
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                </div>
              )}

              {historyState === "ready" && recentScans.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-navy-950/40 font-mono text-[10px] uppercase tracking-wider text-slate-500">
                        <th className="px-4 py-2 font-medium">Severity</th>
                        <th className="px-3 py-2 font-medium">Score</th>
                        <th className="px-3 py-2 font-medium">Snippet</th>
                        <th className="hidden px-3 py-2 font-medium sm:table-cell">Channel</th>
                        <th className="hidden px-3 py-2 font-medium xl:table-cell">Saved</th>
                        <th className="px-4 py-2 text-right font-medium">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {recentScans.map((rec) => (
                        <tr
                          key={rec.id}
                          className="transition-colors hover:bg-navy-850/60"
                        >
                          <td className="whitespace-nowrap px-4 py-2.5">
                            <RiskBadge level={rec.risk_level} />
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono font-bold text-white tabular-nums">
                            {rec.risk_score}
                          </td>
                          <td className="max-w-[200px] truncate px-3 py-2.5 text-slate-300">
                            {truncateText(rec.scan_input)}
                          </td>
                          <td className="hidden whitespace-nowrap px-3 py-2.5 font-mono text-[11px] uppercase text-slate-400 sm:table-cell">
                            {rec.message_type.replace(/_/g, " ")}
                          </td>
                          <td className="hidden whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-slate-500 xl:table-cell">
                            {formatShortDate(rec.created_at)}
                          </td>
                          <td className="whitespace-nowrap px-4 py-2.5 text-right">
                            <Link
                              to={`/history/${rec.id}`}
                              className="font-mono text-[11px] font-semibold text-teal-400 hover:text-teal-300"
                            >
                              Inspect →
                            </Link>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>

          {/* Right side panel: Quick Launch Analyzers Directory + Security Posture */}
          <aside className="flex min-w-0 flex-col gap-4 md:col-span-5 xl:col-span-4">
            <div className="overflow-hidden rounded-lg border border-slate-800 bg-navy-900">
              <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
                <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-white">
                  Console Modules
                </h2>
                <Badge variant="neutral">Phase 6</Badge>
              </div>
              <div className="divide-y divide-slate-800/80">
                {modules.map((mod) => {
                  const Icon = mod.icon;
                  const isActive = mod.status === "active";
                  return (
                    <Link
                      key={mod.to}
                      to={mod.to}
                      className="group flex items-center justify-between gap-3 px-4 py-2.5 transition-colors hover:bg-navy-850"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <Icon
                          className={`h-4 w-4 shrink-0 ${
                            isActive ? "text-teal-400" : "text-slate-600"
                          }`}
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <p className="truncate text-xs font-semibold text-slate-100 group-hover:text-teal-200">
                            {mod.label}
                          </p>
                          <p className="truncate text-[11px] text-slate-500">
                            {isActive ? "Available" : `Planned · Phase ${mod.phase}`}
                          </p>
                        </div>
                      </div>
                      <ChevronRight
                        className="h-3.5 w-3.5 shrink-0 text-slate-600 transition-transform group-hover:translate-x-0.5 group-hover:text-teal-400"
                        aria-hidden="true"
                      />
                    </Link>
                  );
                })}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-navy-900 p-4">
              <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-widest text-slate-300">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                Security Posture
              </div>
              <ul className="mt-3 space-y-2 text-xs text-slate-400">
                <li className="flex items-start gap-2">
                  <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
                  <span>Stateless analysis by default. History requires explicit opt-in &amp; RLS.</span>
                </li>
                <li className="flex items-start gap-2">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
                  <span>
                    Zero fabricated metrics. Active fraud in India? Call{" "}
                    <a href="tel:1930" className="font-mono font-semibold text-rose-300 hover:underline">
                      1930
                    </a>{" "}
                    or visit{" "}
                    <Link to="/settings" className="font-semibold text-teal-400 hover:underline">
                      Settings &amp; Safety
                    </Link>
                    .
                  </span>
                </li>
              </ul>
            </div>
          </aside>
        </div>
      </div>
    </AppShell>
  );
}

function KpiCell({
  label,
  value,
  hint,
  accent,
}: {
  label: string;
  value: string;
  hint: string;
  accent: "teal" | "rose" | "amber" | "neutral";
}) {
  const valueColor =
    accent === "rose"
      ? "text-rose-400"
      : accent === "amber"
        ? "text-amber-300"
        : accent === "teal"
          ? "text-teal-300"
          : "text-white";
  return (
    <div className="px-4 py-3.5">
      <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
        {label}
      </p>
      <p className={`mt-1 font-mono text-2xl font-bold tabular-nums ${valueColor}`}>{value}</p>
      <p className="mt-0.5 text-[11px] text-slate-500">{hint}</p>
    </div>
  );
}
