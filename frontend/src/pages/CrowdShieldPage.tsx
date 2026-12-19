import {
  AlertCircle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Fingerprint,
  Info,
  Loader2,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ImpactStatCard } from "../components/features/crowdshield/ImpactStatCard";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { RiskBadge } from "../components/ui/RiskBadge";
import { useAuth } from "../context/AuthContext";
import { ApiError } from "../services/api";
import {
  deleteMyCrowdShieldContributions,
  fetchCrowdShieldClusters,
  fetchCrowdShieldStats,
} from "../services/crowdshield";
import type {
  CrowdShieldClusterSummary,
  CrowdShieldDeleteContributionsResponse,
  CrowdShieldStatsResponse,
} from "../types/api";

const PAGE_SIZE = 12;

type LoadState =
  | { status: "loading" }
  | { status: "disabled"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      stats: CrowdShieldStatsResponse;
      clusters: CrowdShieldClusterSummary[];
      hasMore: boolean;
    };

function formatDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function formatLabel(value: string): string {
  return value.replace(/_/g, " ");
}

export function CrowdShieldPage() {
  const { user, session } = useAuth();
  const [offset, setOffset] = useState(0);
  const [loadState, setLoadState] = useState<LoadState>({ status: "loading" });

  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleteResult, setDeleteResult] =
    useState<CrowdShieldDeleteContributionsResponse | null>(null);

  const loadData = useCallback(async (pageOffset: number, signal?: AbortSignal) => {
    setLoadState({ status: "loading" });
    try {
      const [stats, clusterRes] = await Promise.all([
        fetchCrowdShieldStats(signal),
        fetchCrowdShieldClusters({ limit: PAGE_SIZE, offset: pageOffset }, signal),
      ]);
      if (signal?.aborted) return;
      setLoadState({
        status: "ready",
        stats,
        clusters: clusterRes.items,
        hasMore: clusterRes.items.length === PAGE_SIZE,
      });
    } catch (err) {
      if (signal?.aborted) return;
      if (err instanceof ApiError && err.status === 503) {
        setLoadState({
          status: "disabled",
          message: err.message,
        });
        return;
      }
      setLoadState({
        status: "error",
        message:
          err instanceof Error
            ? err.message
            : "Could not load CrowdShield community statistics right now.",
      });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadData(offset, controller.signal);
    return () => controller.abort();
  }, [loadData, offset]);

  async function handleDeleteContributions() {
    if (!session?.access_token) {
      setDeleteError("Please sign in to manage or delete your contributions.");
      return;
    }
    setDeleting(true);
    setDeleteError(null);
    setDeleteResult(null);
    try {
      const res = await deleteMyCrowdShieldContributions(session.access_token);
      setDeleteResult(res);
      setConfirmDelete(false);
      setOffset(0);
      await loadData(0);
    } catch (err) {
      setDeleteError(
        err instanceof ApiError
          ? err.message
          : "Could not delete your contributions right now.",
      );
      setConfirmDelete(false);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppShell
      title="CrowdShield Community Intelligence"
      subtitle="Privacy-preserving scam pattern trends built from corroborated encounters"
    >
      <div className="space-y-4">
        {/* Slim Privacy Guarantee & Non-Proof Policy Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 border-l-2 border-l-teal-400 bg-navy-900 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5 text-slate-300">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-teal-400" aria-hidden="true" />
            <span className="font-semibold text-white">
              Zero Raw Messages · Zero Screenshots · Zero Identities Exposed
            </span>
            <span className="hidden text-slate-500 xl:inline">—</span>
            <span className="text-slate-400">
              Opaque HMAC signatures only. Visible after <strong className="text-slate-200">2+ distinct users</strong>. Not proof of fraud.
            </span>
          </div>
          <Badge variant="info">Public · Read-Only</Badge>
        </div>

        {/* Loading state */}
        {loadState.status === "loading" && (
          <Card
            className="flex flex-col items-center justify-center py-14 text-center"
            role="status"
          >
            <Loader2 className="h-6 w-6 animate-spin text-teal-400" aria-hidden="true" />
            <p className="mt-3 font-mono text-xs text-slate-400">Loading CrowdShield statistics…</p>
          </Card>
        )}

        {/* Honest Disabled / Unconfigured state (zero fake metrics) */}
        {loadState.status === "disabled" && (
          <div
            className="flex flex-col justify-between gap-4 rounded-lg border border-slate-800 border-l-2 border-l-amber-400 bg-navy-900 px-4 py-4 sm:flex-row sm:items-center"
            data-testid="crowdshield-disabled-banner"
          >
            <div className="flex items-start gap-3">
              <Info className="mt-0.5 h-[18px] w-[18px] shrink-0 text-amber-400" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-amber-100 sm:text-sm">
                <p className="font-semibold text-amber-200">
                  CrowdShield Community Backend Is Not Enabled Yet
                </p>
                <p className="mt-1 text-slate-400">
                  {loadState.message} Normal text, URL, and screenshot scanning remain fully
                  functional. No fabricated metrics or sample community reports are displayed.
                </p>
              </div>
            </div>
            <Button variant="secondary" size="sm" onClick={() => void loadData(offset)}>
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Re-check
            </Button>
          </div>
        )}

        {/* Error state */}
        {loadState.status === "error" && (
          <div
            className="flex flex-col justify-between gap-4 rounded-lg border border-rose-500/40 border-l-2 border-l-rose-500 bg-rose-500/10 px-4 py-4 sm:flex-row sm:items-center"
            role="alert"
          >
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-[18px] w-[18px] shrink-0 text-rose-300" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-semibold text-rose-200">
                  Unable to load CrowdShield data
                </h2>
                <p className="mt-0.5 text-xs text-rose-100/90 sm:text-sm">{loadState.message}</p>
              </div>
            </div>
            <Button variant="secondary" size="sm" onClick={() => void loadData(offset)}>
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Retry
            </Button>
          </div>
        )}

        {/* Live data */}
        {loadState.status === "ready" && (
          <>
            {/* Seamless hairline-divided 4-column SOC KPI bar */}
            <div className="grid grid-cols-2 divide-y divide-slate-800 overflow-hidden rounded-lg border border-slate-800 bg-navy-900 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
              <div className="px-4 py-3.5">
                <p className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  <ShieldAlert className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                  Public Patterns
                </p>
                <p className="mt-1 font-mono text-2xl font-bold text-teal-300 tabular-nums sm:text-3xl">
                  {loadState.stats.active_patterns}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500">Active corroborated clusters</p>
              </div>

              <div className="px-4 py-3.5">
                <p className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  <Fingerprint className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                  Total Reports
                </p>
                <p className="mt-1 font-mono text-2xl font-bold text-white tabular-nums sm:text-3xl">
                  {loadState.stats.total_reports}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500">Cooldown-protected reports</p>
              </div>

              <div className="px-4 py-3.5">
                <p className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  <Users className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                  Distinct Contributors
                </p>
                <p className="mt-1 font-mono text-2xl font-bold text-white tabular-nums sm:text-3xl">
                  {loadState.stats.distinct_contributors}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500">Unique accounts in clusters</p>
              </div>

              <div className="px-4 py-3.5">
                <p className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  <Lock className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                  Privacy Threshold
                </p>
                <p className="mt-1 font-mono text-2xl font-bold text-amber-300 tabular-nums sm:text-3xl">
                  {loadState.stats.min_distinct_users_threshold}+
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500">Min distinct users required</p>
              </div>
            </div>

            {/* Asymmetric SOC Intelligence Workspace */}
            <div className="grid gap-4 md:grid-cols-12 md:items-start">
              {/* Main Area: Corroborated Threat Patterns + Community Impact */}
              <div className="min-w-0 space-y-4 md:col-span-7 xl:col-span-8">
                {/* Public anonymized patterns panel */}
                <section
                  className="overflow-hidden rounded-lg border border-slate-800 bg-navy-900"
                  aria-labelledby="public-patterns-heading"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-navy-950/60 px-4 py-3">
                    <h2
                      id="public-patterns-heading"
                      className="font-mono text-xs font-semibold uppercase tracking-widest text-slate-200"
                    >
                      Corroborated Scam Patterns ({loadState.stats.min_distinct_users_threshold}+ users)
                    </h2>
                    <div className="flex items-center gap-2">
                      <Link
                        to="/scanner"
                        className="font-mono text-[11px] font-semibold text-teal-400 hover:text-teal-300 hover:underline"
                      >
                        Scan a Message
                      </Link>
                      <span className="text-slate-600">·</span>
                      <Link
                        to="/screenshot"
                        className="font-mono text-[11px] font-semibold text-teal-400 hover:text-teal-300 hover:underline"
                      >
                        Scan a Screenshot
                      </Link>
                    </div>
                  </div>

                  {loadState.clusters.length === 0 ? (
                    <div className="px-6 py-12 text-center" data-testid="crowdshield-empty-state">
                      <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg border border-slate-700 bg-navy-950 text-teal-400">
                        <ShieldCheck className="h-5 w-5" aria-hidden="true" />
                      </div>
                      <h3 className="mt-4 text-base font-semibold text-white">
                        No corroborated public patterns yet
                      </h3>
                      <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-slate-400 sm:text-sm">
                        Patterns remain hidden until at least{" "}
                        {loadState.stats.min_distinct_users_threshold} distinct signed-in users
                        explicitly consent to report the same or similar scam pattern.
                      </p>
                    </div>
                  ) : (
                    <>
                      <div className="grid divide-y divide-slate-800 sm:grid-cols-1 xl:grid-cols-2 xl:divide-x xl:divide-y-0">
                        {loadState.clusters.map((cluster, idx) => {
                          const stripe =
                            cluster.risk_level === "HIGH"
                              ? "border-l-2 border-l-rose-500"
                              : cluster.risk_level === "MEDIUM"
                                ? "border-l-2 border-l-amber-400"
                                : "border-l-2 border-l-teal-400";
                          const topBorder = idx >= 2 ? "xl:border-t xl:border-t-slate-800" : "";
                          return (
                            <article
                              key={cluster.cluster_id}
                              className={`flex flex-col justify-between bg-navy-900 p-4 transition-colors hover:bg-navy-850/60 ${stripe} ${topBorder}`}
                              data-testid="crowdshield-cluster-card"
                            >
                              <div>
                                <div className="flex items-center justify-between gap-2">
                                  <span className="text-sm font-semibold capitalize text-white">
                                    {formatLabel(cluster.scam_category)}
                                  </span>
                                  <RiskBadge level={cluster.risk_level} />
                                </div>

                                <p className="mt-2 font-mono text-xs font-medium text-slate-200 tabular-nums">
                                  {cluster.total_reports} reports · {cluster.distinct_users} distinct
                                  users
                                </p>
                                <p className="mt-1 font-mono text-[10px] text-slate-500">
                                  {formatDate(cluster.first_seen_at)} →{" "}
                                  {formatDate(cluster.last_seen_at)}
                                </p>

                                {cluster.tactic_names.length > 0 && (
                                  <div className="mt-3 flex flex-wrap gap-1.5">
                                    {cluster.tactic_names.map((tactic) => (
                                      <Badge key={tactic} variant="neutral">
                                        {tactic}
                                      </Badge>
                                    ))}
                                  </div>
                                )}
                              </div>

                              <p className="mt-3.5 border-t border-slate-800/80 pt-2 text-[11px] text-slate-500">
                                User-submitted encounters — not proof of fraud. Verify independently.
                              </p>
                            </article>
                          );
                        })}
                      </div>

                      {/* Pagination */}
                      {(offset > 0 || loadState.hasMore) && (
                        <div className="flex items-center justify-between border-t border-slate-800 bg-navy-950/40 px-4 py-2.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={offset === 0}
                            onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                          >
                            <ChevronLeft className="h-4 w-4" aria-hidden="true" />
                            Previous
                          </Button>
                          <span className="font-mono text-xs text-slate-400">
                            Showing {offset + 1}–{offset + loadState.clusters.length}
                          </span>
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={!loadState.hasMore}
                            onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
                          >
                            Next
                            <ChevronRight className="h-4 w-4" aria-hidden="true" />
                          </Button>
                        </div>
                      )}
                    </>
                  )}
                </section>

                {/* Community Impact section */}
                <section className="space-y-3" aria-labelledby="community-impact-heading">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2
                      id="community-impact-heading"
                      className="font-mono text-xs font-semibold uppercase tracking-widest text-slate-300"
                    >
                      Community Impact
                    </h2>
                    <Badge variant="neutral">Independent per-question denominators</Badge>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <ImpactStatCard
                      label="Warning Helpful"
                      question="Was this warning helpful?"
                      metric={loadState.stats.impact.warning_helpful}
                    />
                    <ImpactStatCard
                      label="Recognized Scam"
                      question="Did PhishGuard help you recognize a potential scam?"
                      metric={loadState.stats.impact.helped_recognize_scam}
                    />
                    <ImpactStatCard
                      label="Avoided Action"
                      question="Did you avoid a suspicious action?"
                      metric={loadState.stats.impact.avoided_suspicious_action}
                    />
                  </div>
                </section>
              </div>

              {/* Side Rail: Distribution Bars, Privacy Threshold & Contribution Controls */}
              <aside className="min-w-0 space-y-4 md:col-span-5 xl:col-span-4">
                {/* Category & Tactic Distribution */}
                {(loadState.stats.top_categories.length > 0 ||
                  loadState.stats.top_tactics.length > 0) && (
                  <div className="divide-y divide-slate-800 overflow-hidden rounded-lg border border-slate-800 bg-navy-900">
                    {loadState.stats.top_categories.length > 0 && (
                      <div className="p-4">
                        <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-teal-300">
                          Top Reported Categories
                        </h2>
                        <ul className="mt-3 space-y-2.5 text-xs">
                          {(() => {
                            const maxReports = Math.max(
                              1,
                              ...loadState.stats.top_categories.map((c) => c.report_count),
                            );
                            return loadState.stats.top_categories.map((cat) => (
                              <li key={cat.category} className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="truncate font-medium capitalize text-slate-200">
                                    {formatLabel(cat.category)}
                                  </span>
                                  <span className="shrink-0 font-mono text-[10px] text-slate-400 tabular-nums">
                                    {cat.pattern_count}p · {cat.report_count}r
                                  </span>
                                </div>
                                <div className="h-1.5 w-full overflow-hidden rounded-sm bg-navy-950">
                                  <div
                                    className="h-full rounded-sm bg-teal-400"
                                    style={{
                                      width: `${Math.max(4, (cat.report_count / maxReports) * 100)}%`,
                                    }}
                                  />
                                </div>
                              </li>
                            ));
                          })()}
                        </ul>
                      </div>
                    )}

                    {loadState.stats.top_tactics.length > 0 && (
                      <div className="p-4">
                        <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-teal-300">
                          Top Manipulation Tactics
                        </h2>
                        <ul className="mt-3 space-y-2.5 text-xs">
                          {(() => {
                            const maxPatterns = Math.max(
                              1,
                              ...loadState.stats.top_tactics.map((t) => t.pattern_count),
                            );
                            return loadState.stats.top_tactics.map((tac) => (
                              <li key={tac.tactic} className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="truncate font-medium text-slate-200">
                                    {tac.tactic}
                                  </span>
                                  <span className="shrink-0 font-mono text-[10px] text-slate-400 tabular-nums">
                                    {tac.pattern_count} pattern{tac.pattern_count === 1 ? "" : "s"}
                                  </span>
                                </div>
                                <div className="h-1.5 w-full overflow-hidden rounded-sm bg-navy-950">
                                  <div
                                    className="h-full rounded-sm bg-amber-400/90"
                                    style={{
                                      width: `${Math.max(4, (tac.pattern_count / maxPatterns) * 100)}%`,
                                    }}
                                  />
                                </div>
                              </li>
                            ));
                          })()}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {/* Privacy Threshold Readout Panel */}
                <section
                  className="rounded-lg border border-slate-800 bg-navy-900 p-4"
                  aria-label="Privacy threshold policy"
                >
                  <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
                    <h2 className="flex items-center gap-1.5 font-mono text-xs font-semibold uppercase tracking-widest text-slate-200">
                      <Lock className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                      Privacy Policy
                    </h2>
                    <span className="font-mono text-xs font-bold text-amber-300 tabular-nums">
                      &gt;= {loadState.stats.min_distinct_users_threshold} users
                    </span>
                  </div>
                  <ul className="mt-3 space-y-2 text-[11px] leading-relaxed text-slate-400">
                    <li className="flex items-start gap-2">
                      <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-teal-400" />
                      <span>
                        Only opaque keyed HMAC signatures are stored — raw messages and screenshots
                        are discarded.
                      </span>
                    </li>
                    <li className="flex items-start gap-2">
                      <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-amber-400" />
                      <span>
                        Each feedback metric requires its own minimum answered-response threshold
                        before percentages display.
                      </span>
                    </li>
                    <li className="flex items-start gap-2">
                      <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-slate-500" />
                      <span>
                        Community matches are corroborating signals, never standalone proof of
                        fraud.
                      </span>
                    </li>
                  </ul>
                </section>

                {/* Manage personal contributions inside side rail */}
                <Card className="border-slate-800 bg-navy-900">
                  <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-white">
                    Manage My Contributions
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">
                    {user
                      ? "Remove all of your own CrowdShield report receipts and feedback responses. Affected community counts are recomputed automatically without touching other users' data."
                      : "Sign in to contribute anonymized patterns, submit impact feedback, or delete your personal contributions."}
                  </p>

                  <div className="mt-3.5">
                    {user ? (
                      <div className="flex flex-wrap gap-2">
                        {confirmDelete ? (
                          <>
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={deleting}
                              onClick={() => void handleDeleteContributions()}
                              className="border-rose-500/50 bg-rose-500/20 text-rose-100 hover:bg-rose-500/30"
                            >
                              {deleting ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                              ) : (
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              )}
                              Confirm Delete
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={deleting}
                              onClick={() => setConfirmDelete(false)}
                            >
                              Cancel
                            </Button>
                          </>
                        ) : (
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => {
                              setDeleteResult(null);
                              setDeleteError(null);
                              setConfirmDelete(true);
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            Delete My Contributions
                          </Button>
                        )}
                      </div>
                    ) : (
                      <Link
                        to="/login"
                        className="inline-flex w-full items-center justify-center rounded-lg border border-teal-400/40 bg-teal-500/15 px-4 py-2 text-xs font-semibold text-teal-200 transition-colors hover:bg-teal-500/25"
                      >
                        Sign In
                      </Link>
                    )}
                  </div>

                  {deleteError && (
                    <div
                      role="alert"
                      className="mt-3 flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-100"
                    >
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
                      <span>{deleteError}</span>
                    </div>
                  )}

                  {deleteResult && (
                    <div
                      role="status"
                      className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-100"
                    >
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
                      <span>
                        Deleted {deleteResult.reports_deleted} report
                        {deleteResult.reports_deleted === 1 ? "" : "s"} and{" "}
                        {deleteResult.feedback_deleted} feedback response
                        {deleteResult.feedback_deleted === 1 ? "" : "s"} ({deleteResult.clusters_removed}{" "}
                        empty pattern{deleteResult.clusters_removed === 1 ? "" : "s"} removed).
                      </span>
                    </div>
                  )}
                </Card>
              </aside>
            </div>
          </>
        )}

        {/* Manage personal contributions fallback when stats are loading/disabled/errored */}
        {loadState.status !== "ready" && (
          <Card className="border-slate-800 bg-navy-900">
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div>
                <h2 className="text-sm font-semibold text-white">Manage My Contributions</h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  {user
                    ? "Remove all of your own CrowdShield report receipts and feedback responses. Affected community counts are recomputed automatically without touching other users' data."
                    : "Sign in to contribute anonymized patterns, submit impact feedback, or delete your personal contributions."}
                </p>
              </div>

              {user ? (
                <div className="flex shrink-0 flex-wrap gap-2">
                  {confirmDelete ? (
                    <>
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={deleting}
                        onClick={() => void handleDeleteContributions()}
                        className="border-rose-500/50 bg-rose-500/20 text-rose-100 hover:bg-rose-500/30"
                      >
                        {deleting ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        ) : (
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        Confirm Delete
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={deleting}
                        onClick={() => setConfirmDelete(false)}
                      >
                        Cancel
                      </Button>
                    </>
                  ) : (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setDeleteResult(null);
                        setDeleteError(null);
                        setConfirmDelete(true);
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Delete My Contributions
                    </Button>
                  )}
                </div>
              ) : (
                <Link
                  to="/login"
                  className="shrink-0 rounded-lg border border-teal-400/40 bg-teal-500/15 px-4 py-2 text-xs font-semibold text-teal-200 transition-colors hover:bg-teal-500/25"
                >
                  Sign In
                </Link>
              )}
            </div>

            {deleteError && (
              <div
                role="alert"
                className="mt-3 flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-100"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
                <span>{deleteError}</span>
              </div>
            )}

            {deleteResult && (
              <div
                role="status"
                className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-100"
              >
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
                <span>
                  Deleted {deleteResult.reports_deleted} report
                  {deleteResult.reports_deleted === 1 ? "" : "s"} and{" "}
                  {deleteResult.feedback_deleted} feedback response
                  {deleteResult.feedback_deleted === 1 ? "" : "s"} ({deleteResult.clusters_removed}{" "}
                  empty pattern{deleteResult.clusters_removed === 1 ? "" : "s"} removed).
                </span>
              </div>
            )}
          </Card>
        )}
      </div>
    </AppShell>
  );
}
