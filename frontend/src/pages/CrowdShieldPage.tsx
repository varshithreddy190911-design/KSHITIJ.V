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
      subtitle="Privacy-preserving scam pattern trends built strictly from corroborated community encounters."
    >
      <div className="space-y-6">
        {/* Privacy Guarantee & Non-Proof Banner */}
        <Card className="border-sky-500/30 bg-sky-500/5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div className="flex items-start gap-3">
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-300" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-slate-200 sm:text-sm">
                <p className="font-semibold text-sky-200">
                  Zero Raw Messages · Zero Screenshots · Zero Identities Exposed
                </p>
                <p className="mt-0.5 text-slate-300">
                  CrowdShield stores only opaque keyed HMAC signatures and tactic metadata — never
                  raw text, screenshots, reporter emails, or private fingerprints. Patterns appear
                  here only after at least <strong className="text-white">2 distinct users</strong>{" "}
                  report them. Community reports reflect encounters and are{" "}
                  <strong className="text-white">not proof</strong> that a message is fraudulent.
                </p>
              </div>
            </div>
            <Badge variant="info" className="self-start">
              Public · Read-Only
            </Badge>
          </div>
        </Card>

        {/* Loading state */}
        {loadState.status === "loading" && (
          <Card
            className="flex flex-col items-center justify-center py-14 text-center"
            role="status"
          >
            <Loader2 className="h-7 w-7 animate-spin text-sky-400" aria-hidden="true" />
            <p className="mt-3 text-sm text-slate-300">Loading CrowdShield statistics…</p>
          </Card>
        )}

        {/* Honest Disabled / Unconfigured state (zero fake metrics) */}
        {loadState.status === "disabled" && (
          <Card
            className="border-amber-500/35 bg-amber-500/5"
            data-testid="crowdshield-disabled-banner"
          >
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div className="flex items-start gap-3">
                <Info className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" aria-hidden="true" />
                <div className="text-xs leading-relaxed text-amber-100 sm:text-sm">
                  <p className="font-semibold text-amber-200">
                    CrowdShield Community Backend Is Not Enabled Yet
                  </p>
                  <p className="mt-1 text-slate-300">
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
          </Card>
        )}

        {/* Error state */}
        {loadState.status === "error" && (
          <Card className="border-rose-500/35 bg-rose-500/5" role="alert">
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div className="flex items-start gap-3">
                <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-300" aria-hidden="true" />
                <div>
                  <h2 className="text-sm font-semibold text-rose-200">
                    Unable to load CrowdShield data
                  </h2>
                  <p className="mt-1 text-xs text-rose-100/90 sm:text-sm">{loadState.message}</p>
                </div>
              </div>
              <Button variant="secondary" size="sm" onClick={() => void loadData(offset)}>
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Retry
              </Button>
            </div>
          </Card>
        )}

        {/* Live data */}
        {loadState.status === "ready" && (
          <>
            {/* Aggregate metrics */}
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <Card>
                <p className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-slate-400">
                  <ShieldAlert className="h-4 w-4 text-sky-400" aria-hidden="true" />
                  Public Patterns
                </p>
                <p className="mt-2 text-3xl font-extrabold text-white">
                  {loadState.stats.active_patterns}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Active corroborated clusters
                </p>
              </Card>

              <Card>
                <p className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-slate-400">
                  <Fingerprint className="h-4 w-4 text-blue-400" aria-hidden="true" />
                  Total Reports
                </p>
                <p className="mt-2 text-3xl font-extrabold text-white">
                  {loadState.stats.total_reports}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Cooldown-protected consented reports
                </p>
              </Card>

              <Card>
                <p className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-slate-400">
                  <Users className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                  Distinct Contributors
                </p>
                <p className="mt-2 text-3xl font-extrabold text-white">
                  {loadState.stats.distinct_contributors}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Unique accounts across public patterns
                </p>
              </Card>

              <Card>
                <p className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-slate-400">
                  <Lock className="h-4 w-4 text-amber-400" aria-hidden="true" />
                  Privacy Threshold
                </p>
                <p className="mt-2 text-3xl font-extrabold text-white">
                  {loadState.stats.min_distinct_users_threshold}+
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Min distinct users per public pattern
                </p>
              </Card>
            </div>

            {/* Community Impact section */}
            <section className="space-y-3" aria-labelledby="community-impact-heading">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2
                  id="community-impact-heading"
                  className="text-base font-semibold text-white"
                >
                  Community Impact
                </h2>
                <Badge variant="neutral">Independent per-question denominators</Badge>
              </div>
              <div className="grid gap-4 md:grid-cols-3">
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

            {/* Top Categories & Top Tactics */}
            {(loadState.stats.top_categories.length > 0 ||
              loadState.stats.top_tactics.length > 0) && (
              <div className="grid gap-4 md:grid-cols-2">
                <Card>
                  <h2 className="text-sm font-semibold uppercase tracking-wider text-sky-300">
                    Top Reported Categories
                  </h2>
                  <ul className="mt-3 space-y-2 text-xs sm:text-sm">
                    {loadState.stats.top_categories.map((cat) => (
                      <li
                        key={cat.category}
                        className="flex items-center justify-between rounded-xl border border-blue-500/10 bg-navy-950/60 px-3 py-2"
                      >
                        <span className="capitalize text-slate-200">
                          {formatLabel(cat.category)}
                        </span>
                        <span className="font-mono text-xs text-slate-400">
                          {cat.pattern_count} pattern{cat.pattern_count === 1 ? "" : "s"} ·{" "}
                          {cat.report_count} report{cat.report_count === 1 ? "" : "s"}
                        </span>
                      </li>
                    ))}
                  </ul>
                </Card>

                <Card>
                  <h2 className="text-sm font-semibold uppercase tracking-wider text-sky-300">
                    Top Manipulation Tactics
                  </h2>
                  <ul className="mt-3 space-y-2 text-xs sm:text-sm">
                    {loadState.stats.top_tactics.map((tac) => (
                      <li
                        key={tac.tactic}
                        className="flex items-center justify-between rounded-xl border border-blue-500/10 bg-navy-950/60 px-3 py-2"
                      >
                        <span className="text-slate-200">{tac.tactic}</span>
                        <span className="font-mono text-xs text-slate-400">
                          {tac.pattern_count} pattern{tac.pattern_count === 1 ? "" : "s"}
                        </span>
                      </li>
                    ))}
                  </ul>
                </Card>
              </div>
            )}

            {/* Public anonymized patterns list */}
            <section className="space-y-4" aria-labelledby="public-patterns-heading">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2
                  id="public-patterns-heading"
                  className="text-base font-semibold text-white"
                >
                  Corroborated Scam Patterns ({loadState.stats.min_distinct_users_threshold}+ users)
                </h2>
                <div className="flex gap-2">
                  <Link
                    to="/scanner"
                    className="text-xs font-semibold text-sky-400 hover:text-sky-300 hover:underline"
                  >
                    Scan a Message
                  </Link>
                  <span className="text-slate-600">·</span>
                  <Link
                    to="/screenshot"
                    className="text-xs font-semibold text-sky-400 hover:text-sky-300 hover:underline"
                  >
                    Scan a Screenshot
                  </Link>
                </div>
              </div>

              {loadState.clusters.length === 0 ? (
                <Card className="py-10 text-center" data-testid="crowdshield-empty-state">
                  <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-blue-500/20 bg-navy-850 text-sky-400">
                    <ShieldCheck className="h-6 w-6" aria-hidden="true" />
                  </div>
                  <h3 className="mt-4 text-base font-semibold text-white">
                    No corroborated public patterns yet
                  </h3>
                  <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-slate-400 sm:text-sm">
                    Patterns remain hidden until at least{" "}
                    {loadState.stats.min_distinct_users_threshold} distinct signed-in users
                    explicitly consent to report the same or similar scam pattern.
                  </p>
                </Card>
              ) : (
                <>
                  <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                    {loadState.clusters.map((cluster) => (
                      <Card
                        key={cluster.cluster_id}
                        className="flex flex-col justify-between border-blue-500/20"
                        data-testid="crowdshield-cluster-card"
                      >
                        <div>
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-sm font-semibold capitalize text-white">
                              {formatLabel(cluster.scam_category)}
                            </span>
                            <RiskBadge level={cluster.risk_level} />
                          </div>

                          <p className="mt-2 text-xs font-medium text-slate-200">
                            {cluster.total_reports} reports · {cluster.distinct_users} distinct
                            users
                          </p>
                          <p className="mt-1 text-[11px] text-slate-400">
                            First seen {formatDate(cluster.first_seen_at)} · Last seen{" "}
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

                        <p className="mt-4 border-t border-blue-500/10 pt-2.5 text-[11px] text-slate-500">
                          User-submitted encounters — not proof of fraud. Verify independently.
                        </p>
                      </Card>
                    ))}
                  </div>

                  {/* Pagination */}
                  {(offset > 0 || loadState.hasMore) && (
                    <div className="flex items-center justify-between pt-2">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={offset === 0}
                        onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                      >
                        <ChevronLeft className="h-4 w-4" aria-hidden="true" />
                        Previous
                      </Button>
                      <span className="text-xs text-slate-400">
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
          </>
        )}

        {/* Manage personal contributions (authenticated users only) */}
        <Card className="border-slate-700/60 bg-navy-900/70">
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
                className="shrink-0 rounded-xl border border-blue-400/30 bg-blue-500/10 px-4 py-2 text-xs font-semibold text-sky-200 hover:bg-blue-500/20"
              >
                Sign In
              </Link>
            )}
          </div>

          {deleteError && (
            <div
              role="alert"
              className="mt-3 flex items-start gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-100"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
              <span>{deleteError}</span>
            </div>
          )}

          {deleteResult && (
            <div
              role="status"
              className="mt-3 flex items-start gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-100"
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
      </div>
    </AppShell>
  );
}
