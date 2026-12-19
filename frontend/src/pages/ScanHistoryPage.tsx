import {
  AlertCircle,
  ArrowRight,
  Clock,
  History,
  Loader2,
  RotateCcw,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { RiskBadge } from "../components/ui/RiskBadge";
import { useAuth } from "../context/AuthContext";
import {
  deleteScanHistoryRecord,
  listScanHistory,
} from "../services/scanHistory";
import type { ScanHistoryRecord } from "../types/history";

function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function truncatePreview(text: string, maxLength = 150): string {
  const collapsed = text.replace(/\s+/g, " ").trim();
  if (collapsed.length <= maxLength) return collapsed;
  return `${collapsed.slice(0, maxLength).trimEnd()}…`;
}

export function ScanHistoryPage() {
  const { user } = useAuth();
  const [records, setRecords] = useState<ScanHistoryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    if (!user?.id) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const items = await listScanHistory(user.id);
      setRecords(items);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not load your scan history.",
      );
    } finally {
      setLoading(false);
    }
  }, [user?.id]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleConfirmDelete(id: string) {
    if (!user?.id) return;
    setDeletingId(id);
    setDeleteError(null);
    try {
      const deleted = await deleteScanHistoryRecord(id, user.id);
      if (!deleted) {
        setDeleteError("Record could not be deleted (it may no longer exist or you lack access).");
        return;
      }
      setRecords((prev) => prev.filter((item) => item.id !== id));
      setConfirmDeleteId(null);
    } catch (err) {
      setDeleteError(
        err instanceof Error ? err.message : "Could not delete this scan record.",
      );
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <AppShell
      title="Scan History"
      subtitle="Your private saved scans, isolated by Supabase Row Level Security."
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 border-l-2 border-l-teal-400 bg-navy-900 px-4 py-2.5">
          <div className="flex items-center gap-2 text-xs text-slate-300">
            <History className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
            <span>Only you can view or delete these saved records.</span>
          </div>
          <Link
            to="/scanner"
            className="inline-flex items-center gap-1.5 rounded-lg border border-teal-400/60 bg-teal-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-teal-400"
          >
            New Scan
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>

        {deleteError && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3.5 text-xs text-rose-100 sm:text-sm"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
            <span>{deleteError}</span>
          </div>
        )}

        {loading && (
          <Card className="flex flex-col items-center justify-center py-12 text-center" role="status">
            <Loader2 className="h-6 w-6 animate-spin text-teal-400" aria-hidden="true" />
            <p className="mt-3 font-mono text-xs text-slate-400">Loading your scan history…</p>
          </Card>
        )}

        {!loading && error && (
          <Card className="border-rose-500/35 bg-rose-500/10">
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div className="flex items-start gap-3">
                <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-300" aria-hidden="true" />
                <div>
                  <h2 className="text-sm font-semibold text-rose-200">
                    Could not load scan history
                  </h2>
                  <p className="mt-1 text-xs text-rose-100/90 sm:text-sm">{error}</p>
                </div>
              </div>
              <Button variant="secondary" size="sm" onClick={() => void loadHistory()}>
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Retry
              </Button>
            </div>
          </Card>
        )}

        {!loading && !error && records.length === 0 && (
          <Card className="py-12 text-center">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg border border-slate-700 bg-navy-950 text-teal-400">
              <History className="h-5 w-5" aria-hidden="true" />
            </div>
            <h2 className="mt-4 text-base font-bold text-white">No saved scans yet</h2>
            <p className="mx-auto mt-1.5 max-w-md text-xs text-slate-400 sm:text-sm">
              Scans are not saved automatically. Run the Universal Scam Scanner and opt in to
              saving results when you want to keep a record.
            </p>
            <div className="mt-5">
              <Link
                to="/scanner"
                className="inline-flex items-center gap-2 rounded-lg border border-teal-400/60 bg-teal-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-teal-400 sm:text-sm"
              >
                Open Scam Scanner
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
            </div>
          </Card>
        )}

        {!loading && !error && records.length > 0 && (
          <div
            className="divide-y divide-slate-800 overflow-hidden rounded-lg border border-slate-800 bg-navy-900"
            data-testid="scan-history-list"
          >
            {records.map((record) => {
              const isConfirming = confirmDeleteId === record.id;
              const isDeleting = deletingId === record.id;
              const indicatorCount = record.detected_indicators?.length ?? 0;
              const stripe =
                record.risk_level === "HIGH"
                  ? "border-l-2 border-l-rose-500"
                  : record.risk_level === "MEDIUM"
                    ? "border-l-2 border-l-amber-400"
                    : "border-l-2 border-l-teal-400";

              return (
                <article
                  key={record.id}
                  className={`px-4 py-3.5 transition-colors hover:bg-navy-850/60 ${stripe}`}
                >
                  <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <RiskBadge level={record.risk_level} label={record.risk_label} />
                        <Badge variant="neutral">Score: {record.risk_score}/100</Badge>
                        <Badge variant={record.analysis_mode === "mock" ? "warning" : "info"}>
                          {record.analysis_mode === "mock" ? "MOCK" : "AI"}
                        </Badge>
                        <Badge variant="neutral">{record.message_type.replace(/_/g, " ")}</Badge>
                      </div>

                      <p className="break-words font-mono text-xs leading-relaxed text-slate-200 sm:text-sm">
                        {truncatePreview(record.scan_input)}
                      </p>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-slate-400">
                        <span className="inline-flex items-center gap-1">
                          <Clock className="h-3 w-3" aria-hidden="true" />
                          {formatTimestamp(record.created_at)}
                        </span>
                        <span>
                          {indicatorCount} indicator{indicatorCount === 1 ? "" : "s"}
                        </span>
                        <span>
                          {record.scam_dna_results?.length ?? 0} Scam DNA tactic
                          {(record.scam_dna_results?.length ?? 0) === 1 ? "" : "s"}
                        </span>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <Link
                        to={`/history/${record.id}`}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-teal-400/35 bg-teal-500/10 px-3 py-1.5 font-mono text-xs font-semibold text-teal-200 transition-colors hover:bg-teal-500/20"
                      >
                        View Result
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </Link>

                      {isConfirming ? (
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => void handleConfirmDelete(record.id)}
                            disabled={isDeleting}
                            className="border-rose-500/50 bg-rose-500/20 text-rose-100 hover:bg-rose-500/30"
                          >
                            {isDeleting ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                            ) : (
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                            Confirm Delete
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => setConfirmDeleteId(null)}
                            disabled={isDeleting}
                          >
                            Cancel
                          </Button>
                        </div>
                      ) : (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setDeleteError(null);
                            setConfirmDeleteId(record.id);
                          }}
                          className="text-slate-400 hover:text-rose-300"
                          aria-label={`Delete scan from ${formatTimestamp(record.created_at)}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Delete
                        </Button>
                      )}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>
    </AppShell>
  );
}
