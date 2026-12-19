import {
  AlertCircle,
  ArrowLeft,
  Clock,
  Loader2,
  RotateCcw,
  ShieldQuestion,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ScanResultsPanel } from "../components/features/scanner/ScanResultsPanel";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { useAuth } from "../context/AuthContext";
import {
  deleteScanHistoryRecord,
  getScanHistoryById,
  historyRecordToScanResponse,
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

export function ScanHistoryDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();
  const navigate = useNavigate();

  const [record, setRecord] = useState<ScanHistoryRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const loadRecord = useCallback(async () => {
    if (!user?.id || !id) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await getScanHistoryById(id, user.id);
      setRecord(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load this scan record.");
    } finally {
      setLoading(false);
    }
  }, [id, user?.id]);

  useEffect(() => {
    void loadRecord();
  }, [loadRecord]);

  async function handleDelete() {
    if (!user?.id || !record) return;
    setDeleting(true);
    setError(null);
    try {
      const deleted = await deleteScanHistoryRecord(record.id, user.id);
      if (!deleted) {
        setError("Record could not be deleted (it may no longer exist or you lack access).");
        setConfirmDelete(false);
        return;
      }
      navigate("/history", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete this scan record.");
      setConfirmDelete(false);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppShell
      title="Saved Scan Result"
      subtitle="Historical analysis retrieved privately for your account."
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            to="/history"
            className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-teal-400 hover:text-teal-300 sm:text-sm"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Back to Scan History
          </Link>

          {record && (
            <div className="flex flex-wrap items-center gap-2">
              {confirmDelete ? (
                <>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void handleDelete()}
                    disabled={deleting}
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
                    onClick={() => setConfirmDelete(false)}
                    disabled={deleting}
                  >
                    Cancel
                  </Button>
                </>
              ) : (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setConfirmDelete(true)}
                  className="text-slate-400 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Delete Record
                </Button>
              )}
            </div>
          )}
        </div>

        {loading && (
          <Card className="flex flex-col items-center justify-center py-12 text-center" role="status">
            <Loader2 className="h-6 w-6 animate-spin text-teal-400" aria-hidden="true" />
            <p className="mt-3 font-mono text-xs text-slate-400">Loading saved scan…</p>
          </Card>
        )}

        {!loading && error && (
          <Card className="border-rose-500/35 bg-rose-500/10">
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div className="flex items-start gap-3">
                <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-300" aria-hidden="true" />
                <div>
                  <h2 className="text-sm font-semibold text-rose-200">Unable to load scan</h2>
                  <p className="mt-1 text-xs text-rose-100/90 sm:text-sm">{error}</p>
                </div>
              </div>
              <Button variant="secondary" size="sm" onClick={() => void loadRecord()}>
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Retry
              </Button>
            </div>
          </Card>
        )}

        {!loading && !error && !record && (
          <Card className="py-12 text-center">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg border border-slate-700 bg-navy-950 text-slate-300">
              <ShieldQuestion className="h-5 w-5" aria-hidden="true" />
            </div>
            <h2 className="mt-4 text-base font-bold text-white">
              Scan record not found or you do not have access
            </h2>
            <p className="mx-auto mt-1.5 max-w-md text-xs text-slate-400 sm:text-sm">
              This record may have been deleted, or it belongs to a different account and is
              protected by Row Level Security.
            </p>
            <div className="mt-5">
              <Link
                to="/history"
                className="inline-flex items-center gap-2 rounded-lg border border-teal-400/60 bg-teal-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-teal-400 sm:text-sm"
              >
                Return to Scan History
              </Link>
            </div>
          </Card>
        )}

        {!loading && !error && record && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <Clock className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                Saved {formatTimestamp(record.created_at)}
              </span>
              <Badge variant="neutral">{record.message_type.replace(/_/g, " ")}</Badge>
              <Badge variant="neutral">lang: {record.language}</Badge>
            </div>

            <ScanResultsPanel
              message={record.scan_input}
              result={historyRecordToScanResponse(record)}
            />
          </div>
        )}
      </div>
    </AppShell>
  );
}
