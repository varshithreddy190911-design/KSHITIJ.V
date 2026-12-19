import { AlertTriangle, CheckCircle2, FileText, Info, ScanText } from "lucide-react";
import { Link } from "react-router-dom";
import type { ScreenshotScanResponse } from "../../../types/api";
import { Badge } from "../../ui/Badge";
import { Card } from "../../ui/Card";
import { CommunityImpactPrompt } from "../crowdshield/CommunityImpactPrompt";
import { CrowdShieldMatchCard } from "../crowdshield/CrowdShieldMatchCard";
import { ScanResultsPanel } from "../scanner/ScanResultsPanel";

interface ScreenshotResultsPanelProps {
  result: ScreenshotScanResponse;
}

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ScreenshotResultsPanel({ result }: ScreenshotResultsPanelProps) {
  const { ocr, screenshot, analysis, crowdshield_contribution: contribution } = result;
  const languageFallback =
    ocr.language_requested === "hi"
      ? ocr.language_used !== "hin"
      : ocr.language_requested === "te"
        ? ocr.language_used !== "tel"
        : false;
  const feedbackClusterId =
    contribution?.cluster_id ??
    (analysis?.crowdshield?.status === "matched" ? analysis.crowdshield.cluster_id : null) ??
    null;

  return (
    <section
      aria-label="Screenshot OCR and analysis results"
      className="space-y-6"
      data-testid="screenshot-results-panel"
    >
      {/* 1. Extracted Text (OCR) — clearly separated from scam analysis */}
      <Card className="border-slate-800 border-t-2 border-t-teal-400">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
          <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-widest text-white sm:text-sm">
            <ScanText className="h-4 w-4 text-teal-400" aria-hidden="true" />
            Extracted Text (Local OCR)
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={ocr.ocr_succeeded ? "info" : "warning"}>
              {ocr.ocr_succeeded ? "Text Extracted" : "No Readable Text"}
            </Badge>
            <Badge variant="neutral">
              {screenshot.format} · {screenshot.width}×{screenshot.height} ·{" "}
              {formatFileSize(screenshot.size_bytes)}
            </Badge>
            <Badge variant={languageFallback ? "warning" : "neutral"}>
              OCR lang: {ocr.language_used}
            </Badge>
          </div>
        </div>

        {ocr.warnings.length > 0 && (
          <ul className="mt-4 space-y-2">
            {ocr.warnings.map((warning, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-100"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                <span>{warning}</span>
              </li>
            ))}
          </ul>
        )}

        {ocr.ocr_succeeded ? (
          <div className="mt-4">
            <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-500">
              <span className="inline-flex items-center gap-1">
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                Engine: {ocr.engine} (requested: {ocr.language_requested}, used: {ocr.language_used})
              </span>
              <span className="tabular-nums">{ocr.character_count} chars</span>
            </div>
            <pre className="mt-2 max-h-72 overflow-y-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-navy-950 p-4 font-mono text-xs leading-relaxed text-slate-200 sm:text-sm">
              {ocr.extracted_text}
            </pre>
          </div>
        ) : (
          <p className="mt-4 text-sm text-slate-300">
            OCR could not extract readable text from this screenshot. Scam analysis was{" "}
            <strong className="text-white">not</strong> run so PhishGuard never invents a result.
            Try uploading a sharper, higher-contrast cropped screenshot.
          </p>
        )}

        <p className="mt-4 flex items-start gap-2 border-t border-slate-800 pt-3 text-xs text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-teal-400" aria-hidden="true" />
          <span>{result.retention_notice}</span>
        </p>
      </Card>

      {/* 2. Optional private CrowdShield contribution confirmation (server-attested OCR provenance) */}
      {contribution && (
        <Card
          className="border-emerald-500/35 bg-emerald-500/10 py-3.5"
          data-testid="screenshot-crowdshield-contribution"
        >
          <div className="flex flex-wrap items-start justify-between gap-3 text-xs text-emerald-100 sm:text-sm">
            <div className="flex items-start gap-2">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
              <div>
                <p className="font-semibold text-emerald-100">
                  Anonymized OCR Pattern Shared with CrowdShield
                </p>
                <p className="mt-0.5 text-xs text-emerald-100/90">
                  {contribution.note} ({contribution.total_reports} report
                  {contribution.total_reports === 1 ? "" : "s"} · {contribution.distinct_users}{" "}
                  distinct user{contribution.distinct_users === 1 ? "" : "s"}). No screenshot or raw
                  text was stored.
                </p>
              </div>
            </div>
            <Link
              to="/crowdshield"
              className="shrink-0 text-xs font-semibold text-emerald-200 hover:text-white hover:underline"
            >
              Open CrowdShield
            </Link>
          </div>
        </Card>
      )}

      {/* 3. Reused Phase 2 Scam Analysis of OCR-Extracted Text */}
      {analysis && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2 px-1">
            <Badge variant={result.external_ai_used ? "info" : "warning"}>
              Analysis Source: OCR-Extracted Text
            </Badge>
            <Badge variant="neutral">
              {result.external_ai_used ? "External AI Used (Opted In)" : "Offline Rule Engine"}
            </Badge>
          </div>
          <ScanResultsPanel message={ocr.extracted_text} result={analysis} />
          {analysis.crowdshield && <CrowdShieldMatchCard match={analysis.crowdshield} />}
          {feedbackClusterId && <CommunityImpactPrompt clusterId={feedbackClusterId} />}
        </div>
      )}
    </section>
  );
}
