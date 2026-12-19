import { AlertTriangle, FileText, Info, ScanText } from "lucide-react";
import type { ScreenshotScanResponse } from "../../../types/api";
import { Badge } from "../../ui/Badge";
import { Card } from "../../ui/Card";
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
  const { ocr, screenshot, analysis } = result;
  const languageFallback =
    ocr.language_requested === "hi"
      ? ocr.language_used !== "hin"
      : ocr.language_requested === "te"
        ? ocr.language_used !== "tel"
        : false;

  return (
    <section
      aria-label="Screenshot OCR and analysis results"
      className="space-y-6"
      data-testid="screenshot-results-panel"
    >
      {/* 1. Extracted Text (OCR) — clearly separated from scam analysis */}
      <Card className="border-sky-500/30">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-blue-500/15 pb-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-sky-300">
            <ScanText className="h-4 w-4" aria-hidden="true" />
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
                className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-100"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                <span>{warning}</span>
              </li>
            ))}
          </ul>
        )}

        {ocr.ocr_succeeded ? (
          <div className="mt-4">
            <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1">
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                Engine: {ocr.engine} (requested: {ocr.language_requested}, used: {ocr.language_used})
              </span>
              <span className="font-mono">{ocr.character_count} chars</span>
            </div>
            <pre className="mt-2 max-h-72 overflow-y-auto whitespace-pre-wrap break-words rounded-xl border border-blue-500/15 bg-navy-950/90 p-4 font-mono text-xs leading-relaxed text-slate-200 sm:text-sm">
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

        <p className="mt-4 flex items-start gap-2 border-t border-blue-500/15 pt-3 text-xs text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
          <span>{result.retention_notice}</span>
        </p>
      </Card>

      {/* 2. Reused Phase 2 Scam Analysis of OCR-Extracted Text */}
      {analysis && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 px-1">
            <Badge variant={result.external_ai_used ? "info" : "warning"}>
              Analysis Source: OCR-Extracted Text
            </Badge>
            <Badge variant="neutral">
              {result.external_ai_used ? "External AI Used (Opted In)" : "Offline Rule Engine"}
            </Badge>
          </div>
          <ScanResultsPanel message={ocr.extracted_text} result={analysis} />
        </div>
      )}
    </section>
  );
}
