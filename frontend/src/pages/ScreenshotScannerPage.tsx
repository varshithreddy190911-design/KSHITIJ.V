import {
  AlertCircle,
  BookmarkCheck,
  CheckCircle2,
  ImagePlus,
  Loader2,
  Replace,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from "react";
import { Link } from "react-router-dom";
import { ScreenshotResultsPanel } from "../components/features/screenshot/ScreenshotResultsPanel";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { useAuth } from "../context/AuthContext";
import { ApiError, scanScreenshot } from "../services/api";
import { saveScanToHistory } from "../services/scanHistory";
import type { ScreenshotScanResponse } from "../types/api";

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB
const ALLOWED_MIME_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);
const ALLOWED_EXT_RE = /\.(png|jpe?g|webp)$/i;

type SaveState =
  | { status: "idle" }
  | { status: "saving" }
  | { status: "saved"; id: string }
  | { status: "error"; message: string };

export function ScreenshotScannerPage() {
  const { user, session } = useAuth();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [language, setLanguage] = useState("en");
  const [consent, setConsent] = useState(false);
  const [externalAiConsent, setExternalAiConsent] = useState(false);
  const [saveToHistory, setSaveToHistory] = useState(false);
  const [communityConsent, setCommunityConsent] = useState(false);

  const [isLoading, setIsLoading] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [result, setResult] = useState<ScreenshotScanResponse | null>(null);
  const [saveState, setSaveState] = useState<SaveState>({ status: "idle" });

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const resultsRef = useRef<HTMLDivElement | null>(null);

  // Clean up object URLs to prevent memory leaks.
  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL?.(previewUrl);
      }
    };
  }, [previewUrl]);

  function applySelectedFile(file: File) {
    setApiError(null);
    setResult(null);
    setSaveState({ status: "idle" });

    if (file.size === 0) {
      setValidationError("The selected file is empty.");
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setValidationError("Image exceeds the 5.0 MB upload limit.");
      return;
    }
    const validMime = file.type ? ALLOWED_MIME_TYPES.has(file.type.toLowerCase()) : false;
    const validExt = ALLOWED_EXT_RE.test(file.name);
    if (!validMime || !validExt) {
      setValidationError(
        "Unsupported file type. Please choose a static PNG, JPG, JPEG, or WebP screenshot.",
      );
      return;
    }

    if (previewUrl) {
      URL.revokeObjectURL?.(previewUrl);
    }

    setValidationError(null);
    setSelectedFile(file);
    const nextUrl =
      typeof URL.createObjectURL === "function" ? URL.createObjectURL(file) : null;
    setPreviewUrl(nextUrl);
  }

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (file) {
      applySelectedFile(file);
    }
    // Allow picking the same file again after clearing.
    event.target.value = "";
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer?.files?.[0];
    if (file) {
      applySelectedFile(file);
    }
  }

  function handleRemoveFile() {
    if (previewUrl) {
      URL.revokeObjectURL?.(previewUrl);
    }
    setSelectedFile(null);
    setPreviewUrl(null);
    setResult(null);
    setSaveState({ status: "idle" });
    setValidationError(null);
    setApiError(null);
  }

  async function persistOcrAnalysis(data: ScreenshotScanResponse) {
    if (!user?.id || !consent || !data.analysis || !data.ocr.extracted_text.trim()) return;
    setSaveState({ status: "saving" });
    try {
      // Saves ONLY OCR-extracted text & analysis result — NEVER the original screenshot image.
      const saved = await saveScanToHistory({
        userId: user.id,
        message: data.ocr.extracted_text,
        messageType: "other",
        language,
        consent: true,
        result: data.analysis,
      });
      setSaveState({ status: "saved", id: saved.id });
    } catch (err) {
      setSaveState({
        status: "error",
        message:
          err instanceof Error
            ? err.message
            : "Scan finished, but could not save OCR text to Scan History.",
      });
    }
  }

  async function runScreenshotScan() {
    setApiError(null);
    setValidationError(null);
    setSaveState({ status: "idle" });

    if (!selectedFile) {
      setValidationError("Please select a PNG, JPG, JPEG, or WebP screenshot first.");
      return;
    }
    if (!consent) {
      setValidationError(
        "Please confirm consent to upload and process this screenshot locally on the PhishGuard backend.",
      );
      return;
    }

    setIsLoading(true);
    try {
      const shareInline = Boolean(user && session?.access_token && communityConsent);
      const data = await scanScreenshot({
        file: selectedFile,
        consent: true,
        externalAiConsent,
        language,
        communityConsent: shareInline,
        accessToken: shareInline ? session?.access_token : null,
      });
      setResult(data);
      if (user && consent && saveToHistory && data.analysis && data.ocr.ocr_succeeded) {
        void persistOcrAnalysis(data);
      }
      setTimeout(() => {
        resultsRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
      }, 50);
    } catch (error) {
      if (error instanceof ApiError) {
        setApiError(error.message);
      } else {
        setApiError(
          "Could not reach the PhishGuard backend. Make sure FastAPI is running on port 8000 and try again.",
        );
      }
    } finally {
      setIsLoading(false);
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void runScreenshotScan();
  }

  return (
    <AppShell
      title="Screenshot Scanner & OCR"
      subtitle="Validated in-memory backend OCR · No image storage"
    >
      <div className="space-y-4">
        {/* Slim accurate server-side privacy notice strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 border-l-2 border-l-teal-400 bg-navy-900 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5 text-slate-300">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-teal-400" aria-hidden="true" />
            <span className="font-semibold text-white">Server-Side Local OCR</span>
            <span className="hidden text-slate-500 sm:inline">—</span>
            <span className="text-slate-400">
              Processed in memory on the{" "}
              <strong className="text-slate-200">PhishGuard backend server</strong> (not on your
              device). Original image is never saved or sent externally.
            </span>
          </div>
          <Badge variant="info">LOCAL OCR</Badge>
        </div>

        {/* 2-Column OCR Forensics Workbench */}
        <form onSubmit={handleSubmit} noValidate>
          <div className="grid gap-4 md:grid-cols-12 md:items-start">
            {/* Left col: Image Ingestion & Preview Console */}
            <div className="min-w-0 overflow-hidden rounded-lg border border-slate-800 bg-navy-900 md:col-span-7 xl:col-span-8">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-navy-950/60 px-4 py-2.5">
                <span className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-200">
                  Screenshot Ingestion
                </span>
                <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  PNG · JPG · JPEG · WebP · Max 5 MB
                </span>
              </div>

              <input
                ref={fileInputRef}
                id="screenshot-file-input"
                type="file"
                accept="image/png,image/jpeg,image/webp"
                onChange={handleFileChange}
                className="sr-only"
                aria-label="Choose screenshot image"
              />

              <div className="p-4">
                {!selectedFile ? (
                  <div
                    onDragOver={(e) => {
                      e.preventDefault();
                      setIsDragging(true);
                    }}
                    onDragLeave={() => setIsDragging(false)}
                    onDrop={handleDrop}
                    onClick={() => fileInputRef.current?.click()}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        fileInputRef.current?.click();
                      }
                    }}
                    className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-16 text-center transition-colors ${
                      isDragging
                        ? "border-teal-400 bg-teal-500/10"
                        : "border-slate-700 bg-navy-950 hover:border-teal-500/60 hover:bg-navy-900"
                    }`}
                  >
                    <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-slate-700 bg-navy-900 text-teal-400">
                      <ImagePlus className="h-5 w-5" aria-hidden="true" />
                    </div>
                    <p className="mt-4 text-sm font-semibold text-white">
                      Drag &amp; drop a screenshot here, or click to select
                    </p>
                    <p className="mt-1 font-mono text-[11px] text-slate-500">
                      Static single image only (no SVG, GIF, PDF) · Manual submit required
                    </p>
                    <p className="mt-2 text-[11px] text-slate-500">
                      Selecting a file does NOT upload it automatically.
                    </p>
                  </div>
                ) : (
                  <div className="rounded-lg border border-slate-800 bg-navy-950 p-4">
                    <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
                      {previewUrl && (
                        <div className="overflow-hidden rounded-md border border-slate-700 bg-navy-900 sm:w-64 sm:shrink-0">
                          <img
                            src={previewUrl}
                            alt={`Preview of ${selectedFile.name}`}
                            className="max-h-64 w-full object-contain"
                          />
                        </div>
                      )}

                      <div className="flex-1 space-y-2.5">
                        <p className="break-all font-mono text-xs font-semibold text-white sm:text-sm">
                          {selectedFile.name}
                        </p>
                        <div className="grid grid-cols-2 gap-2">
                          <div className="rounded border border-slate-800 bg-navy-900 px-2.5 py-1.5">
                            <p className="font-mono text-[9px] uppercase text-slate-500">MIME</p>
                            <p className="font-mono text-[11px] text-slate-200">
                              {selectedFile.type || "image"}
                            </p>
                          </div>
                          <div className="rounded border border-slate-800 bg-navy-900 px-2.5 py-1.5">
                            <p className="font-mono text-[9px] uppercase text-slate-500">Size</p>
                            <p className="font-mono text-[11px] text-slate-200 tabular-nums">
                              {(selectedFile.size / 1024).toFixed(1)} KB
                            </p>
                          </div>
                        </div>
                        <p className="text-[11px] text-teal-300">
                          Ready to upload (not sent yet)
                        </p>
                        <div className="flex flex-wrap gap-2 pt-1">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => fileInputRef.current?.click()}
                            disabled={isLoading}
                          >
                            <Replace className="h-3.5 w-3.5" aria-hidden="true" />
                            Replace Image
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={handleRemoveFile}
                            disabled={isLoading}
                            className="text-slate-300 hover:text-rose-300"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            Remove
                          </Button>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Right col: OCR Settings & 4-Tier Consent Inspector */}
            <aside className="min-w-0 flex flex-col gap-3 rounded-lg border border-slate-800 bg-navy-900 p-4 md:col-span-5 xl:col-span-4">
              <div className="border-b border-slate-800 pb-2.5">
                <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-white">
                  OCR &amp; Consent Controls
                </h2>
              </div>

              <div>
                <label
                  htmlFor="screenshot-language-select"
                  className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                >
                  OCR Language Hint
                </label>
                <select
                  id="screenshot-language-select"
                  value={language}
                  onChange={(e) => setLanguage(e.target.value)}
                  className="mt-1.5 w-full rounded-md border border-slate-700 bg-navy-950 px-3 py-2 text-xs text-slate-100 focus:border-teal-400 focus:outline-none"
                >
                  <option value="en">English (eng)</option>
                  <option value="hi">Hindi (hin — falls back to eng if missing)</option>
                  <option value="te">Telugu (tel — falls back to eng if missing)</option>
                </select>
              </div>

              <div className="space-y-2 border-t border-slate-800 pt-3">
                <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Separate Explicit Consents
                </p>

                {/* 1. Required local OCR processing consent */}
                <label
                  htmlFor="screenshot-consent-checkbox"
                  className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-700 bg-navy-950 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-teal-500/45"
                >
                  <input
                    id="screenshot-consent-checkbox"
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => {
                      setConsent(e.target.checked);
                      if (validationError) setValidationError(null);
                    }}
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-teal-500"
                  />
                  <span>
                    <strong className="text-white">I consent</strong> to uploading this screenshot
                    to the PhishGuard backend for local in-memory OCR and offline analysis
                    (required). Avoid unredacted OTPs, passwords, or ID cards.
                  </span>
                </label>

                {/* 2. Separate optional external AI consent */}
                <label
                  htmlFor="screenshot-external-ai-consent"
                  className="flex cursor-pointer items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/5 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-amber-400/50"
                >
                  <input
                    id="screenshot-external-ai-consent"
                    type="checkbox"
                    checked={externalAiConsent}
                    onChange={(e) => setExternalAiConsent(e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-amber-500"
                  />
                  <span>
                    <strong className="text-amber-200">
                      Optional — allow third-party AI analysis of extracted text
                    </strong>
                    : Only <strong className="text-white">OCR-extracted text</strong> (never the
                    image) would be sent if enabled (disabled in Mock Mode).
                  </span>
                </label>

                {/* 3 & 4. Optional Scan History & CrowdShield consents (authenticated only) */}
                {user ? (
                  <>
                    <label
                      htmlFor="screenshot-save-history-checkbox"
                      className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-800 bg-navy-950/70 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-slate-600"
                    >
                      <input
                        id="screenshot-save-history-checkbox"
                        type="checkbox"
                        checked={saveToHistory}
                        onChange={(e) => setSaveToHistory(e.target.checked)}
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-teal-500"
                      />
                      <span>
                        <strong className="text-teal-200">
                          Optional — save extracted text &amp; analysis to my private Scan History
                        </strong>
                        . RLS-protected.{" "}
                        <strong className="text-white">The original screenshot is never stored.</strong>
                      </span>
                    </label>

                    <label
                      htmlFor="screenshot-community-consent-checkbox"
                      className="flex cursor-pointer items-start gap-2.5 rounded-md border border-emerald-500/25 bg-emerald-500/5 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-emerald-400/45"
                    >
                      <input
                        id="screenshot-community-consent-checkbox"
                        type="checkbox"
                        checked={communityConsent}
                        onChange={(e) => setCommunityConsent(e.target.checked)}
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-emerald-500"
                      />
                      <span>
                        <strong className="text-emerald-200">
                          Optional — contribute anonymized OCR pattern to CrowdShield
                        </strong>
                        . OCR text is processed temporarily in backend memory during this request;{" "}
                        <strong className="text-white">screenshots are never persisted</strong>, and
                        only privacy-preserving keyed signatures are retained. Public only after 2+
                        distinct users report them.
                      </span>
                    </label>
                  </>
                ) : (
                  <p className="rounded-md border border-slate-800 bg-navy-950/50 px-2.5 py-2 text-[11px] text-slate-400">
                    Stateless mode.{" "}
                    <Link to="/login" className="font-semibold text-teal-400 hover:underline">
                      Sign in
                    </Link>{" "}
                    to optionally save extracted text results or contribute anonymized OCR patterns.
                  </p>
                )}
              </div>

              {validationError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{validationError}</span>
                </div>
              )}

              {apiError && (
                <div
                  role="alert"
                  className="space-y-2 rounded-md border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-100"
                >
                  <div className="flex items-start gap-2">
                    <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-300" aria-hidden="true" />
                    <span>{apiError}</span>
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void runScreenshotScan()}
                    disabled={isLoading}
                    className="w-full"
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    Retry
                  </Button>
                </div>
              )}

              <Button type="submit" size="lg" disabled={isLoading} className="w-full">
                {isLoading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    Validating &amp; extracting text…
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    Scan Screenshot
                  </>
                )}
              </Button>

              <p className="text-center font-mono text-[10px] text-slate-500">
                Image never saved · Text never logged
              </p>
            </aside>
          </div>
        </form>

        {result && (
          <div ref={resultsRef} className="space-y-4">
            {saveState.status === "saving" && (
              <div className="flex items-center gap-2.5 rounded-lg border border-teal-500/35 bg-teal-500/10 px-4 py-2.5 text-xs text-teal-100">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-teal-300" aria-hidden="true" />
                Saving OCR text &amp; analysis to your private history (image is NOT saved)…
              </div>
            )}

            {saveState.status === "saved" && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-100">
                <span className="inline-flex items-center gap-2">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-300" aria-hidden="true" />
                  Saved extracted text &amp; analysis to Scan History (original image was not
                  stored).
                </span>
                <Link
                  to={`/history/${saveState.id}`}
                  className="inline-flex items-center gap-1.5 font-semibold text-emerald-200 hover:text-white hover:underline"
                >
                  <BookmarkCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  View in History
                </Link>
              </div>
            )}

            {saveState.status === "error" && (
              <div
                className="flex flex-col justify-between gap-3 rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 sm:flex-row sm:items-center"
                role="alert"
              >
                <div className="flex items-start gap-2 text-xs text-rose-100">
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-300" aria-hidden="true" />
                  <span>{saveState.message}</span>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void persistOcrAnalysis(result)}
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry Save
                </Button>
              </div>
            )}

            <ScreenshotResultsPanel result={result} />
          </div>
        )}
      </div>
    </AppShell>
  );
}
