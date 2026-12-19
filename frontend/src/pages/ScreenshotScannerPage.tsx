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
import { Card } from "../components/ui/Card";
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
      subtitle="Phase 5 — Upload a suspicious screenshot for local backend OCR and scam analysis."
    >
      <div className="space-y-6">
        {/* Accurate privacy notice — never claims on-device processing */}
        <Card className="border-sky-500/30 bg-sky-500/5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-300" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-slate-200 sm:text-sm">
                <p className="font-semibold text-sky-200">
                  Server-Side Local OCR — Zero External Image Uploads
                </p>
                <p className="mt-0.5 text-slate-300">
                  Your screenshot is uploaded to the <strong className="text-white">PhishGuard backend server</strong>{" "}
                  and processed locally in memory on that server (not on your device). The original
                  image is never saved, logged, or sent to third-party OCR or AI services.
                </p>
              </div>
            </div>
            <Badge variant="warning" className="self-start sm:self-center">
              LOCAL OCR
            </Badge>
          </div>
        </Card>

        <Card>
          <form onSubmit={handleSubmit} noValidate className="space-y-5">
            {/* Hidden file input triggered by dropzone or replace button */}
            <input
              ref={fileInputRef}
              id="screenshot-file-input"
              type="file"
              accept="image/png,image/jpeg,image/webp"
              onChange={handleFileChange}
              className="sr-only"
              aria-label="Choose screenshot image"
            />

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
                className={`flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-12 text-center transition-colors ${
                  isDragging
                    ? "border-sky-400 bg-sky-500/10"
                    : "border-blue-500/30 bg-navy-950/70 hover:border-sky-400/60 hover:bg-navy-900"
                }`}
              >
                <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-sky-400/30 bg-sky-500/10 text-sky-300">
                  <ImagePlus className="h-6 w-6" aria-hidden="true" />
                </div>
                <p className="mt-4 text-sm font-semibold text-white">
                  Drag &amp; drop a screenshot here, or click to select
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  PNG, JPG, JPEG, or WebP · Max 5 MB · Static single image only (no SVG, GIF, PDF)
                </p>
                <p className="mt-2 text-[11px] text-slate-500">
                  Selecting a file does NOT upload it automatically.
                </p>
              </div>
            ) : (
              <div className="rounded-2xl border border-blue-500/25 bg-navy-950/80 p-4">
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
                  {previewUrl && (
                    <div className="overflow-hidden rounded-xl border border-slate-700/70 bg-navy-900 sm:w-56 sm:shrink-0">
                      <img
                        src={previewUrl}
                        alt={`Preview of ${selectedFile.name}`}
                        className="max-h-56 w-full object-contain"
                      />
                    </div>
                  )}

                  <div className="flex-1 space-y-2">
                    <p className="text-sm font-semibold text-white break-all">{selectedFile.name}</p>
                    <p className="text-xs text-slate-400">
                      {selectedFile.type || "image"} ·{" "}
                      {(selectedFile.size / 1024).toFixed(1)} KB · Ready to upload (not sent yet)
                    </p>
                    <div className="flex flex-wrap gap-2 pt-2">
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

            {/* OCR language + separate privacy consents */}
            <div className="grid gap-4 sm:grid-cols-12 sm:items-start">
              <div className="sm:col-span-4">
                <label
                  htmlFor="screenshot-language-select"
                  className="block text-xs font-semibold uppercase tracking-wider text-slate-400"
                >
                  OCR Language Hint
                </label>
                <select
                  id="screenshot-language-select"
                  value={language}
                  onChange={(e) => setLanguage(e.target.value)}
                  className="mt-2 w-full rounded-xl border border-blue-500/25 bg-navy-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-400 focus:outline-none"
                >
                  <option value="en">English (eng)</option>
                  <option value="hi">Hindi (hin — falls back to eng if missing)</option>
                  <option value="te">Telugu (tel — falls back to eng if missing)</option>
                </select>
              </div>

              <div className="space-y-2.5 sm:col-span-8">
                {/* 1. Required local OCR processing consent */}
                <label
                  htmlFor="screenshot-consent-checkbox"
                  className="flex cursor-pointer items-start gap-3 rounded-xl border border-blue-500/20 bg-navy-950/70 p-3.5 text-xs leading-relaxed text-slate-300 transition-colors hover:border-blue-400/35"
                >
                  <input
                    id="screenshot-consent-checkbox"
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => {
                      setConsent(e.target.checked);
                      if (validationError) setValidationError(null);
                    }}
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-500 accent-sky-500"
                  />
                  <span>
                    <strong className="text-white">I consent</strong> to uploading this screenshot
                    to the PhishGuard backend for local in-memory OCR and offline analysis
                    (required). Avoid uploading unredacted OTPs, passwords, or ID cards.
                  </span>
                </label>

                {/* 2. Separate optional external AI consent */}
                <label
                  htmlFor="screenshot-external-ai-consent"
                  className="flex cursor-pointer items-start gap-3 rounded-xl border border-amber-500/25 bg-amber-500/5 p-3 text-xs leading-relaxed text-slate-300 transition-colors hover:border-amber-400/40"
                >
                  <input
                    id="screenshot-external-ai-consent"
                    type="checkbox"
                    checked={externalAiConsent}
                    onChange={(e) => setExternalAiConsent(e.target.checked)}
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-500 accent-amber-500"
                  />
                  <span>
                    <strong className="text-amber-200">
                      Optional — allow third-party AI analysis of extracted text
                    </strong>
                    : If enabled and configured on the backend, only the{" "}
                    <strong className="text-white">OCR-extracted text</strong> (never the image)
                    would be sent to an external AI provider (currently disabled in Mock Mode).
                    Leave unchecked to keep analysis strictly offline.
                  </span>
                </label>

                {/* 3. Separate optional Scan History & CrowdShield consents (authenticated users only) */}
                {user ? (
                  <>
                    <label
                      htmlFor="screenshot-save-history-checkbox"
                      className="flex cursor-pointer items-start gap-3 rounded-xl border border-blue-500/15 bg-navy-950/50 p-3 text-xs leading-relaxed text-slate-300 transition-colors hover:border-blue-400/30"
                    >
                      <input
                        id="screenshot-save-history-checkbox"
                        type="checkbox"
                        checked={saveToHistory}
                        onChange={(e) => setSaveToHistory(e.target.checked)}
                        className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-500 accent-sky-500"
                      />
                      <span>
                        <strong className="text-sky-200">
                          Optional — save extracted text &amp; analysis to my private Scan History
                        </strong>
                        . Stores only the OCR text and risk report under your account (RLS-protected).{" "}
                        <strong className="text-white">
                          The original screenshot is never stored.
                        </strong>
                      </span>
                    </label>

                    <label
                      htmlFor="screenshot-community-consent-checkbox"
                      className="flex cursor-pointer items-start gap-3 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs leading-relaxed text-slate-300 transition-colors hover:border-emerald-400/35"
                    >
                      <input
                        id="screenshot-community-consent-checkbox"
                        type="checkbox"
                        checked={communityConsent}
                        onChange={(e) => setCommunityConsent(e.target.checked)}
                        className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-500 accent-emerald-500"
                      />
                      <span>
                        <strong className="text-emerald-200">
                          Optional — contribute anonymized OCR pattern to CrowdShield
                        </strong>
                        . OCR text is processed temporarily in backend memory during this request;{" "}
                        <strong className="text-white">screenshots are never persisted</strong>, and
                        only privacy-preserving keyed signatures are retained. Patterns appear
                        publicly only after 2+ distinct users report them.
                      </span>
                    </label>
                  </>
                ) : (
                  <p className="px-1 text-xs text-slate-400">
                    Nothing is saved — stateless mode.{" "}
                    <Link to="/login" className="font-semibold text-sky-400 hover:underline">
                      Sign in
                    </Link>{" "}
                    to optionally save extracted text results to your private history or contribute
                    anonymized OCR patterns to CrowdShield.
                  </p>
                )}
              </div>
            </div>

            {validationError && (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-200 sm:text-sm"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{validationError}</span>
              </div>
            )}

            {apiError && (
              <div
                role="alert"
                className="flex flex-col justify-between gap-3 rounded-xl border border-rose-500/35 bg-rose-500/10 p-3.5 text-xs text-rose-100 sm:flex-row sm:items-center sm:text-sm"
              >
                <div className="flex items-start gap-2.5">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
                  <span>{apiError}</span>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void runScreenshotScan()}
                  disabled={isLoading}
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry
                </Button>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <p className="text-xs text-slate-400">
                Screenshot is never saved · Extracted text is never logged.
              </p>
              <Button type="submit" size="lg" disabled={isLoading}>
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
            </div>
          </form>
        </Card>

        {result && (
          <div ref={resultsRef} className="space-y-4">
            {saveState.status === "saving" && (
              <Card className="border-sky-500/30 bg-sky-500/10 py-3.5">
                <div className="flex items-center gap-2.5 text-xs text-sky-100 sm:text-sm">
                  <Loader2 className="h-4 w-4 animate-spin text-sky-300" aria-hidden="true" />
                  Saving OCR text &amp; analysis to your private history (image is NOT saved)…
                </div>
              </Card>
            )}

            {saveState.status === "saved" && (
              <Card className="border-emerald-500/35 bg-emerald-500/10 py-3.5">
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-emerald-100 sm:text-sm">
                  <span className="inline-flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
                    Saved extracted text &amp; analysis to Scan History (original image was not
                    stored).
                  </span>
                  <Link
                    to={`/history/${saveState.id}`}
                    className="inline-flex items-center gap-1.5 font-semibold text-emerald-200 hover:text-white hover:underline"
                  >
                    <BookmarkCheck className="h-4 w-4" aria-hidden="true" />
                    View in History
                  </Link>
                </div>
              </Card>
            )}

            {saveState.status === "error" && (
              <Card className="border-rose-500/35 bg-rose-500/10 py-3.5" role="alert">
                <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                  <div className="flex items-start gap-2.5 text-xs text-rose-100 sm:text-sm">
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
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
              </Card>
            )}

            <ScreenshotResultsPanel result={result} />
          </div>
        )}
      </div>
    </AppShell>
  );
}
