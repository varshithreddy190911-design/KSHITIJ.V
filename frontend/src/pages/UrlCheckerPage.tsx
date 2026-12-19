import {
  AlertCircle,
  Link2,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { UrlResultsPanel } from "../components/features/url/UrlResultsPanel";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { ApiError, checkUrl } from "../services/api";
import type { UrlCheckResponse } from "../types/api";

const MAX_URL_LENGTH = 2048;

const SAMPLE_URLS = [
  {
    label: "Standard HTTPS",
    url: "https://example.org/about",
  },
  {
    label: "Shortened Link",
    url: "https://bit.ly/free-reward-123",
  },
  {
    label: "Fake Bank Subdomain",
    url: "https://sbi.verify-kyc.evil.xyz/update/login",
  },
  {
    label: "HTTP + IP Address",
    url: "http://198.51.100.42:8080/login",
  },
  {
    label: "Punycode Lookalike",
    url: "https://xn--pypal-4ve.com/signin",
  },
];

export function UrlCheckerPage() {
  const [urlInput, setUrlInput] = useState("");
  const [consent, setConsent] = useState(false);
  const [externalConsent, setExternalConsent] = useState(false);

  const [isLoading, setIsLoading] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlCheckResponse | null>(null);

  const resultsRef = useRef<HTMLDivElement | null>(null);
  const charCount = urlInput.length;
  const isOverLimit = charCount > MAX_URL_LENGTH;

  async function runCheck() {
    setApiError(null);
    setValidationError(null);

    const trimmed = urlInput.trim();
    if (!trimmed) {
      setValidationError("Please paste a suspicious URL before inspecting.");
      return;
    }
    if (trimmed.length > MAX_URL_LENGTH) {
      setValidationError(`URL must be ${MAX_URL_LENGTH.toLocaleString()} characters or fewer.`);
      return;
    }
    if (!/^https?:\/\//i.test(trimmed)) {
      setValidationError(
        "Please enter a full URL starting with http:// or https:// (unsafe schemes like javascript:, data:, or file: are blocked).",
      );
      return;
    }
    if (!consent) {
      setValidationError("Please confirm consent before inspecting this URL.");
      return;
    }

    setIsLoading(true);
    try {
      const data = await checkUrl({
        url: trimmed,
        consent: true,
        external_lookup_consent: externalConsent,
      });
      setResult(data);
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
    void runCheck();
  }

  function handleClear() {
    setUrlInput("");
    setResult(null);
    setValidationError(null);
    setApiError(null);
  }

  return (
    <AppShell
      title="URL Intelligence Checker"
      subtitle="Zero-fetch structural inspection · Never opens, resolves, or visits links"
    >
      <div className="space-y-4">
        {/* Slim SSRF-safe telemetry strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 border-l-2 border-l-teal-400 bg-navy-900 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5 text-slate-300">
            <Link2 className="h-3.5 w-3.5 shrink-0 text-teal-400" aria-hidden="true" />
            <span className="font-semibold text-white">
              Zero-Fetch SSRF-Safe Inspection (No Account Required)
            </span>
            <span className="hidden text-slate-500 sm:inline">—</span>
            <span className="text-slate-400">
              Parsed strictly as text. External lookups stay disabled unless configured and opted in.
            </span>
          </div>
          <Badge variant="info">HEURISTIC DEFAULT</Badge>
        </div>

        {/* 2-Column Zero-Fetch URL Workbench */}
        <form onSubmit={handleSubmit} noValidate>
          <div className="grid gap-4 md:grid-cols-12 md:items-start">
            {/* Left col: URL Command Input Terminal */}
            <div className="min-w-0 overflow-hidden rounded-lg border border-slate-800 bg-navy-900 md:col-span-7 xl:col-span-8">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-navy-950/60 px-4 py-2.5">
                <label
                  htmlFor="url-check-input"
                  className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-200"
                >
                  Suspicious URL
                </label>
                <div className="flex items-center gap-3">
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      isOverLimit ? "font-semibold text-rose-400" : "text-slate-500"
                    }`}
                  >
                    {charCount.toLocaleString()} / {MAX_URL_LENGTH.toLocaleString()}
                  </span>
                  {urlInput && (
                    <button
                      type="button"
                      onClick={handleClear}
                      className="inline-flex cursor-pointer items-center gap-1 font-mono text-[11px] text-slate-400 hover:text-rose-300"
                      aria-label="Clear URL"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                      Clear
                    </button>
                  )}
                </div>
              </div>

              <div className="p-4">
                <input
                  id="url-check-input"
                  name="url"
                  type="text"
                  inputMode="url"
                  autoComplete="off"
                  spellCheck={false}
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value);
                    if (validationError) setValidationError(null);
                  }}
                  placeholder="https://example.com/suspicious-link"
                  className="w-full rounded-md border border-slate-700 bg-navy-950 px-3.5 py-3 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-teal-400 focus:outline-none focus:ring-1 focus:ring-teal-500/40"
                />

                <div className="mt-4 grid gap-2 sm:grid-cols-3">
                  <div className="rounded-md border border-slate-800 bg-navy-950/70 px-3 py-2">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      Allowed Schemes
                    </p>
                    <p className="mt-0.5 font-mono text-xs text-teal-300">http:// · https://</p>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-navy-950/70 px-3 py-2">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      SSRF Defense
                    </p>
                    <p className="mt-0.5 font-mono text-xs text-emerald-300">Zero DNS / HTTP</p>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-navy-950/70 px-3 py-2">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      Log Privacy
                    </p>
                    <p className="mt-0.5 font-mono text-xs text-slate-300">Params Redacted</p>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 border-t border-slate-800 bg-navy-950/50 px-4 py-2.5">
                <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Safe examples:
                </span>
                {SAMPLE_URLS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setUrlInput(sample.url);
                      setValidationError(null);
                      setApiError(null);
                    }}
                    className="cursor-pointer rounded border border-slate-700/80 bg-navy-900 px-2 py-0.5 font-mono text-[11px] text-teal-300 transition-colors hover:border-teal-500/50 hover:bg-navy-850"
                  >
                    + {sample.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Right col: Inspection & Third-Party Sharing Controls */}
            <aside className="min-w-0 flex flex-col gap-3 rounded-lg border border-slate-800 bg-navy-900 p-4 md:col-span-5 xl:col-span-4">
              <div className="border-b border-slate-800 pb-2.5">
                <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-white">
                  Inspection Controls
                </h2>
              </div>

              <div className="space-y-2">
                <label
                  htmlFor="url-consent-checkbox"
                  className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-700 bg-navy-950 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-teal-500/45"
                >
                  <input
                    id="url-consent-checkbox"
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => {
                      setConsent(e.target.checked);
                      if (validationError) setValidationError(null);
                    }}
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-teal-500"
                  />
                  <span>
                    <strong className="text-white">I consent</strong> to PhishGuard inspecting this
                    URL statelessly using offline heuristics (required). Avoid pasting URLs with
                    personal tokens or OTPs.
                  </span>
                </label>

                <label
                  htmlFor="url-external-consent-checkbox"
                  className="flex cursor-pointer items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/5 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-amber-400/50"
                >
                  <input
                    id="url-external-consent-checkbox"
                    type="checkbox"
                    checked={externalConsent}
                    onChange={(e) => setExternalConsent(e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-amber-500"
                  />
                  <span>
                    <strong className="text-amber-200">
                      Optional — allow third-party threat-intelligence lookup
                    </strong>
                    : Sends the URL to Google Safe Browsing / VirusTotal if configured. Private
                    addresses are never sent.
                  </span>
                </label>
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
                    onClick={() => void runCheck()}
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
                    Inspecting URL…
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    Inspect URL
                  </>
                )}
              </Button>

              <p className="text-center font-mono text-[10px] text-slate-500">
                Stateless check · Not saved in history
              </p>
            </aside>
          </div>
        </form>

        {result && (
          <div ref={resultsRef}>
            <UrlResultsPanel result={result} />
          </div>
        )}
      </div>
    </AppShell>
  );
}
