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
import { Card } from "../components/ui/Card";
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
      subtitle="Phase 4 — Zero-fetch structural inspection (stateless, never opens or visits links)."
    >
      <div className="space-y-6">
        <Card className="border-sky-500/30 bg-sky-500/5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <Link2 className="mt-0.5 h-5 w-5 shrink-0 text-sky-300" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-slate-200 sm:text-sm">
                <p className="font-semibold text-sky-200">
                  Zero-Fetch SSRF-Safe Inspection (No Account Required)
                </p>
                <p className="mt-0.5 text-slate-300">
                  Submitted URLs are parsed structurally on the backend and are{" "}
                  <span className="font-medium text-white">never opened, fetched, or followed</span>.
                  External threat-intelligence lookups stay disabled unless configured on the
                  server and explicitly consented below.
                </p>
              </div>
            </div>
            <Badge variant="warning" className="self-start sm:self-center">
              HEURISTIC DEFAULT
            </Badge>
          </div>
        </Card>

        <Card>
          <form onSubmit={handleSubmit} noValidate className="space-y-5">
            <div>
              <span className="block text-xs font-medium text-slate-400">
                Try safe examples (never fetched):
              </span>
              <div className="mt-2 flex flex-wrap gap-2">
                {SAMPLE_URLS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setUrlInput(sample.url);
                      setValidationError(null);
                      setApiError(null);
                    }}
                    className="cursor-pointer rounded-lg border border-slate-700 bg-navy-950/60 px-2.5 py-1 text-xs text-sky-300 transition-colors hover:border-sky-400/40 hover:bg-navy-850"
                  >
                    + {sample.label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="url-check-input" className="text-sm font-semibold text-white">
                  Suspicious URL
                </label>
                <div className="flex items-center gap-3">
                  <span
                    className={`font-mono text-xs ${
                      isOverLimit ? "font-semibold text-rose-400" : "text-slate-400"
                    }`}
                  >
                    {charCount.toLocaleString()} / {MAX_URL_LENGTH.toLocaleString()}
                  </span>
                  {urlInput && (
                    <button
                      type="button"
                      onClick={handleClear}
                      className="inline-flex cursor-pointer items-center gap-1 text-xs text-slate-400 hover:text-rose-300"
                      aria-label="Clear URL"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Clear
                    </button>
                  )}
                </div>
              </div>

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
                className="mt-2 w-full rounded-xl border border-blue-500/25 bg-navy-950/90 px-4 py-3 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>

            {/* Two separate explicit consent checkboxes (both unchecked by default) */}
            <div className="space-y-3">
              <label
                htmlFor="url-consent-checkbox"
                className="flex cursor-pointer items-start gap-3 rounded-xl border border-blue-500/20 bg-navy-950/70 p-3.5 text-xs leading-relaxed text-slate-300 transition-colors hover:border-blue-400/35"
              >
                <input
                  id="url-consent-checkbox"
                  type="checkbox"
                  checked={consent}
                  onChange={(e) => {
                    setConsent(e.target.checked);
                    if (validationError) setValidationError(null);
                  }}
                  className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-500 accent-sky-500"
                />
                <span>
                  <strong className="text-white">I consent</strong> to PhishGuard inspecting this
                  URL statelessly using offline heuristics (required). Avoid pasting URLs that
                  contain personal passwords, tokens, or OTPs.
                </span>
              </label>

              <label
                htmlFor="url-external-consent-checkbox"
                className="flex cursor-pointer items-start gap-3 rounded-xl border border-amber-500/25 bg-amber-500/5 p-3.5 text-xs leading-relaxed text-slate-300 transition-colors hover:border-amber-400/40"
              >
                <input
                  id="url-external-consent-checkbox"
                  type="checkbox"
                  checked={externalConsent}
                  onChange={(e) => setExternalConsent(e.target.checked)}
                  className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-500 accent-amber-500"
                />
                <span>
                  <strong className="text-amber-200">
                    Optional — allow third-party threat-intelligence lookup
                  </strong>
                  : Enabling this sends the submitted URL to external providers (Google Safe
                  Browsing and VirusTotal) if configured on the backend. Private/internal addresses
                  are never sent.
                </span>
              </label>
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
                  onClick={() => void runCheck()}
                  disabled={isLoading}
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry
                </Button>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <p className="text-xs text-slate-400">
                Stateless check · Not stored in Scan History · Sensitive query params redacted in
                logs.
              </p>
              <Button type="submit" size="lg" disabled={isLoading}>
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
            </div>
          </form>
        </Card>

        {result && (
          <div ref={resultsRef}>
            <UrlResultsPanel result={result} />
          </div>
        )}
      </div>
    </AppShell>
  );
}
