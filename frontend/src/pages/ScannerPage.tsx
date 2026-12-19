import {
  AlertCircle,
  Fingerprint,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useLocation } from "react-router-dom";
import { ScanResultsPanel } from "../components/features/scanner/ScanResultsPanel";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ApiError, scanMessage } from "../services/api";
import type { MessageType, ScanResponse } from "../types/api";

const MAX_LENGTH = 10_000;

const MESSAGE_TYPES: { value: MessageType; label: string }[] = [
  { value: "auto", label: "Auto-detect" },
  { value: "sms", label: "SMS" },
  { value: "whatsapp", label: "WhatsApp" },
  { value: "email", label: "Email" },
  { value: "job_offer", label: "Job Offer" },
  { value: "payment_request", label: "Payment / UPI" },
  { value: "bank_kyc", label: "Bank / KYC" },
  { value: "other", label: "Other" },
];

const SAMPLE_MESSAGES: { label: string; type: MessageType; text: string }[] = [
  {
    label: "Fake Bank KYC",
    type: "bank_kyc",
    text: "URGENT: Dear valued customer, your SBI KYC has expired today. Your account will be blocked immediately. Update KYC now at https://bit.ly/sbi-kyc-update and share your OTP to verify.",
  },
  {
    label: "Fake Job Offer",
    type: "job_offer",
    text: "Congratulations, you are selected for a part-time work from home job! Earn ₹5000 per day with no experience required. Message HR on Telegram now and pay a registration fee of Rs. 999 to unlock your slot.",
  },
  {
    label: "Ordinary Message",
    type: "whatsapp",
    text: "Hey, are we still meeting at 5 PM near the library to work on our project presentation?",
  },
];

export function ScannerPage() {
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState<MessageType>("auto");
  const [language, setLanguage] = useState("en");
  const [consent, setConsent] = useState(false);

  const [isLoading, setIsLoading] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [result, setResult] = useState<{ text: string; data: ScanResponse } | null>(null);

  const location = useLocation();
  const resultsRef = useRef<HTMLDivElement | null>(null);
  const scamDnaRef = useRef<HTMLDivElement | null>(null);
  const charCount = message.length;
  const isOverLimit = charCount > MAX_LENGTH;

  useEffect(() => {
    if (location.hash === "#scam-dna") {
      scamDnaRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
    }
  }, [location.hash]);

  async function runScan() {
    setApiError(null);
    setValidationError(null);

    const trimmed = message.trim();
    if (!trimmed) {
      setValidationError("Please paste or type a message before analyzing.");
      return;
    }
    if (trimmed.length > MAX_LENGTH) {
      setValidationError(`Message must be ${MAX_LENGTH.toLocaleString()} characters or fewer.`);
      return;
    }
    if (!consent) {
      setValidationError(
        "Please confirm consent before submitting this message for analysis.",
      );
      return;
    }

    setIsLoading(true);
    try {
      const data = await scanMessage({
        message: trimmed,
        language,
        message_type: messageType,
        consent,
      });
      setResult({ text: trimmed, data });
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
    void runScan();
  }

  function handleApplySample(sample: (typeof SAMPLE_MESSAGES)[number]) {
    setMessage(sample.text);
    setMessageType(sample.type);
    setValidationError(null);
    setApiError(null);
  }

  function handleClear() {
    setMessage("");
    setResult(null);
    setValidationError(null);
    setApiError(null);
  }

  return (
    <AppShell
      title="Universal Scam Scanner"
      subtitle="Phase 2 — Rule-based Mock Analysis Engine (offline, no Gemini API key required)."
    >
      <div className="space-y-6">
        {/* Transparent Mock Mode notice */}
        <Card className="border-amber-500/30 bg-amber-500/5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <Sparkles className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-slate-200 sm:text-sm">
                <p className="font-semibold text-amber-200">
                  Running in MOCK ANALYSIS Mode (Rule-Based Engine)
                </p>
                <p className="mt-0.5 text-slate-300">
                  Results are produced locally by explainable pattern rules —{" "}
                  <span className="font-medium text-white">not Gemini AI</span>. No messages are
                  stored, logged, or sent to third-party services, and links are never visited.
                </p>
              </div>
            </div>
            <Badge variant="warning" className="self-start sm:self-center">
              MOCK MODE
            </Badge>
          </div>
        </Card>

        {/* Scanner Form */}
        <Card>
          <form onSubmit={handleSubmit} noValidate className="space-y-5">
            {/* Message type chips */}
            <div>
              <span className="block text-xs font-semibold uppercase tracking-wider text-slate-400">
                Message Type
              </span>
              <div className="mt-2 flex flex-wrap gap-2" role="group" aria-label="Message type">
                {MESSAGE_TYPES.map((type) => {
                  const selected = messageType === type.value;
                  return (
                    <button
                      key={type.value}
                      type="button"
                      onClick={() => setMessageType(type.value)}
                      aria-pressed={selected}
                      className={`cursor-pointer rounded-xl border px-3 py-1.5 text-xs font-medium transition-colors ${
                        selected
                          ? "border-sky-400/50 bg-blue-500/20 text-white"
                          : "border-blue-500/15 bg-navy-950/70 text-slate-300 hover:border-blue-400/35 hover:text-white"
                      }`}
                    >
                      {type.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Sample pills */}
            <div>
              <span className="block text-xs font-medium text-slate-400">
                Quick examples (try Mock Mode instantly):
              </span>
              <div className="mt-2 flex flex-wrap gap-2">
                {SAMPLE_MESSAGES.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => handleApplySample(sample)}
                    className="cursor-pointer rounded-lg border border-slate-700 bg-navy-950/60 px-2.5 py-1 text-xs text-sky-300 transition-colors hover:border-sky-400/40 hover:bg-navy-850"
                  >
                    + {sample.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Message textarea */}
            <div>
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="scan-message-input"
                  className="text-sm font-semibold text-white"
                >
                  Suspicious Message Text
                </label>
                <div className="flex items-center gap-3">
                  <span
                    className={`font-mono text-xs ${
                      isOverLimit
                        ? "font-semibold text-rose-400"
                        : charCount > MAX_LENGTH * 0.9
                          ? "text-amber-300"
                          : "text-slate-400"
                    }`}
                  >
                    {charCount.toLocaleString()} / {MAX_LENGTH.toLocaleString()}
                  </span>
                  {message && (
                    <button
                      type="button"
                      onClick={handleClear}
                      className="inline-flex cursor-pointer items-center gap-1 text-xs text-slate-400 hover:text-rose-300"
                      aria-label="Clear message"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Clear
                    </button>
                  )}
                </div>
              </div>

              <textarea
                id="scan-message-input"
                name="message"
                rows={7}
                value={message}
                onChange={(e) => {
                  setMessage(e.target.value);
                  if (validationError) setValidationError(null);
                }}
                placeholder="Paste the suspicious SMS, WhatsApp chat, email, job offer, or payment alert here..."
                className="mt-2 w-full rounded-xl border border-blue-500/25 bg-navy-950/90 p-4 text-sm leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
                aria-invalid={Boolean(validationError && !message.trim()) || isOverLimit}
              />
            </div>

            {/* Language & Consent */}
            <div className="grid gap-4 sm:grid-cols-12 sm:items-start">
              <div className="sm:col-span-4">
                <label
                  htmlFor="scan-language-select"
                  className="block text-xs font-semibold uppercase tracking-wider text-slate-400"
                >
                  Language Hint
                </label>
                <select
                  id="scan-language-select"
                  value={language}
                  onChange={(e) => setLanguage(e.target.value)}
                  className="mt-2 w-full rounded-xl border border-blue-500/25 bg-navy-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-400 focus:outline-none"
                >
                  <option value="en">English</option>
                  <option value="hi">Hindi (rules limited in Mock Mode)</option>
                  <option value="te">Telugu (rules limited in Mock Mode)</option>
                </select>
              </div>

              <div className="sm:col-span-8">
                <label
                  htmlFor="scan-consent-checkbox"
                  className="flex cursor-pointer items-start gap-3 rounded-xl border border-blue-500/20 bg-navy-950/70 p-3.5 text-xs leading-relaxed text-slate-300 transition-colors hover:border-blue-400/35"
                >
                  <input
                    id="scan-consent-checkbox"
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => {
                      setConsent(e.target.checked);
                      if (validationError) setValidationError(null);
                    }}
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-500 accent-sky-500"
                  />
                  <span>
                    <strong className="text-white">I consent</strong> to PhishGuard analyzing this
                    message statelessly. Avoid pasting unnecessary personal data like passwords,
                    OTPs, or full card numbers.
                  </span>
                </label>
              </div>
            </div>

            {/* Inline validation / API error feedback */}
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
                  onClick={() => void runScan()}
                  disabled={isLoading}
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry
                </Button>
              </div>
            )}

            {/* Submit button */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <p className="text-xs text-slate-400">
                Stateless check · No database storage · Links are never fetched.
              </p>
              <Button type="submit" size="lg" disabled={isLoading}>
                {isLoading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    Analyzing message…
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    Analyze Message
                  </>
                )}
              </Button>
            </div>
          </form>
        </Card>

        {/* Results Panel */}
        {result && (
          <div ref={resultsRef}>
            <ScanResultsPanel message={result.text} result={result.data} />
          </div>
        )}

        {/* Scam DNA explanation anchored for /scanner#scam-dna */}
        <div ref={scamDnaRef} id="scam-dna">
          <Card className="border-blue-500/20 bg-navy-900/70">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-sky-300">
                <Fingerprint className="h-4 w-4" aria-hidden="true" />
                How Scam DNA Works
              </h2>
              <Badge variant="warning">Included in Mock Scan</Badge>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300 sm:text-sm">
              Scam DNA is generated automatically whenever you run the Universal Scam Scanner
              above — there is no separate standalone form. Every scan maps matched phrases to
              seven manipulation tactics:
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              {[
                "Urgency",
                "Fear",
                "Authority Impersonation",
                "Greed",
                "Social Pressure",
                "Secrecy",
                "Emotional Manipulation",
              ].map((tactic) => (
                <Badge key={tactic} variant="neutral">
                  {tactic}
                </Badge>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </AppShell>
  );
}
