import {
  AlertCircle,
  BookmarkCheck,
  CheckCircle2,
  Fingerprint,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useLocation } from "react-router-dom";
import { CrowdShieldMatchCard } from "../components/features/crowdshield/CrowdShieldMatchCard";
import { CommunityImpactPrompt } from "../components/features/crowdshield/CommunityImpactPrompt";
import { ScanResultsPanel } from "../components/features/scanner/ScanResultsPanel";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { useAuth } from "../context/AuthContext";
import { ApiError, scanMessage } from "../services/api";
import { contributeTextScan } from "../services/crowdshield";
import { saveScanToHistory } from "../services/scanHistory";
import type {
  CrowdShieldContributionResult,
  MessageType,
  ScanResponse,
} from "../types/api";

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

type SaveState =
  | { status: "idle" }
  | { status: "saving" }
  | { status: "saved"; id: string }
  | { status: "error"; message: string };

type ContributeState =
  | { status: "idle" }
  | { status: "submitting" }
  | { status: "contributed"; data: CrowdShieldContributionResult }
  | { status: "error"; message: string };

export function ScannerPage() {
  const { user, session } = useAuth();
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState<MessageType>("auto");
  const [language, setLanguage] = useState("en");
  const [consent, setConsent] = useState(false);
  const [saveToHistory, setSaveToHistory] = useState(false);
  const [communityConsent, setCommunityConsent] = useState(false);

  const [isLoading, setIsLoading] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    text: string;
    messageType: MessageType;
    language: string;
    data: ScanResponse;
  } | null>(null);
  const [saveState, setSaveState] = useState<SaveState>({ status: "idle" });
  const [contributeState, setContributeState] = useState<ContributeState>({ status: "idle" });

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

  async function persistScan(
    scanText: string,
    scanType: MessageType,
    scanLanguage: string,
    scanData: ScanResponse,
  ) {
    if (!user?.id || !consent) return;
    setSaveState({ status: "saving" });
    try {
      const saved = await saveScanToHistory({
        userId: user.id,
        message: scanText,
        messageType: scanType,
        language: scanLanguage,
        consent: true,
        result: scanData,
      });
      setSaveState({ status: "saved", id: saved.id });
    } catch (err) {
      setSaveState({
        status: "error",
        message:
          err instanceof Error
            ? err.message
            : "Scan finished, but could not be saved to Scan History.",
      });
    }
  }

  async function submitCommunityContribution(scanText: string, scanLanguage: string) {
    if (!user || !session?.access_token || !communityConsent) return;
    setContributeState({ status: "submitting" });
    try {
      const res = await contributeTextScan(
        {
          message: scanText,
          language: scanLanguage,
          community_consent: true,
          source_type: "text_scan",
        },
        session.access_token,
      );
      setContributeState({ status: "contributed", data: res });
    } catch (err) {
      setContributeState({
        status: "error",
        message:
          err instanceof ApiError
            ? err.message
            : "Scan succeeded, but CrowdShield contribution could not be recorded.",
      });
    }
  }

  async function runScan() {
    setApiError(null);
    setValidationError(null);
    setSaveState({ status: "idle" });
    setContributeState({ status: "idle" });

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
      setResult({ text: trimmed, messageType, language, data });
      if (user && consent && saveToHistory) {
        void persistScan(trimmed, messageType, language, data);
      }
      if (user && session?.access_token && consent && communityConsent) {
        void submitCommunityContribution(trimmed, language);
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
    setSaveState({ status: "idle" });
    setValidationError(null);
    setApiError(null);
  }

  return (
    <AppShell
      title="Universal Scam Scanner"
      subtitle="Rule-based Mock Analysis Engine · Offline · Zero storage by default"
    >
      <div className="space-y-4">
        {/* Slim inline mode telemetry strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 border-l-2 border-l-amber-400 bg-navy-900 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5 text-slate-300">
            <Sparkles className="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
            <span className="font-semibold text-amber-200">
              MOCK ANALYSIS Mode (Rule-Based Engine)
            </span>
            <span className="hidden text-slate-500 sm:inline">—</span>
            <span className="text-slate-400">
              Deterministic offline rules, <strong className="text-slate-200">not Gemini AI</strong>. Links are never fetched.
            </span>
          </div>
          <Badge variant="warning">MOCK MODE</Badge>
        </div>

        {/* 2-Column SOC Threat Analysis Workbench */}
        <form onSubmit={handleSubmit} noValidate>
          <div className="grid gap-4 md:grid-cols-12 md:items-start">
            {/* Left col: Message Input Terminal */}
            <div className="min-w-0 overflow-hidden rounded-lg border border-slate-800 bg-navy-900 md:col-span-7 xl:col-span-8">
              {/* Integrated toolbar */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-navy-950/60 px-4 py-2.5">
                <label
                  htmlFor="scan-message-input"
                  className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-200"
                >
                  Suspicious Message Text
                </label>
                <div className="flex items-center gap-3">
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      isOverLimit
                        ? "font-semibold text-rose-400"
                        : charCount > MAX_LENGTH * 0.9
                          ? "text-amber-300"
                          : "text-slate-500"
                    }`}
                  >
                    {charCount.toLocaleString()} / {MAX_LENGTH.toLocaleString()}
                  </span>
                  {message && (
                    <button
                      type="button"
                      onClick={handleClear}
                      className="inline-flex cursor-pointer items-center gap-1 font-mono text-[11px] text-slate-400 hover:text-rose-300"
                      aria-label="Clear message"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                      Clear
                    </button>
                  )}
                </div>
              </div>

              {/* Message Type selector strip */}
              <div
                className="flex flex-wrap items-center gap-1.5 border-b border-slate-800/80 px-4 py-2.5"
                role="group"
                aria-label="Message type"
              >
                <span className="mr-1 font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Channel:
                </span>
                {MESSAGE_TYPES.map((type) => {
                  const selected = messageType === type.value;
                  return (
                    <button
                      key={type.value}
                      type="button"
                      onClick={() => setMessageType(type.value)}
                      aria-pressed={selected}
                      className={`cursor-pointer rounded-md border px-2 py-1 font-mono text-[11px] font-medium transition-colors ${
                        selected
                          ? "border-teal-400/60 bg-teal-500/15 text-teal-200"
                          : "border-slate-800 bg-navy-950 text-slate-400 hover:border-slate-600 hover:text-slate-200"
                      }`}
                    >
                      {type.label}
                    </button>
                  );
                })}
              </div>

              <textarea
                id="scan-message-input"
                name="message"
                rows={10}
                value={message}
                onChange={(e) => {
                  setMessage(e.target.value);
                  if (validationError) setValidationError(null);
                }}
                placeholder="Paste the suspicious SMS, WhatsApp chat, email, job offer, or payment alert here..."
                className="block w-full resize-y bg-navy-950 px-4 py-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:outline-none focus:ring-1 focus:ring-inset focus:ring-teal-500/50 sm:text-sm"
                aria-invalid={Boolean(validationError && !message.trim()) || isOverLimit}
              />

              {/* Bottom sample loader bar */}
              <div className="flex flex-wrap items-center gap-2 border-t border-slate-800 bg-navy-950/50 px-4 py-2.5">
                <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Load sample:
                </span>
                {SAMPLE_MESSAGES.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => handleApplySample(sample)}
                    className="cursor-pointer rounded border border-slate-700/80 bg-navy-900 px-2 py-0.5 font-mono text-[11px] text-teal-300 transition-colors hover:border-teal-500/50 hover:bg-navy-850"
                  >
                    + {sample.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Right col: Analysis Controls & Privacy Consents Sidebar */}
            <aside className="min-w-0 flex flex-col gap-3 rounded-lg border border-slate-800 bg-navy-900 p-4 md:col-span-5 xl:col-span-4">
              <div className="border-b border-slate-800 pb-2.5">
                <h2 className="font-mono text-xs font-semibold uppercase tracking-widest text-white">
                  Analysis Controls
                </h2>
              </div>

              <div>
                <label
                  htmlFor="scan-language-select"
                  className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                >
                  Language Hint
                </label>
                <select
                  id="scan-language-select"
                  value={language}
                  onChange={(e) => setLanguage(e.target.value)}
                  className="mt-1.5 w-full rounded-md border border-slate-700 bg-navy-950 px-3 py-2 text-xs text-slate-100 focus:border-teal-400 focus:outline-none"
                >
                  <option value="en">English</option>
                  <option value="hi">Hindi (rules limited in Mock Mode)</option>
                  <option value="te">Telugu (rules limited in Mock Mode)</option>
                </select>
              </div>

              <div className="space-y-2 border-t border-slate-800 pt-3">
                <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Privacy &amp; Consent
                </p>

                <label
                  htmlFor="scan-consent-checkbox"
                  className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-700 bg-navy-950 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-teal-500/45"
                >
                  <input
                    id="scan-consent-checkbox"
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => {
                      setConsent(e.target.checked);
                      if (validationError) setValidationError(null);
                    }}
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-teal-500"
                  />
                  <span>
                    <strong className="text-white">I consent</strong> to PhishGuard analyzing this
                    message. Avoid pasting passwords, OTPs, or card numbers.
                  </span>
                </label>

                {user ? (
                  <>
                    <label
                      htmlFor="scan-save-history-checkbox"
                      className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-800 bg-navy-950/70 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-slate-600"
                    >
                      <input
                        id="scan-save-history-checkbox"
                        type="checkbox"
                        checked={saveToHistory}
                        onChange={(e) => setSaveToHistory(e.target.checked)}
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-teal-500"
                      />
                      <span>
                        <strong className="text-teal-200">Save to my private Scan History</strong>{" "}
                        (optional). Only your account can view or delete saved records via Row Level
                        Security.
                      </span>
                    </label>

                    <label
                      htmlFor="scan-community-consent-checkbox"
                      className="flex cursor-pointer items-start gap-2.5 rounded-md border border-emerald-500/25 bg-emerald-500/5 p-2.5 text-[11px] leading-relaxed text-slate-300 transition-colors hover:border-emerald-400/45"
                    >
                      <input
                        id="scan-community-consent-checkbox"
                        type="checkbox"
                        checked={communityConsent}
                        onChange={(e) => setCommunityConsent(e.target.checked)}
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-500 accent-emerald-500"
                      />
                      <span>
                        <strong className="text-emerald-200">
                          Optional — contribute anonymized pattern to CrowdShield
                        </strong>
                        . Raw message and identity are{" "}
                        <strong className="text-white">never stored or shown publicly</strong>; only
                        privacy-preserving keyed signatures are retained. Public only after 2+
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
                    to optionally save scans or contribute anonymized patterns to CrowdShield.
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
                    onClick={() => void runScan()}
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
                    Analyzing message…
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    Analyze Message
                  </>
                )}
              </Button>

              <p className="text-center font-mono text-[10px] text-slate-500">
                {user && saveToHistory
                  ? "RLS opt-in active · Links never fetched"
                  : "Stateless · Zero storage unless opted in"}
              </p>
            </aside>
          </div>
        </form>

        {/* Results Panel + optional save & CrowdShield feedback */}
        {result && (
          <div ref={resultsRef} className="space-y-4">
            {saveState.status === "saving" && (
              <div className="flex items-center gap-2.5 rounded-lg border border-teal-500/35 bg-teal-500/10 px-4 py-2.5 text-xs text-teal-100">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-teal-300" aria-hidden="true" />
                Saving scan result to your private history…
              </div>
            )}

            {saveState.status === "saved" && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-100">
                <span className="inline-flex items-center gap-2">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-300" aria-hidden="true" />
                  Saved to your private Scan History.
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
                  onClick={() =>
                    void persistScan(
                      result.text,
                      result.messageType,
                      result.language,
                      result.data,
                    )
                  }
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry Save
                </Button>
              </div>
            )}

            <ScanResultsPanel message={result.text} result={result.data} />

            {contributeState.status === "submitting" && (
              <div className="flex items-center gap-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-100">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-300" aria-hidden="true" />
                Contributing anonymized pattern signatures to CrowdShield…
              </div>
            )}

            {contributeState.status === "contributed" && (
              <div
                className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-100"
                data-testid="scanner-crowdshield-contribution"
              >
                <div className="flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" aria-hidden="true" />
                  <div>
                    <p className="font-semibold text-emerald-100">
                      Anonymized Pattern Shared with CrowdShield
                    </p>
                    <p className="mt-0.5 text-emerald-100/90">
                      {contributeState.data.note} ({contributeState.data.total_reports} report
                      {contributeState.data.total_reports === 1 ? "" : "s"} ·{" "}
                      {contributeState.data.distinct_users} distinct user
                      {contributeState.data.distinct_users === 1 ? "" : "s"}). Raw message text was
                      not stored.
                    </p>
                  </div>
                </div>
                <Link
                  to="/crowdshield"
                  className="shrink-0 font-mono text-xs font-semibold text-emerald-200 hover:text-white hover:underline"
                >
                  Open CrowdShield
                </Link>
              </div>
            )}

            {contributeState.status === "error" && (
              <div
                className="flex flex-col justify-between gap-3 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 sm:flex-row sm:items-center"
                role="alert"
              >
                <div className="flex items-start gap-2 text-xs text-amber-100">
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
                  <span>{contributeState.message}</span>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void submitCommunityContribution(result.text, result.language)}
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry Share
                </Button>
              </div>
            )}

            {result.data.crowdshield && <CrowdShieldMatchCard match={result.data.crowdshield} />}

            {(() => {
              const feedbackClusterId =
                (contributeState.status === "contributed"
                  ? contributeState.data.cluster_id
                  : null) ??
                (result.data.crowdshield?.status === "matched"
                  ? result.data.crowdshield.cluster_id
                  : null);
              return feedbackClusterId ? (
                <CommunityImpactPrompt clusterId={feedbackClusterId} />
              ) : null;
            })()}
          </div>
        )}

        {/* Compact Scam DNA 10-channel reference footer for /scanner#scam-dna */}
        <div
          ref={scamDnaRef}
          id="scam-dna"
          className="rounded-lg border border-slate-800 bg-navy-900 px-4 py-3.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-widest text-teal-300">
              <Fingerprint className="h-3.5 w-3.5" aria-hidden="true" />
              How Scam DNA Works
            </h2>
            <Badge variant="neutral">10 Canonical Tactics</Badge>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
            Generated automatically on every text or screenshot scan — mapping exact matched phrases
            to ten psychological manipulation vectors:
          </p>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            {[
              "Greed & Rewards",
              "Advance Payment Trap",
              "Urgency & Pressure",
              "Scarcity & FOMO",
              "Fear & Threat",
              "Authority Impersonation",
              "Secrecy & Isolation",
              "Credential Theft",
              "Emotional Manipulation",
              "Social Proof",
            ].map((tactic) => (
              <Badge key={tactic} variant="neutral">
                {tactic}
              </Badge>
            ))}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
