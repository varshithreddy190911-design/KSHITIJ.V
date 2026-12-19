import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Fingerprint,
  HelpCircle,
  Info,
  PhoneCall,
  ShieldAlert,
} from "lucide-react";
import type { RiskLevel, ScanResponse, SeverityLevel } from "../../../types/api";
import { Badge } from "../../ui/Badge";
import { Card } from "../../ui/Card";
import { RiskBadge } from "../../ui/RiskBadge";
import { HighlightedMessage } from "./HighlightedMessage";

interface ScanResultsPanelProps {
  message: string;
  result: ScanResponse;
}

const scoreBarColor: Record<RiskLevel, string> = {
  LOW: "bg-sky-400",
  MEDIUM: "bg-amber-400",
  HIGH: "bg-rose-500",
  INCONCLUSIVE: "bg-slate-400",
};

const severityBadgeVariant: Record<SeverityLevel, "info" | "warning" | "danger"> = {
  LOW: "info",
  MEDIUM: "warning",
  HIGH: "danger",
};

export function ScanResultsPanel({ message, result }: ScanResultsPanelProps) {
  const isMock = result.analysis_mode === "mock";

  return (
    <section
      aria-label="Scan analysis results"
      className="space-y-5"
      data-testid="scan-results-panel"
    >
      {/* Top summary & risk score card */}
      <Card className="border-blue-400/30 bg-gradient-to-br from-navy-900 to-navy-850">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-blue-500/15 pb-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={isMock ? "warning" : "info"}>
              {isMock ? "MOCK ANALYSIS" : "AI ANALYSIS"}
            </Badge>
            <Badge variant="neutral">Confidence: {result.confidence}</Badge>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            Provider: {result.provider}
          </span>
        </div>

        <div className="mt-5 grid gap-6 md:grid-cols-12 md:items-center">
          <div className="md:col-span-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Heuristic Risk Score
            </p>
            <div className="mt-1 flex flex-wrap items-baseline gap-3">
              <span className="text-4xl font-extrabold tracking-tight text-white">
                {result.risk_score}
              </span>
              <span className="text-sm text-slate-400">/ 100</span>
              <RiskBadge level={result.risk_level} label={result.risk_label} />
            </div>

            <div
              className="mt-3 h-2.5 w-full overflow-hidden rounded-full bg-navy-950"
              role="progressbar"
              aria-valuenow={result.risk_score}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Heuristic risk score out of 100"
            >
              <div
                className={`h-full rounded-full transition-all duration-500 ${scoreBarColor[result.risk_level]}`}
                style={{ width: `${result.risk_score}%` }}
              />
            </div>
            <p className="mt-2 text-[11px] text-slate-400">
              Rule-based indicator score — <span className="font-semibold text-slate-300">NOT</span>{" "}
              a statistically calibrated probability.
            </p>
          </div>

          <div className="md:col-span-7">
            <p className="text-sm font-medium leading-relaxed text-slate-100 sm:text-base">
              {result.summary}
            </p>
            {isMock && (
              <p className="mt-2 text-xs text-amber-200/90">
                Generated offline by deterministic rules (no Gemini API key connected yet).
              </p>
            )}
          </div>
        </div>
      </Card>

      {/* Prompt-injection warning if detected */}
      {result.prompt_injection_detected && (
        <Card className="border-amber-500/40 bg-amber-500/10">
          <div className="flex items-start gap-3">
            <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" aria-hidden="true" />
            <div className="text-xs leading-relaxed text-amber-100 sm:text-sm">
              <p className="font-semibold">Prompt-Injection Attempt Detected &amp; Ignored</p>
              <p className="mt-1 text-amber-200/90">
                This message contains instruction-like text trying to influence the scanner.
                PhishGuard treats all submitted content as untrusted data and never obeys embedded
                commands.
              </p>
            </div>
          </div>
        </Card>
      )}

      {/* Highlighted evidence */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-sky-300">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            Highlighted Evidence
          </h3>
          <span className="text-xs text-slate-400">
            {result.evidence.length} matched phrase{result.evidence.length === 1 ? "" : "s"}
          </span>
        </div>

        <div className="mt-3">
          <HighlightedMessage message={message} evidence={result.evidence} />
        </div>

        {result.evidence.length > 0 ? (
          <ul className="mt-4 space-y-2.5">
            {result.evidence.map((item, idx) => (
              <li
                key={`${item.category}-${idx}`}
                className="rounded-xl border border-blue-500/15 bg-navy-950/60 p-3 text-xs sm:text-sm"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-rose-500/20 px-2 py-0.5 font-mono text-xs text-rose-200">
                    &ldquo;{item.text}&rdquo;
                  </span>
                  <Badge variant="neutral">{item.category.replace(/_/g, " ")}</Badge>
                </div>
                <p className="mt-1.5 text-slate-300">{item.reason}</p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 text-xs text-slate-400 sm:text-sm">
            No specific suspicious phrases matched the current Phase 2 keyword rules.
          </p>
        )}
      </Card>

      {/* Scam DNA tactics */}
      <Card id="scam-dna-results">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-sky-300">
            <Fingerprint className="h-4 w-4" aria-hidden="true" />
            Scam DNA — Manipulation Tactics
          </h3>
          <span className="text-xs text-slate-400">
            {result.detected_tactics.length} tactic{result.detected_tactics.length === 1 ? "" : "s"} detected
          </span>
        </div>

        {result.detected_tactics.length > 0 ? (
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            {result.detected_tactics.map((tactic) => (
              <div
                key={tactic.name}
                className="rounded-xl border border-blue-500/15 bg-navy-950/75 p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-white">{tactic.name}</h4>
                  <Badge variant={severityBadgeVariant[tactic.severity]}>
                    {tactic.severity}
                  </Badge>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-300">
                  {tactic.explanation}
                </p>
                {tactic.evidence.length > 0 && (
                  <ul
                    className="mt-2.5 space-y-1.5"
                    aria-label={`Supporting evidence for ${tactic.name}`}
                  >
                    {tactic.evidence.map((snippet) => (
                      <li
                        key={snippet}
                        className="w-fit max-w-full break-words rounded border border-slate-700 bg-navy-900 px-2 py-0.5 font-mono text-[11px] text-slate-300"
                      >
                        {snippet}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        ) : (
          <p className="mt-3 text-xs text-slate-400 sm:text-sm">
            No obvious psychological manipulation tactics triggered the mock rule set. Stay cautious
            with unexpected requests.
          </p>
        )}
      </Card>

      {/* Recommended Actions & Missing Verification */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-emerald-300">
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            Recommended Actions
          </h3>
          <ul className="mt-4 space-y-2.5 text-xs leading-relaxed text-slate-200 sm:text-sm">
            {result.recommended_actions.map((action, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                <span>{action}</span>
              </li>
            ))}
          </ul>

          <div className="mt-5 flex flex-wrap gap-3 border-t border-blue-500/15 pt-4">
            <a
              href="https://cybercrime.gov.in/"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20"
            >
              cybercrime.gov.in
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
            <a
              href="tel:1930"
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20"
            >
              <PhoneCall className="h-3 w-3" aria-hidden="true" />
              Call 1930 (India)
            </a>
          </div>
        </Card>

        <Card>
          <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-amber-300">
            <HelpCircle className="h-4 w-4" aria-hidden="true" />
            What Still Needs Verification
          </h3>
          <ul className="mt-4 space-y-2.5 text-xs leading-relaxed text-slate-300 sm:text-sm">
            {result.missing_verification.map((item, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      {/* Limitations & disclaimer */}
      <Card className="border-slate-700/50 bg-navy-900/60">
        <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <Info className="h-4 w-4 text-sky-400" aria-hidden="true" />
          Limitations &amp; Uncertainty
        </h3>
        <ul className="mt-3 space-y-1.5 text-xs leading-relaxed text-slate-400">
          {result.limitations.map((limitation, idx) => (
            <li key={idx} className="flex items-start gap-2">
              <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-slate-500" />
              <span>{limitation}</span>
            </li>
          ))}
        </ul>
        <p className="mt-3 border-t border-slate-700/50 pt-3 text-xs font-medium text-slate-300">
          {result.disclaimer}
        </p>
      </Card>
    </section>
  );
}
