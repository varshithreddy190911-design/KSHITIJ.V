import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  Info,
  PhoneCall,
  ShieldAlert,
} from "lucide-react";
import type { RiskLevel, ScanResponse } from "../../../types/api";
import { Badge } from "../../ui/Badge";
import { Card } from "../../ui/Card";
import { RiskBadge } from "../../ui/RiskBadge";
import { RiskGauge } from "../../ui/RiskGauge";
import { HighlightedMessage } from "./HighlightedMessage";
import { ScamDnaMatrix } from "./ScamDnaMatrix";

interface ScanResultsPanelProps {
  message: string;
  result: ScanResponse;
}

const topBorderAccent: Record<RiskLevel, string> = {
  LOW: "border-t-2 border-t-teal-400",
  MEDIUM: "border-t-2 border-t-amber-400",
  HIGH: "border-t-2 border-t-rose-500",
  INCONCLUSIVE: "border-t-2 border-t-slate-500",
};

export function ScanResultsPanel({ message, result }: ScanResultsPanelProps) {
  const isMock = result.analysis_mode === "mock";

  return (
    <section
      aria-label="Scan analysis results"
      className="pg-reveal space-y-4"
      data-testid="scan-results-panel"
    >
      {/* Executive SOC verdict panel */}
      <Card className={`border-slate-800 bg-navy-900 ${topBorderAccent[result.risk_level]}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={isMock ? "warning" : "info"}>
              {isMock ? "MOCK ANALYSIS" : "AI ANALYSIS"}
            </Badge>
            <Badge variant="neutral">CONFIDENCE: {result.confidence}</Badge>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            Provider: {result.provider}
          </span>
        </div>

        <div className="mt-5 grid gap-6 md:grid-cols-12 md:items-center">
          <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800/80 bg-navy-950 px-4 py-4 md:col-span-4">
            <RiskGauge score={result.risk_score} level={result.risk_level} />
            <div className="mt-2.5">
              <RiskBadge level={result.risk_level} label={result.risk_label} />
            </div>
          </div>

          <div className="space-y-4 md:col-span-8">
            <div>
              <p className="font-mono text-[11px] uppercase tracking-widest text-slate-500">
                Assessment Summary
              </p>
              <p className="mt-1.5 text-base font-medium leading-relaxed text-white sm:text-lg">
                {result.summary}
              </p>
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2.5">
                <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Evidence
                </p>
                <p className="mt-0.5 font-mono text-lg font-bold text-white tabular-nums">
                  {result.evidence.length}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2.5">
                <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Tactics
                </p>
                <p className="mt-0.5 font-mono text-lg font-bold text-white tabular-nums">
                  {result.detected_tactics.length}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2.5">
                <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Score Type
                </p>
                <p className="mt-1 font-mono text-xs font-semibold text-teal-300">
                  Heuristic
                </p>
              </div>
            </div>

            <p className="text-[11px] leading-relaxed text-slate-400">
              Rule-based indicator score —{" "}
              <span className="font-semibold text-slate-200">NOT</span> a statistically calibrated
              probability.
              {isMock && (
                <span className="text-amber-300/90">
                  {" "}
                  Generated offline by deterministic rules (no Gemini API key connected yet).
                </span>
              )}
            </p>
          </div>
        </div>
      </Card>

      {/* Prompt-injection warning if detected */}
      {result.prompt_injection_detected && (
        <Card className="border-amber-500/45 border-l-2 border-l-amber-400 bg-amber-500/10">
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

      {/* Signature Scam DNA Matrix */}
      <ScamDnaMatrix tactics={result.detected_tactics} />

      {/* Highlighted evidence */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-widest text-white sm:text-sm">
            <ShieldAlert className="h-4 w-4 text-teal-400" aria-hidden="true" />
            Highlighted Evidence
          </h3>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {result.evidence.length} matched phrase{result.evidence.length === 1 ? "" : "s"}
          </span>
        </div>

        <div className="mt-4">
          <HighlightedMessage message={message} evidence={result.evidence} />
        </div>

        {result.evidence.length > 0 ? (
          <ul className="mt-4 grid gap-2.5 sm:grid-cols-2">
            {result.evidence.map((item, idx) => (
              <li
                key={`${item.category}-${idx}`}
                className="rounded-lg border border-slate-800 border-l-2 border-l-rose-500/70 bg-navy-950 p-3 text-xs sm:text-sm"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-xs text-rose-200">
                    &ldquo;{item.text}&rdquo;
                  </span>
                  <Badge variant="neutral">{item.category.replace(/_/g, " ")}</Badge>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{item.reason}</p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 text-xs text-slate-400 sm:text-sm">
            No specific suspicious phrases matched the current Phase 2 keyword rules.
          </p>
        )}
      </Card>

      {/* Recommended Actions & Missing Verification */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <h3 className="flex items-center gap-2 border-b border-slate-800/80 pb-3 text-xs font-semibold uppercase tracking-widest text-emerald-300 sm:text-sm">
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            Recommended Actions
          </h3>
          <ul className="mt-4 space-y-2.5 text-xs leading-relaxed text-slate-200 sm:text-sm">
            {result.recommended_actions.map((action, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-sm bg-emerald-400" />
                <span>{action}</span>
              </li>
            ))}
          </ul>

          <div className="mt-5 flex flex-wrap gap-2.5 border-t border-slate-800 pt-4">
            <a
              href="https://cybercrime.gov.in/"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-1.5 font-mono text-xs font-semibold text-rose-200 transition-colors hover:bg-rose-500/20"
            >
              cybercrime.gov.in
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
            <a
              href="tel:1930"
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-1.5 font-mono text-xs font-semibold text-rose-200 transition-colors hover:bg-rose-500/20"
            >
              <PhoneCall className="h-3 w-3" aria-hidden="true" />
              Call 1930 (India)
            </a>
          </div>
        </Card>

        <Card>
          <h3 className="flex items-center gap-2 border-b border-slate-800/80 pb-3 text-xs font-semibold uppercase tracking-widest text-amber-300 sm:text-sm">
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
      <Card className="border-slate-800 bg-navy-950/70">
        <h3 className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-widest text-slate-400">
          <Info className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
          Limitations &amp; Uncertainty
        </h3>
        <ul className="mt-2.5 space-y-1.5 text-xs leading-relaxed text-slate-400">
          {result.limitations.map((limitation, idx) => (
            <li key={idx} className="flex items-start gap-2">
              <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-slate-600" />
              <span>{limitation}</span>
            </li>
          ))}
        </ul>
        <p className="mt-3 border-t border-slate-800 pt-3 text-xs font-medium text-slate-300">
          {result.disclaimer}
        </p>
      </Card>
    </section>
  );
}
