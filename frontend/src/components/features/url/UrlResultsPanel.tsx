import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Globe,
  Info,
  Lock,
  PhoneCall,
  ShieldAlert,
  ShieldOff,
  Unlock,
} from "lucide-react";
import { useState } from "react";
import type {
  RiskLevel,
  SeverityLevel,
  ThreatIntelStatus,
  UrlCheckResponse,
} from "../../../types/api";
import { Badge } from "../../ui/Badge";
import { Card } from "../../ui/Card";
import { RiskBadge } from "../../ui/RiskBadge";
import { RiskGauge } from "../../ui/RiskGauge";

interface UrlResultsPanelProps {
  result: UrlCheckResponse;
}

const topBorderAccent: Record<RiskLevel, string> = {
  LOW: "border-t-2 border-t-teal-400",
  MEDIUM: "border-t-2 border-t-amber-400",
  HIGH: "border-t-2 border-t-rose-500",
  INCONCLUSIVE: "border-t-2 border-t-slate-500",
};

const severityBadgeVariant: Record<SeverityLevel, "info" | "warning" | "danger"> = {
  LOW: "info",
  MEDIUM: "warning",
  HIGH: "danger",
};

const threatStatusMeta: Record<
  ThreatIntelStatus,
  { label: string; variant: "neutral" | "info" | "warning" | "danger" | "success" }
> = {
  disabled: { label: "Disabled", variant: "neutral" },
  unconfigured: { label: "Not Configured", variant: "neutral" },
  consent_required: { label: "Consent Not Granted", variant: "info" },
  skipped_private_target: { label: "Blocked (Private Target)", variant: "warning" },
  clean: { label: "No Matches Listed", variant: "info" },
  flagged: { label: "Flagged", variant: "danger" },
  error: { label: "Unavailable", variant: "warning" },
};

export function UrlResultsPanel({ result }: UrlResultsPanelProps) {
  const [copied, setCopied] = useState(false);
  const { components } = result;

  async function handleCopyDefanged() {
    try {
      await navigator.clipboard?.writeText(result.defanged_url);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be unavailable in some browsers or test environments.
    }
  }

  const isHybrid = result.analysis_mode === "hybrid";

  return (
    <section
      aria-label="URL intelligence results"
      className="pg-reveal space-y-4"
      data-testid="url-results-panel"
    >
      {/* Top summary & risk gauge card */}
      <Card className={`border-slate-800 bg-navy-900 ${topBorderAccent[result.risk_level]}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={isHybrid ? "info" : "warning"}>
              {isHybrid ? "HYBRID ANALYSIS" : "HEURISTIC ONLY"}
            </Badge>
            <Badge variant="neutral">Zero-Fetch · Never Visited</Badge>
          </div>
          <span className="font-mono text-[11px] text-slate-400">Stateless Inspection</span>
        </div>

        <div className="mt-5 grid gap-6 md:grid-cols-12 md:items-center">
          <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800/80 bg-navy-950 px-4 py-4 md:col-span-4">
            <RiskGauge
              score={result.risk_score}
              level={result.risk_level}
              ariaLabel="URL heuristic risk score out of 100"
            />
            <div className="mt-2.5">
              <RiskBadge level={result.risk_level} label={result.risk_label} />
            </div>
          </div>

          <div className="space-y-3.5 md:col-span-8">
            <p className="text-base font-medium leading-relaxed text-white sm:text-lg">
              {result.summary}
            </p>

            {/* Defanged, strictly non-clickable URL display */}
            <div className="rounded-lg border border-slate-800 bg-navy-950 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  Defanged URL (non-clickable)
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopyDefanged()}
                  className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-slate-700 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-300 hover:border-teal-500/50 hover:text-white"
                >
                  {copied ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" aria-hidden="true" />
                      Copy safe text
                    </>
                  )}
                </button>
              </div>
              <p className="mt-1.5 break-all font-mono text-xs text-teal-300 sm:text-sm">
                {result.defanged_url}
              </p>
            </div>

            <p className="text-[11px] text-slate-400">
              Structural score — <span className="font-semibold text-slate-200">NOT</span> a
              probability and never guarantees a URL is safe.
            </p>
          </div>
        </div>
      </Card>

      {/* Parsed URL Anatomy */}
      <Card>
        <h3 className="flex items-center gap-2 border-b border-slate-800/80 pb-3 text-xs font-semibold uppercase tracking-widest text-white sm:text-sm">
          <Globe className="h-4 w-4 text-teal-400" aria-hidden="true" />
          URL Anatomy &amp; Security Signals
        </h3>
        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <AnatomyTile
            label="Transport Scheme"
            value={components.scheme.toUpperCase()}
            tone={components.is_https ? "ok" : "warn"}
            icon={components.is_https ? Lock : Unlock}
          />
          <AnatomyTile
            label="Hostname"
            value={components.hostname}
            mono
          />
          <AnatomyTile
            label="Port"
            value={components.port ? String(components.port) : "Default"}
          />
          <AnatomyTile
            label="Subdomain Depth"
            value={String(components.subdomain_depth)}
            tone={components.subdomain_depth >= 3 ? "warn" : "neutral"}
          />
          <AnatomyTile
            label="URL Shortener"
            value={components.is_shortener ? "Yes" : "No"}
            tone={components.is_shortener ? "warn" : "neutral"}
          />
          <AnatomyTile
            label="IP Literal Host"
            value={components.is_ip_literal ? "Yes" : "No"}
            tone={components.is_ip_literal ? "danger" : "neutral"}
          />
          <AnatomyTile
            label="Punycode / Non-ASCII"
            value={components.is_punycode || components.has_non_ascii_host ? "Yes" : "No"}
            tone={components.is_punycode || components.has_non_ascii_host ? "danger" : "neutral"}
          />
          <AnatomyTile
            label="Private / Internal"
            value={components.is_private_or_reserved_ip ? "Yes (Blocked)" : "No"}
            tone={components.is_private_or_reserved_ip ? "danger" : "neutral"}
          />
        </div>
      </Card>

      {/* Structural Heuristic Indicators */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
          <h3 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-widest text-teal-300">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            Heuristic Structural Indicators
          </h3>
          <span className="font-mono text-xs text-slate-400">
            {result.indicators.length} indicator{result.indicators.length === 1 ? "" : "s"} found
          </span>
        </div>

        {result.indicators.length > 0 ? (
          <ul className="mt-4 space-y-2.5">
            {result.indicators.map((ind) => (
              <li
                key={ind.id}
                className="rounded-lg border border-slate-800 bg-navy-950 p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-white">{ind.title}</h4>
                  <Badge variant={severityBadgeVariant[ind.severity]}>{ind.severity}</Badge>
                </div>
                <p className="mt-1.5 break-all font-mono text-xs text-amber-200">
                  Evidence: {ind.evidence}
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-300 sm:text-sm">
                  {ind.explanation}
                </p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 text-xs text-slate-400 sm:text-sm">
            No structural scam indicators matched the offline rule set. Remember that clean-looking
            HTTPS domains can still host phishing pages.
          </p>
        )}
      </Card>

      {/* Separate External Threat Intelligence Section */}
      <Card data-testid="external-threat-intel">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
          <h3 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-widest text-teal-300">
            <ShieldOff className="h-4 w-4" aria-hidden="true" />
            External Threat Intelligence (Separate from Heuristics)
          </h3>
          <Badge variant="neutral">Backend-Only Integrations</Badge>
        </div>
        <div className="mt-4 grid gap-3 md:grid-cols-2">
          {result.threat_intelligence.map((item) => {
            const meta = threatStatusMeta[item.status];
            return (
              <div
                key={item.provider}
                className="rounded-lg border border-slate-800 bg-navy-950 p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-white">{item.display_name}</h4>
                  <Badge variant={meta.variant}>{meta.label}</Badge>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-300">{item.summary}</p>
                {item.details.length > 0 && (
                  <ul className="mt-2 space-y-1 text-xs text-rose-200">
                    {item.details.map((d) => (
                      <li key={d} className="font-mono">
                        • {d}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            );
          })}
        </div>
      </Card>

      {/* Recommended Actions & Limitations */}
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <h3 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-widest text-emerald-300">
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            Safe Next Steps
          </h3>
          <ul className="mt-4 space-y-2.5 text-xs leading-relaxed text-slate-200 sm:text-sm">
            {result.recommended_actions.map((action, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                <span>{action}</span>
              </li>
            ))}
          </ul>

          <div className="mt-4 flex flex-wrap gap-2.5 border-t border-slate-800 pt-3.5">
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

        <Card className="border-slate-800 bg-navy-900">
          <h3 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-widest text-amber-300">
            <Info className="h-4 w-4" aria-hidden="true" />
            Limitations &amp; Uncertainty
          </h3>
          <ul className="mt-4 space-y-2 text-xs leading-relaxed text-slate-300">
            {result.limitations.map((lim, idx) => (
              <li key={idx} className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
                <span>{lim}</span>
              </li>
            ))}
          </ul>
          <p className="mt-4 border-t border-slate-800 pt-3 text-xs font-medium text-slate-300">
            {result.disclaimer}
          </p>
        </Card>
      </div>
    </section>
  );
}

function AnatomyTile({
  label,
  value,
  tone = "neutral",
  mono = false,
  icon: Icon,
}: {
  label: string;
  value: string;
  tone?: "ok" | "warn" | "danger" | "neutral";
  mono?: boolean;
  icon?: typeof Lock;
}) {
  const toneClass =
    tone === "ok"
      ? "text-emerald-300"
      : tone === "warn"
        ? "text-amber-300"
        : tone === "danger"
          ? "text-rose-300"
          : "text-slate-100";

  return (
    <div className="rounded-lg border border-slate-800 bg-navy-950 p-3">
      <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">{label}</p>
      <p
        className={`mt-1 flex items-center gap-1.5 break-all text-xs font-semibold sm:text-sm ${toneClass} ${mono ? "font-mono" : ""}`}
      >
        {Icon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
        {value}
      </p>
    </div>
  );
}
