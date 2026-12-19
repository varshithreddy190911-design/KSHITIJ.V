import { Fingerprint } from "lucide-react";
import type { DetectedTactic, SeverityLevel } from "../../../types/api";
import { Badge } from "../../ui/Badge";
import { Card } from "../../ui/Card";

interface ScamDnaMatrixProps {
  tactics: DetectedTactic[];
}

const CANONICAL_TACTICS = [
  { name: "Greed & Rewards", code: "GRD" },
  { name: "Advance Payment Trap", code: "FEE" },
  { name: "Urgency & Pressure", code: "URG" },
  { name: "Scarcity & FOMO", code: "SCR" },
  { name: "Fear & Threat", code: "FEA" },
  { name: "Authority Impersonation", code: "AUT" },
  { name: "Secrecy & Isolation", code: "SEC" },
  { name: "Credential Theft", code: "CRD" },
  { name: "Emotional Manipulation", code: "EMO" },
  { name: "Social Proof", code: "SOC" },
] as const;

const severityBarClass: Record<SeverityLevel, string> = {
  HIGH: "bg-rose-500",
  MEDIUM: "bg-amber-400",
  LOW: "bg-teal-400",
};

const severityBorderClass: Record<SeverityLevel, string> = {
  HIGH: "border-l-rose-500",
  MEDIUM: "border-l-amber-400",
  LOW: "border-l-teal-400",
};

const severityBadgeVariant: Record<SeverityLevel, "info" | "warning" | "danger"> = {
  LOW: "info",
  MEDIUM: "warning",
  HIGH: "danger",
};

function matchesCanonical(detectedName: string, canonicalName: string): boolean {
  const a = detectedName.toLowerCase();
  const b = canonicalName.toLowerCase();
  return a === b || b.startsWith(a) || a.startsWith(b.split(" ")[0]);
}

/**
 * Signature Scam DNA visualization:
 * 1. 10-channel tactical genome strip showing which psychological manipulation
 *    vectors activated and at what severity.
 * 2. Evidence-backed tactic cards keeping every phrase as a separate list item.
 */
export function ScamDnaMatrix({ tactics }: ScamDnaMatrixProps) {
  const channelStates = CANONICAL_TACTICS.map(({ name, code }) => {
    const matched = tactics.find((t) => matchesCanonical(t.name, name));
    return { name, code, tactic: matched ?? null };
  });

  const activeCount = tactics.length;

  return (
    <Card id="scam-dna-results" className="border-slate-800 bg-navy-900">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3.5">
        <div className="flex items-center gap-2">
          <Fingerprint className="h-4 w-4 text-teal-400" aria-hidden="true" />
          <h3 className="text-xs font-semibold uppercase tracking-widest text-white sm:text-sm">
            Scam DNA — Manipulation Tactics
          </h3>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {activeCount} tactic{activeCount === 1 ? "" : "s"} detected
          </span>
        </div>
      </div>

      {/* Signature 10-channel Scam DNA Genome Bar */}
      <div className="mt-4 rounded-lg border border-slate-800/90 bg-navy-950 p-3.5">
        <div className="mb-2 flex items-center justify-between gap-2 text-[10px] font-mono uppercase tracking-wider text-slate-500">
          <span>Tactical Signal Profile · 10 Channels</span>
          <span className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-[2px] bg-rose-500" /> HIGH
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-[2px] bg-amber-400" /> MED
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-[2px] bg-teal-400" /> LOW
            </span>
          </span>
        </div>

        <div className="grid grid-cols-5 gap-1.5 sm:grid-cols-10" aria-hidden="true">
          {channelStates.map(({ name, code, tactic }) => (
            <div key={name} className="flex flex-col items-center gap-1" title={`${name}: ${tactic ? tactic.severity : "Not triggered"}`}>
              <div
                className={`h-5 w-full rounded-[3px] border transition-colors ${
                  tactic
                    ? `border-transparent ${severityBarClass[tactic.severity]}`
                    : "border-slate-800 bg-navy-900"
                }`}
              />
              <span
                className={`font-mono text-[9px] tracking-wider leading-none ${
                  tactic ? "font-semibold text-slate-200" : "text-slate-600"
                }`}
              >
                {code}
              </span>
            </div>
          ))}
        </div>
      </div>

      {tactics.length > 0 ? (
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          {tactics.map((tactic) => (
            <div
              key={tactic.name}
              className={`rounded-lg border border-slate-800 border-l-2 bg-navy-950/90 p-4 ${severityBorderClass[tactic.severity]}`}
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
                  className="mt-3 space-y-1.5"
                  aria-label={`Supporting evidence for ${tactic.name}`}
                >
                  {tactic.evidence.map((snippet) => (
                    <li
                      key={snippet}
                      className="w-fit max-w-full break-words rounded border border-slate-700/80 bg-navy-900 px-2 py-0.5 font-mono text-[11px] text-slate-200"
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
        <p className="mt-4 text-xs text-slate-400 sm:text-sm">
          No obvious psychological manipulation tactics triggered the mock rule set. Stay cautious
          with unexpected requests.
        </p>
      )}
    </Card>
  );
}
