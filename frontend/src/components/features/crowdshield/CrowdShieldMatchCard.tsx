import { AlertTriangle, Info, ShieldAlert, ShieldCheck, Users } from "lucide-react";
import { Link } from "react-router-dom";
import type { CrowdShieldScanMatch } from "../../../types/api";
import { Badge } from "../../ui/Badge";
import { Card } from "../../ui/Card";
import { RiskBadge } from "../../ui/RiskBadge";
import { ImpactStatCard } from "./ImpactStatCard";

interface CrowdShieldMatchCardProps {
  match: CrowdShieldScanMatch;
}

function formatDate(iso?: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function formatCategory(category?: string | null): string {
  if (!category) return "general";
  return category.replace(/_/g, " ");
}

export function CrowdShieldMatchCard({ match }: CrowdShieldMatchCardProps) {
  if (match.status === "unavailable") {
    return (
      <Card
        className="border-slate-700/50 bg-navy-900/60"
        data-testid="crowdshield-match-unavailable"
      >
        <div className="flex items-start gap-3">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          <div className="text-xs leading-relaxed text-slate-300">
            <p className="font-semibold text-slate-200">
              CrowdShield Community Check Unavailable
            </p>
            <p className="mt-0.5 text-slate-400">
              {match.note ||
                "Community matching is currently disabled or unavailable. Your fresh analysis above is unaffected."}
            </p>
          </div>
        </div>
      </Card>
    );
  }

  if (match.status === "no_match") {
    return (
      <Card
        className="border-blue-500/20 bg-navy-900/70"
        data-testid="crowdshield-match-none"
      >
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div className="flex items-start gap-3">
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
            <div className="text-xs leading-relaxed text-slate-300 sm:text-sm">
              <p className="font-semibold text-white">No Prior CrowdShield Match Found</p>
              <p className="mt-0.5 text-slate-400">
                {match.note ||
                  "No corroborated community pattern (2 or more distinct users) matched this submission."}
              </p>
            </div>
          </div>
          <Link
            to="/crowdshield"
            className="shrink-0 text-xs font-semibold text-sky-400 hover:text-sky-300 hover:underline"
          >
            Open CrowdShield
          </Link>
        </div>
      </Card>
    );
  }

  const isExact = match.match_type === "exact";
  const similarityPct =
    typeof match.similarity_score === "number"
      ? Math.round(match.similarity_score * 100)
      : null;

  return (
    <Card
      className={
        isExact
          ? "border-rose-500/40 bg-rose-500/5"
          : "border-amber-500/40 bg-amber-500/5"
      }
      data-testid="crowdshield-match-card"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-blue-500/15 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          {isExact ? (
            <ShieldAlert className="h-4 w-4 text-rose-300" aria-hidden="true" />
          ) : (
            <AlertTriangle className="h-4 w-4 text-amber-300" aria-hidden="true" />
          )}
          <h3 className="text-sm font-semibold uppercase tracking-wider text-white">
            {isExact ? "Exact Community Match" : "Similar Scam Pattern"}
          </h3>
          <Badge variant={isExact ? "danger" : "warning"}>
            {isExact
              ? "EXACT MATCH"
              : similarityPct !== null
                ? `SIMILAR · ${similarityPct}%`
                : "SIMILAR PATTERN"}
          </Badge>
        </div>
        {match.risk_level && <RiskBadge level={match.risk_level} />}
      </div>

      <p className="mt-3 text-xs leading-relaxed text-slate-200 sm:text-sm">
        {match.note ||
          (isExact
            ? "An identical anonymized fingerprint was previously encountered by other users."
            : "This message closely resembles a previously reported scam pattern with modified details.")}
      </p>

      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-blue-500/15 bg-navy-950/75 p-3">
          <p className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
            <Users className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            Community Encounters
          </p>
          <p className="mt-1 text-base font-bold text-white">
            {match.total_reports ?? 0} reports · {match.distinct_users ?? 0} distinct users
          </p>
        </div>
        <div className="rounded-xl border border-blue-500/15 bg-navy-950/75 p-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Pattern Category
          </p>
          <p className="mt-1 text-sm font-semibold capitalize text-white">
            {formatCategory(match.scam_category)}
          </p>
        </div>
        <div className="rounded-xl border border-blue-500/15 bg-navy-950/75 p-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            First / Last Seen
          </p>
          <p className="mt-1 text-xs font-medium text-slate-200">
            {formatDate(match.first_seen_at)} → {formatDate(match.last_seen_at)}
          </p>
        </div>
      </div>

      {match.tactic_names.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {match.tactic_names.map((tactic) => (
            <Badge key={tactic} variant="neutral">
              {tactic}
            </Badge>
          ))}
        </div>
      )}

      {match.impact && (
        <div className="mt-4 grid gap-2.5 sm:grid-cols-3">
          <ImpactStatCard
            compact
            label="Warning Helpful"
            question="Was this warning helpful?"
            metric={match.impact.warning_helpful}
          />
          <ImpactStatCard
            compact
            label="Recognized Scam"
            question="Helped recognize a potential scam?"
            metric={match.impact.helped_recognize_scam}
          />
          <ImpactStatCard
            compact
            label="Avoided Action"
            question="Avoided a suspicious action?"
            metric={match.impact.avoided_suspicious_action}
          />
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-blue-500/15 pt-3 text-[11px] text-slate-400">
        <p>
          Community reports reflect user-submitted encounters — they are{" "}
          <strong className="text-slate-200">not proof</strong> that a message is fraudulent. No
          raw messages, identities, or fingerprints are shown.
        </p>
        <Link to="/crowdshield" className="shrink-0 font-semibold text-sky-400 hover:underline">
          View Trends
        </Link>
      </div>
    </Card>
  );
}
