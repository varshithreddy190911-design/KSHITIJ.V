import { Lock } from "lucide-react";
import type { ImpactMetric } from "../../../types/api";
import { Card } from "../../ui/Card";

interface ImpactStatCardProps {
  label: string;
  question: string;
  metric: ImpactMetric;
  compact?: boolean;
}

export function ImpactStatCard({
  label,
  question,
  metric,
  compact = false,
}: ImpactStatCardProps) {
  const isSuppressed =
    metric.suppressed || metric.answered_count === null || metric.percentage === null;

  if (compact) {
    return (
      <div className="rounded-xl border border-blue-500/15 bg-navy-950/75 p-3">
        <p className="text-[11px] font-medium text-slate-400">{label}</p>
        {isSuppressed ? (
          <p className="mt-1 inline-flex items-center gap-1 text-xs text-slate-400">
            <Lock className="h-3 w-3 shrink-0" aria-hidden="true" />
            Hidden (&lt; 2 responses)
          </p>
        ) : (
          <>
            <p className="mt-0.5 text-base font-bold text-white">{metric.percentage}%</p>
            <p className="text-[11px] text-slate-400">
              {metric.yes_count} of {metric.answered_count} answered Yes
            </p>
          </>
        )}
      </div>
    );
  }

  return (
    <Card className="border-blue-500/20 bg-navy-900/80">
      <p className="text-xs font-semibold uppercase tracking-wider text-sky-300">{label}</p>
      <p className="mt-1 text-xs text-slate-400">{question}</p>

      {isSuppressed ? (
        <div className="mt-4 flex items-center gap-2 rounded-xl border border-slate-700/60 bg-navy-950/70 px-3 py-2.5 text-xs text-slate-300">
          <Lock className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          <span>Hidden for privacy (&lt; 2 responses for this question)</span>
        </div>
      ) : (
        <div className="mt-4">
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-3xl font-extrabold tracking-tight text-white">
              {metric.percentage}%
            </span>
            <span className="text-xs font-medium text-slate-300">
              {metric.yes_count} of {metric.answered_count} answered Yes
            </span>
          </div>
          <div
            className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-navy-950"
            role="progressbar"
            aria-valuenow={metric.percentage ?? 0}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label={`${label}: ${metric.percentage}% yes`}
          >
            <div
              className="h-full rounded-full bg-gradient-to-r from-blue-500 to-sky-400 transition-all duration-500"
              style={{ width: `${Math.min(100, Math.max(0, metric.percentage ?? 0))}%` }}
            />
          </div>
          <p className="mt-2 text-[11px] text-slate-400">
            Yes: {metric.yes_count} · No: {metric.no_count} · Denominator: {metric.answered_count}
          </p>
        </div>
      )}
    </Card>
  );
}
