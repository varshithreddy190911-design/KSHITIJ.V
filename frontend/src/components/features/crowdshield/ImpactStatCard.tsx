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
      <div className="rounded-lg border border-slate-800 bg-navy-950 p-3">
        <p className="font-mono text-[10px] font-medium uppercase tracking-wider text-slate-400">
          {label}
        </p>
        {isSuppressed ? (
          <p className="mt-1 inline-flex items-center gap-1 text-xs text-slate-400">
            <Lock className="h-3 w-3 shrink-0" aria-hidden="true" />
            Hidden (&lt; 2 responses)
          </p>
        ) : (
          <>
            <p className="mt-0.5 font-mono text-base font-bold text-white tabular-nums">
              {metric.percentage}%
            </p>
            <p className="text-[11px] text-slate-400 tabular-nums">
              {metric.yes_count} of {metric.answered_count} answered Yes
            </p>
          </>
        )}
      </div>
    );
  }

  return (
    <Card className="border-slate-800 bg-navy-900">
      <p className="font-mono text-[11px] font-semibold uppercase tracking-widest text-teal-300">
        {label}
      </p>
      <p className="mt-1 text-xs text-slate-400">{question}</p>

      {isSuppressed ? (
        <div className="mt-4 flex items-center gap-2 rounded-lg border border-slate-800 bg-navy-950 px-3 py-2.5 text-xs text-slate-400">
          <Lock className="h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
          <span>Hidden for privacy (&lt; 2 responses for this question)</span>
        </div>
      ) : (
        <div className="mt-4">
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-extrabold tracking-tight text-white tabular-nums">
              {metric.percentage}%
            </span>
            <span className="text-xs font-medium text-slate-300 tabular-nums">
              {metric.yes_count} of {metric.answered_count} answered Yes
            </span>
          </div>
          <div
            className="mt-2.5 h-2 w-full overflow-hidden rounded-sm bg-navy-950"
            role="progressbar"
            aria-valuenow={metric.percentage ?? 0}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label={`${label}: ${metric.percentage}% yes`}
          >
            <div
              className="h-full rounded-sm bg-teal-400 transition-all duration-500"
              style={{ width: `${Math.min(100, Math.max(0, metric.percentage ?? 0))}%` }}
            />
          </div>
          <p className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
            Yes: {metric.yes_count} · No: {metric.no_count} · Denominator: {metric.answered_count}
          </p>
        </div>
      )}
    </Card>
  );
}
