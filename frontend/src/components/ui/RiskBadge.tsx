import { AlertTriangle, HelpCircle, Info, ShieldX } from "lucide-react";
import type { RiskLevel } from "../../types/api";

interface RiskBadgeProps {
  level: RiskLevel;
  label?: string;
  className?: string;
}

const riskConfig = {
  LOW: {
    defaultLabel: "Few Indicators Detected",
    classes: "border-teal-500/35 bg-teal-500/10 text-teal-200",
    dot: "bg-teal-400",
    Icon: Info,
  },
  MEDIUM: {
    defaultLabel: "Suspicious",
    classes: "border-amber-500/40 bg-amber-500/10 text-amber-200",
    dot: "bg-amber-400",
    Icon: AlertTriangle,
  },
  HIGH: {
    defaultLabel: "High Risk",
    classes: "border-rose-500/45 bg-rose-500/15 text-rose-200",
    dot: "bg-rose-500",
    Icon: ShieldX,
  },
  INCONCLUSIVE: {
    defaultLabel: "Inconclusive",
    classes: "border-slate-600/60 bg-slate-800/70 text-slate-200",
    dot: "bg-slate-400",
    Icon: HelpCircle,
  },
} as const;

export function RiskBadge({ level, label, className = "" }: RiskBadgeProps) {
  const { defaultLabel, classes, dot, Icon } = riskConfig[level];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold tracking-tight ${classes} ${className}`}
    >
      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} aria-hidden="true" />
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {label ?? defaultLabel}
    </span>
  );
}
