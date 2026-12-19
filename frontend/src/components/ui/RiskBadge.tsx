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
    classes: "border-sky-400/35 bg-sky-500/10 text-sky-200",
    Icon: Info,
  },
  MEDIUM: {
    defaultLabel: "Suspicious",
    classes: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    Icon: AlertTriangle,
  },
  HIGH: {
    defaultLabel: "High Risk",
    classes: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    Icon: ShieldX,
  },
  INCONCLUSIVE: {
    defaultLabel: "Inconclusive",
    classes: "border-slate-500/40 bg-slate-700/30 text-slate-200",
    Icon: HelpCircle,
  },
} as const;

export function RiskBadge({ level, label, className = "" }: RiskBadgeProps) {
  const { defaultLabel, classes, Icon } = riskConfig[level];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold tracking-wide ${classes} ${className}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {label ?? defaultLabel}
    </span>
  );
}
