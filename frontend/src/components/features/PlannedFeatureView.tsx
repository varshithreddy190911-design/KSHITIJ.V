import type { LucideIcon } from "lucide-react";
import { ArrowLeft, Clock, Lock } from "lucide-react";
import { Link } from "react-router-dom";
import { AppShell } from "../layout/AppShell";
import { Badge } from "../ui/Badge";
import { Card } from "../ui/Card";

interface PlannedFeatureViewProps {
  title: string;
  subtitle: string;
  phase: number;
  icon: LucideIcon;
  description: string;
  plannedCapabilities: string[];
  securityNotes: string[];
}

export function PlannedFeatureView({
  title,
  subtitle,
  phase,
  icon: Icon,
  description,
  plannedCapabilities,
  securityNotes,
}: PlannedFeatureViewProps) {
  return (
    <AppShell title={title} subtitle={subtitle}>
      <div className="space-y-4">
        <Card className="border-slate-800 border-l-2 border-l-teal-400 bg-navy-900">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-teal-500/30 bg-teal-500/10 text-teal-300">
              <Icon className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="planned">
                  <Clock className="h-3 w-3" aria-hidden="true" />
                  Planned — Phase {phase}
                </Badge>
                <Badge variant="neutral">Not Yet Implemented</Badge>
              </div>
              <h2 className="text-lg font-bold text-white">{title}</h2>
              <p className="max-w-2xl text-sm leading-relaxed text-slate-300">
                {description}
              </p>
              <p className="text-xs text-slate-400">
                PhishGuard never fakes analysis results. This screen is intentionally disabled as an
                interactive tool until Phase {phase} backend logic and security checks are built.
              </p>
            </div>
          </div>
        </Card>

        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <h3 className="border-b border-slate-800/80 pb-2.5 font-mono text-xs font-semibold uppercase tracking-widest text-teal-300">
              Planned Capabilities
            </h3>
            <ul className="mt-3.5 space-y-2.5 text-sm text-slate-300">
              {plannedCapabilities.map((item) => (
                <li key={item} className="flex items-start gap-2.5">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-teal-400" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </Card>

          <Card>
            <h3 className="flex items-center gap-2 border-b border-slate-800/80 pb-2.5 font-mono text-xs font-semibold uppercase tracking-widest text-emerald-300">
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Security &amp; Privacy Guardrails
            </h3>
            <ul className="mt-3.5 space-y-2.5 text-sm text-slate-300">
              {securityNotes.map((note) => (
                <li key={note} className="flex items-start gap-2.5">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          </Card>
        </div>

        <div>
          <Link
            to="/dashboard"
            className="inline-flex items-center gap-2 font-mono text-xs font-medium text-teal-400 hover:text-teal-300 sm:text-sm"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Back to Dashboard
          </Link>
        </div>
      </div>
    </AppShell>
  );
}
