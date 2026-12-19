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
      <div className="space-y-6">
        <Card className="border-sky-500/25 bg-gradient-to-br from-navy-900 to-navy-850">
          <div className="flex flex-col gap-5 sm:flex-row sm:items-start">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-sky-400/30 bg-sky-500/10 text-sky-300">
              <Icon className="h-6 w-6" aria-hidden="true" />
            </div>
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="planned">
                  <Clock className="h-3 w-3" aria-hidden="true" />
                  Planned — Phase {phase}
                </Badge>
                <Badge variant="neutral">Not Yet Implemented</Badge>
              </div>
              <h2 className="text-xl font-bold text-white">{title}</h2>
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

        <div className="grid gap-5 md:grid-cols-2">
          <Card>
            <h3 className="text-sm font-semibold uppercase tracking-wider text-sky-300">
              Planned Capabilities
            </h3>
            <ul className="mt-4 space-y-2.5 text-sm text-slate-300">
              {plannedCapabilities.map((item) => (
                <li key={item} className="flex items-start gap-2.5">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-sky-400" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </Card>

          <Card>
            <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-emerald-300">
              <Lock className="h-4 w-4" aria-hidden="true" />
              Security &amp; Privacy Guardrails
            </h3>
            <ul className="mt-4 space-y-2.5 text-sm text-slate-300">
              {securityNotes.map((note) => (
                <li key={note} className="flex items-start gap-2.5">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          </Card>
        </div>

        <div>
          <Link
            to="/dashboard"
            className="inline-flex items-center gap-2 text-sm font-medium text-sky-400 hover:text-sky-300"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Back to Dashboard
          </Link>
        </div>
      </div>
    </AppShell>
  );
}
