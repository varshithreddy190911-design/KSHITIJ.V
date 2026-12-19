import { ArrowRight, CheckCircle2, Clock, Info, Lock } from "lucide-react";
import { Link } from "react-router-dom";
import { ApiStatusBanner } from "../components/features/ApiStatusBanner";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Card } from "../components/ui/Card";
import { APP_NAV_ITEMS } from "../config/navigation";

export function DashboardPage() {
  const modules = APP_NAV_ITEMS.filter((item) => item.to !== "/dashboard");

  return (
    <AppShell
      title="Security Dashboard"
      subtitle="Phase 2 — Core Scam Scanner (Mock Mode), live API connectivity, and roadmap overview."
    >
      <div className="space-y-6">
        {/* Live backend status */}
        <ApiStatusBanner />

        {/* Phase 2 summary metrics (strictly real project state, zero fake scan stats) */}
        <div className="grid gap-4 sm:grid-cols-3">
          <Card>
            <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wider text-slate-400">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              Current Milestone
            </div>
            <p className="mt-2 text-2xl font-bold text-white">Phase 2</p>
            <p className="mt-1 text-xs text-slate-400">
              Stateless Universal Scanner &amp; Scam DNA in offline Mock Mode.
            </p>
          </Card>

          <Card>
            <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wider text-slate-400">
              <Clock className="h-4 w-4 text-sky-400" aria-hidden="true" />
              Next Milestone
            </div>
            <p className="mt-2 text-2xl font-bold text-white">Phase 3</p>
            <p className="mt-1 text-xs text-slate-400">
              Accounts, authentication &amp; optional scan history (Supabase).
            </p>
          </Card>

          <Card>
            <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wider text-slate-400">
              <Lock className="h-4 w-4 text-blue-400" aria-hidden="true" />
              Data Storage
            </div>
            <p className="mt-2 text-2xl font-bold text-white">Stateless</p>
            <p className="mt-1 text-xs text-slate-400">
              No messages stored yet. Accounts &amp; history arrive in Phase 3.
            </p>
          </Card>
        </div>

        {/* Workspace modules */}
        <section>
          <div className="mb-4 flex items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-white">Workspace Modules</h2>
            <Badge variant="neutral">Transparent Status</Badge>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {modules.map((mod) => {
              const Icon = mod.icon;
              return (
                <Link key={mod.to} to={mod.to} className="group block">
                  <Card hoverable className="flex h-full flex-col justify-between">
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-blue-500/20 bg-navy-850 text-sky-400">
                          <Icon className="h-5 w-5" aria-hidden="true" />
                        </div>
                        <Badge variant={mod.status === "active" ? "success" : "planned"}>
                          {mod.status === "active" ? "Available" : `Planned · P${mod.phase}`}
                        </Badge>
                      </div>
                      <h3 className="mt-4 text-sm font-semibold text-white sm:text-base">
                        {mod.label}
                      </h3>
                      <p className="mt-1.5 text-xs leading-relaxed text-slate-400 sm:text-sm">
                        {mod.shortDescription}
                      </p>
                    </div>
                    <span className="mt-4 inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 transition-transform group-hover:translate-x-0.5">
                      {mod.status === "active" ? "Open section" : "View plan"}
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </span>
                  </Card>
                </Link>
              );
            })}
          </div>
        </section>

        {/* Honest disclaimer banner */}
        <Card className="border-slate-700/50 bg-navy-900/60">
          <div className="flex items-start gap-3">
            <Info className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
            <div className="text-xs leading-relaxed text-slate-300 sm:text-sm">
              <p className="font-semibold text-white">No fake metrics or mock scans</p>
              <p className="mt-1 text-slate-400">
                Scan history, risk counts, and threat intelligence feeds will appear here once their
                respective backend phases are built and verified. If you suspect active cyber fraud
                right now, visit{" "}
                <Link to="/settings" className="font-medium text-sky-400 hover:underline">
                  Settings &amp; Safety
                </Link>{" "}
                for official India reporting helplines (1930, cybercrime.gov.in, Sanchar Saathi).
              </p>
            </div>
          </div>
        </Card>
      </div>
    </AppShell>
  );
}
