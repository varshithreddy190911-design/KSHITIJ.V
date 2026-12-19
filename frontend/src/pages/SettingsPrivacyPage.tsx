import { ExternalLink, Lock, PhoneCall, ShieldCheck, UserCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { Badge } from "../components/ui/Badge";
import { Card } from "../components/ui/Card";
import { INDIA_CYBER_RESOURCES } from "../config/navigation";
import { useAuth } from "../context/AuthContext";

const PRIVACY_PRINCIPLES = [
  "API keys (Gemini, VirusTotal, Safe Browsing) live strictly on the backend and are never exposed to the browser.",
  "Phase 2 scanning begins stateless — submitted messages are not permanently stored without user opt-in.",
  "Users will be asked for explicit consent before transmitting sensitive content to third-party AI services.",
  "Scanned messages are always treated as untrusted data to protect against prompt injection attacks.",
  "No PhishGuard analysis can guarantee that a message is safe — always verify independently via official channels.",
];

export function SettingsPrivacyPage() {
  const { user } = useAuth();
  return (
    <AppShell
      title="Settings & Safety"
      subtitle="Privacy principles, official India cybercrime resources, and account roadmap."
    >
      <div className="space-y-6">
        <Card>
          <div className="flex items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-base font-semibold text-white">
              <Lock className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              Security &amp; Privacy Commitments
            </h2>
            <Badge variant="success">Active Principles</Badge>
          </div>
          <ul className="mt-4 space-y-3 text-sm text-slate-300">
            {PRIVACY_PRINCIPLES.map((principle) => (
              <li key={principle} className="flex items-start gap-2.5">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                <span>{principle}</span>
              </li>
            ))}
          </ul>
        </Card>

        <Card>
          <div className="flex items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-base font-semibold text-white">
              <PhoneCall className="h-5 w-5 text-rose-400" aria-hidden="true" />
              India Cybercrime Reporting Resources
            </h2>
            <Badge variant="danger">Emergency Help</Badge>
          </div>
          <div className="mt-4 grid gap-4 md:grid-cols-3">
            {INDIA_CYBER_RESOURCES.map((resource) => (
              <div
                key={resource.name}
                className="flex flex-col justify-between rounded-lg border border-slate-800 bg-navy-950 p-4"
              >
                <div>
                  <h3 className="text-sm font-semibold text-white">{resource.name}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    {resource.detail}
                  </p>
                </div>
                <a
                  href={resource.href}
                  target={resource.href.startsWith("http") ? "_blank" : undefined}
                  rel={resource.href.startsWith("http") ? "noopener noreferrer" : undefined}
                  className="mt-4 inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-teal-400 hover:text-teal-300"
                >
                  {resource.label}
                  {resource.href.startsWith("http") && (
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </a>
              </div>
            ))}
          </div>
        </Card>

        <Card className="border-slate-800 border-l-2 border-l-teal-400">
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-teal-500/30 bg-teal-500/10 text-teal-300">
                <UserCheck className="h-5 w-5" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white sm:text-base">
                  Accounts, Authentication &amp; Preferences
                </h2>
                <p className="mt-1 text-xs text-slate-400 sm:text-sm">
                  {user
                    ? `Signed in as ${user.email}. Private opt-in Scan History (protected by Row Level Security) is active. User profiles and language preferences (English, Hindi, Telugu) remain planned.`
                    : "Supabase email/password authentication and opt-in Scan History (RLS-protected) are enabled. Sign in or create a verified account to access your protected dashboard and history."}
                </p>
                <div className="mt-3 flex flex-wrap gap-3 text-xs font-semibold">
                  {user ? (
                    <Link to="/history" className="text-teal-400 hover:text-teal-300">
                      Open Scan History
                    </Link>
                  ) : (
                    <>
                      <Link to="/login" className="text-teal-400 hover:text-teal-300">
                        Sign In
                      </Link>
                      <Link to="/signup" className="text-slate-300 hover:text-white">
                        Create Account
                      </Link>
                    </>
                  )}
                </div>
              </div>
            </div>
            <Badge variant={user ? "success" : "info"}>
              {user ? "Signed In" : "Auth Active"}
            </Badge>
          </div>
        </Card>
      </div>
    </AppShell>
  );
}
