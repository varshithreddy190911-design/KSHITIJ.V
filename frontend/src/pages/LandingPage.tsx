import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  ExternalLink,
  Eye,
  Fingerprint,
  Image,
  Link2,
  Lock,
  MessageSquareWarning,
  PhoneCall,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";
import { Link } from "react-router-dom";
import { BrandLogo } from "../components/layout/BrandLogo";
import { Navbar } from "../components/layout/Navbar";
import { Badge } from "../components/ui/Badge";
import { Card } from "../components/ui/Card";
import { RiskBadge } from "../components/ui/RiskBadge";
import { INDIA_CYBER_RESOURCES } from "../config/navigation";

const CAPABILITIES = [
  {
    icon: MessageSquareWarning,
    title: "Universal Scam Scanner",
    badge: "Mock Mode · P2",
    status: "active" as const,
    to: "/scanner",
    cta: "Open Scanner",
    description:
      "Paste SMS, WhatsApp messages, emails, job offers, or UPI payment alerts for structured risk analysis and plain-language explanations.",
  },
  {
    icon: Fingerprint,
    title: "Scam DNA Analysis",
    badge: "Mock Mode · P2",
    status: "active" as const,
    to: "/scanner#scam-dna",
    cta: "Explore in Scanner",
    description:
      "Identify psychological manipulation tactics — urgency, fear, authority impersonation, greed, and secrecy — tied to exact trigger phrases.",
  },
  {
    icon: Link2,
    title: "URL Intelligence",
    badge: "Heuristic · P4",
    status: "active" as const,
    to: "/url-checker",
    cta: "Inspect a URL",
    description:
      "Inspect suspicious links using zero-fetch structural checks and optional backend-only threat intelligence APIs (disabled by default).",
  },
  {
    icon: Image,
    title: "Screenshot Scanner",
    badge: "Local OCR · P5",
    status: "active" as const,
    to: "/screenshot",
    cta: "Scan a Screenshot",
    description:
      "Upload suspicious message screenshots for validated in-memory backend OCR extraction and offline scam analysis.",
  },
  {
    icon: ShieldAlert,
    title: "CrowdShield",
    badge: "Community · P6",
    status: "active" as const,
    to: "/crowdshield",
    cta: "Explore CrowdShield",
    description:
      "Anonymized community scam patterns with a 2-distinct-user privacy threshold and opt-in impact feedback.",
  },
  {
    icon: BookOpen,
    title: "Scam Academy & Multilingual",
    badge: "Planned · Phase 7",
    status: "planned" as const,
    description:
      "Learn how phishing, fake jobs, OTP theft, and UPI scams work in English, Hindi, and Telugu.",
  },
];

const ROADMAP = [
  { phase: "Phase 1", title: "Foundation & Security Shell", status: "Completed" },
  { phase: "Phase 2", title: "Core Scanner & Scam DNA (Mock)", status: "Completed" },
  { phase: "Phase 3", title: "Accounts, Auth & History (RLS)", status: "Completed" },
  { phase: "Phase 4", title: "URL Intelligence (Zero-Fetch)", status: "Completed" },
  { phase: "Phase 5", title: "Screenshot Scanner (Local OCR)", status: "Completed" },
  { phase: "Phase 6", title: "CrowdShield Community", status: "Active" },
  { phase: "Phase 7", title: "Multilingual & Scam Academy", status: "Planned" },
  { phase: "Phase 8", title: "Family Guardian & Alerts", status: "Planned" },
  { phase: "Phase 9", title: "Testing, Audit & Deployment", status: "Planned" },
];

export function LandingPage() {
  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      <Navbar />

      <main>
        {/* Hero */}
        <section className="pg-grid-bg relative overflow-hidden border-b border-blue-500/10">
          <div className="mx-auto grid max-w-7xl gap-12 px-4 py-16 sm:px-6 sm:py-24 lg:grid-cols-12 lg:items-center lg:px-8">
            <div className="lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-sky-400/25 bg-sky-500/10 px-3.5 py-1 text-xs font-semibold text-sky-300">
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                Cybersecurity Platform · Built for India &amp; Beyond
              </div>

              <h1 className="mt-6 text-4xl font-extrabold tracking-tight text-white sm:text-5xl lg:text-6xl">
                Don&apos;t Trust.{" "}
                <span className="bg-gradient-to-r from-sky-400 via-blue-400 to-blue-600 bg-clip-text text-transparent">
                  Verify.
                </span>
              </h1>

              <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
                PhishGuard helps you inspect suspicious SMS, WhatsApp messages, emails, job
                offers, KYC alerts, and payment requests — explaining{" "}
                <span className="font-semibold text-white">what</span> looks suspicious,{" "}
                <span className="font-semibold text-white">why</span> it matters, and{" "}
                <span className="font-semibold text-white">what to verify next</span>.
              </p>

              <div className="mt-8 flex flex-col gap-3 sm:flex-row sm:items-center">
                <Link
                  to="/scanner"
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-blue-900/40 transition-all hover:from-blue-500 hover:to-sky-400 sm:text-base"
                >
                  Open Scam Scanner
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
                <Link
                  to="/dashboard"
                  className="inline-flex items-center justify-center gap-2 rounded-xl border border-blue-400/25 bg-navy-900/80 px-6 py-3 text-sm font-semibold text-slate-200 transition-colors hover:border-blue-400/50 hover:bg-navy-850 sm:text-base"
                >
                  Open Security Workspace
                </Link>
              </div>

              <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-xs text-slate-400 sm:text-sm">
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="h-4 w-4 text-sky-400" aria-hidden="true" />
                  Backend-only API keys
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Eye className="h-4 w-4 text-sky-400" aria-hidden="true" />
                  Transparent risk explanations
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Users className="h-4 w-4 text-sky-400" aria-hidden="true" />
                  Accessible for families &amp; seniors
                </span>
              </div>
            </div>

            {/* Concept preview card — explicitly labeled as illustration */}
            <div className="lg:col-span-5">
              <Card
                id="scam-dna"
                className="relative border-blue-400/30 bg-navy-900/95 shadow-2xl shadow-blue-950/60"
              >
                <div className="flex items-center justify-between gap-2 border-b border-blue-500/15 pb-3.5">
                  <span className="text-xs font-semibold uppercase tracking-wider text-sky-300">
                    Scam DNA Preview
                  </span>
                  <Badge variant="warning">Mock Mode Available</Badge>
                </div>

                <div className="mt-4 rounded-xl border border-slate-700/60 bg-navy-950/90 p-3.5 font-mono text-xs leading-relaxed text-slate-300">
                  &ldquo;URGENT: Your bank KYC will expire today.{" "}
                  <span className="rounded bg-rose-500/20 px-1 text-rose-200 underline decoration-rose-400/70">
                    Account will be blocked immediately
                  </span>{" "}
                  unless you verify via this link.&rdquo;
                </div>

                <div className="mt-4 flex items-center justify-between">
                  <div>
                    <p className="text-[11px] uppercase tracking-wider text-slate-400">
                      Sample Risk Classification
                    </p>
                    <p className="mt-0.5 text-2xl font-bold text-white">
                      85 <span className="text-sm font-normal text-slate-400">/ 100</span>
                    </p>
                  </div>
                  <RiskBadge level="HIGH" />
                </div>

                <div className="mt-4 space-y-2">
                  <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/20 bg-rose-500/5 p-3">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
                    <div className="text-xs">
                      <p className="font-semibold text-rose-200">Urgency &amp; Fear</p>
                      <p className="mt-0.5 text-slate-300">
                        Pressures the recipient to act fast before verifying through official bank
                        channels.
                      </p>
                    </div>
                  </div>
                </div>

                <div className="mt-4 flex flex-col justify-between gap-2 border-t border-blue-500/15 pt-3 sm:flex-row sm:items-center">
                  <p className="text-[11px] leading-relaxed text-slate-400">
                    Static example. Rule-based Mock Mode is live; Gemini AI is not connected yet.
                  </p>
                  <Link
                    to="/scanner#scam-dna"
                    className="inline-flex shrink-0 items-center gap-1 text-xs font-semibold text-sky-400 hover:text-sky-300"
                  >
                    Try it
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                </div>
              </Card>
            </div>
          </div>
        </section>

        {/* Capabilities */}
        <section id="capabilities" className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
          <div className="max-w-2xl">
            <Badge variant="info">Platform Architecture</Badge>
            <h2 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
              More than a &ldquo;Scam or Safe&rdquo; label
            </h2>
            <p className="mt-2 text-sm text-slate-400 sm:text-base">
              Designed to deliver clear evidence, psychological tactic breakdowns, and actionable
              safety guidance — built phase by phase with security first.
            </p>
          </div>

          <div className="mt-10 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              if (cap.status === "active" && cap.to) {
                return (
                  <Link
                    key={cap.title}
                    to={cap.to}
                    className="group block rounded-2xl focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400"
                  >
                    <Card hoverable className="flex h-full flex-col border-blue-400/25">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-blue-500/30 bg-blue-500/15 text-sky-300">
                          <Icon className="h-5 w-5" aria-hidden="true" />
                        </div>
                        <Badge variant="warning">{cap.badge}</Badge>
                      </div>
                      <h3 className="mt-4 text-base font-semibold text-white group-hover:text-sky-200">
                        {cap.title}
                      </h3>
                      <p className="mt-2 flex-1 text-sm leading-relaxed text-slate-300">
                        {cap.description}
                      </p>
                      <span className="mt-4 inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 transition-transform group-hover:translate-x-0.5">
                        {cap.cta}
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </span>
                    </Card>
                  </Link>
                );
              }

              return (
                <Card
                  key={cap.title}
                  aria-disabled="true"
                  className="flex h-full cursor-default flex-col border-slate-700/50 bg-navy-900/50 opacity-85"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-slate-700 bg-navy-950/70 text-slate-400">
                      <Icon className="h-5 w-5" aria-hidden="true" />
                    </div>
                    <Badge variant="planned">{cap.badge}</Badge>
                  </div>
                  <h3 className="mt-4 text-base font-semibold text-slate-200">{cap.title}</h3>
                  <p className="mt-2 flex-1 text-sm leading-relaxed text-slate-400">
                    {cap.description}
                  </p>
                  <span className="mt-4 text-xs font-medium text-slate-500">
                    Planned — not yet implemented
                  </span>
                </Card>
              );
            })}
          </div>
        </section>

        {/* Roadmap */}
        <section id="roadmap" className="border-y border-blue-500/10 bg-navy-900/40">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
            <div className="max-w-2xl">
              <Badge variant="planned">Development Progress</Badge>
              <h2 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
                Built step by step, honestly labeled
              </h2>
              <p className="mt-2 text-sm text-slate-400 sm:text-base">
                Each phase ships tested code and real functionality before moving forward.
              </p>
            </div>

            <div className="mt-8 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {ROADMAP.map((step) => {
                const isCompleted = step.status === "Completed";
                const isActive = step.status === "Active";
                const rowClass = isCompleted
                  ? "border-emerald-500/35 bg-emerald-500/10"
                  : isActive
                    ? "border-amber-500/35 bg-amber-500/10"
                    : "border-blue-500/15 bg-navy-900/70";
                const badgeVariant = isCompleted ? "success" : isActive ? "warning" : "neutral";
                return (
                  <div
                    key={step.phase}
                    className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-3.5 ${rowClass}`}
                  >
                    <div>
                      <p className="font-mono text-xs text-slate-400">{step.phase}</p>
                      <p className="text-sm font-semibold text-white">{step.title}</p>
                    </div>
                    <Badge variant={badgeVariant}>{step.status}</Badge>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* India Safety Resources */}
        <section id="india-safety" className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
          <div className="max-w-2xl">
            <Badge variant="danger">
              <PhoneCall className="h-3 w-3" aria-hidden="true" />
              Official India Helplines
            </Badge>
            <h2 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
              Suspect active fraud right now?
            </h2>
            <p className="mt-2 text-sm text-slate-400 sm:text-base">
              Do not share OTPs, PINs, or passwords. Use official government reporting channels
              immediately.
            </p>
          </div>

          <div className="mt-8 grid gap-5 md:grid-cols-3">
            {INDIA_CYBER_RESOURCES.map((resource) => (
              <Card key={resource.name} hoverable className="flex flex-col justify-between">
                <div>
                  <h3 className="text-base font-semibold text-white">{resource.name}</h3>
                  <p className="mt-2 text-sm text-slate-400">{resource.detail}</p>
                </div>
                <a
                  href={resource.href}
                  target={resource.href.startsWith("http") ? "_blank" : undefined}
                  rel={resource.href.startsWith("http") ? "noopener noreferrer" : undefined}
                  className="mt-5 inline-flex items-center gap-1.5 text-sm font-semibold text-sky-400 hover:text-sky-300"
                >
                  {resource.label}
                  {resource.href.startsWith("http") && (
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </a>
              </Card>
            ))}
          </div>
        </section>
      </main>

      <footer className="border-t border-blue-500/15 bg-navy-950/90">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-4 px-4 py-8 sm:flex-row sm:items-center sm:px-6 lg:px-8">
          <BrandLogo showTagline />
          <p className="text-xs text-slate-500">
            PhishGuard v0.6.0 · Phase 6 (Mock Mode, Local OCR &amp; CrowdShield). Does not
            guarantee any message is safe — always verify through official channels.
          </p>
        </div>
      </footer>
    </div>
  );
}
