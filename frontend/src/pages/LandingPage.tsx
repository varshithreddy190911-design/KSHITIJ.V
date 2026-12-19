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
  Users,
} from "lucide-react";
import { Link } from "react-router-dom";
import { BrandLogo } from "../components/layout/BrandLogo";
import { Navbar } from "../components/layout/Navbar";
import { Badge } from "../components/ui/Badge";
import { Card } from "../components/ui/Card";
import { RiskBadge } from "../components/ui/RiskBadge";
import { RiskGauge } from "../components/ui/RiskGauge";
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
    badge: "10 Tactics · P2",
    status: "active" as const,
    to: "/scanner#scam-dna",
    cta: "Explore in Scanner",
    description:
      "Identify psychological manipulation tactics — urgency, fear, authority impersonation, greed, and secrecy — tied to exact trigger phrases.",
  },
  {
    icon: Link2,
    title: "URL Intelligence",
    badge: "Zero-Fetch · P4",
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
  { phase: "P1", title: "Foundation & Security Shell", status: "Completed" },
  { phase: "P2", title: "Core Scanner & Scam DNA (Mock)", status: "Completed" },
  { phase: "P3", title: "Accounts, Auth & History (RLS)", status: "Completed" },
  { phase: "P4", title: "URL Intelligence (Zero-Fetch)", status: "Completed" },
  { phase: "P5", title: "Screenshot Scanner (Local OCR)", status: "Completed" },
  { phase: "P6", title: "CrowdShield Community", status: "Active" },
  { phase: "P7", title: "Multilingual & Scam Academy", status: "Planned" },
  { phase: "P8", title: "Family Guardian & Alerts", status: "Planned" },
  { phase: "P9", title: "Testing, Audit & Deployment", status: "Planned" },
];

export function LandingPage() {
  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      <Navbar />

      <main>
        {/* Hero */}
        <section className="pg-grid-bg relative border-b border-slate-800/80">
          <div className="mx-auto grid max-w-7xl gap-10 px-4 py-14 sm:px-6 sm:py-20 lg:grid-cols-12 lg:items-center lg:px-8">
            <div className="lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded-md border border-teal-500/35 bg-teal-500/10 px-2.5 py-1 font-mono text-[11px] font-medium uppercase tracking-wider text-teal-300">
                <span className="h-1.5 w-1.5 rounded-full bg-teal-400" aria-hidden="true" />
                Digital Scam Defense Console · India &amp; Global
              </div>

              <h1 className="mt-5 text-4xl font-extrabold tracking-tight text-white sm:text-5xl lg:text-6xl">
                Don&apos;t Trust.{" "}
                <span className="text-teal-400">Verify.</span>
              </h1>

              <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
                Inspect suspicious SMS, WhatsApp chats, emails, job offers, KYC alerts, links, and
                screenshots — explaining <span className="font-semibold text-white">what</span>{" "}
                triggered suspicion, <span className="font-semibold text-white">which</span>{" "}
                manipulation tactic is used, and{" "}
                <span className="font-semibold text-white">what to verify next</span>.
              </p>

              <div className="mt-8 flex flex-col gap-3 sm:flex-row sm:items-center">
                <Link
                  to="/scanner"
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-teal-400/60 bg-teal-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-teal-400"
                >
                  Open Scam Scanner
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
                <Link
                  to="/dashboard"
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-slate-700 bg-navy-900 px-5 py-2.5 text-sm font-semibold text-slate-200 transition-colors hover:border-teal-500/50 hover:text-white"
                >
                  Open Security Workspace
                </Link>
              </div>

              <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 border-t border-slate-800/80 pt-5 font-mono text-xs text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                  Backend-only keys
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Eye className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                  Explainable evidence
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Users className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                  Privacy-first CrowdShield
                </span>
              </div>
            </div>

            {/* Static Scam DNA telemetry preview — clearly labeled */}
            <div className="lg:col-span-5">
              <Card
                id="scam-dna"
                className="border-slate-700/90 border-t-2 border-t-rose-500 bg-navy-900"
              >
                <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
                  <span className="font-mono text-[11px] font-semibold uppercase tracking-widest text-teal-300">
                    Scam DNA Preview
                  </span>
                  <Badge variant="warning">Mock Mode Available</Badge>
                </div>

                <div className="mt-4 rounded-lg border border-slate-800 bg-navy-950 p-3.5 font-mono text-xs leading-relaxed text-slate-300">
                  &ldquo;URGENT: Your bank KYC will expire today.{" "}
                  <span className="rounded bg-rose-500/20 px-1 text-rose-200 underline decoration-rose-400/70">
                    Account will be blocked immediately
                  </span>{" "}
                  unless you verify via this link.&rdquo;
                </div>

                <div className="mt-4 flex items-center justify-between gap-4 rounded-lg border border-slate-800 bg-navy-950 px-4 py-3">
                  <RiskGauge score={85} level="HIGH" ariaLabel="Sample risk score 85 out of 100" />
                  <div className="flex flex-col items-end gap-2">
                    <RiskBadge level="HIGH" />
                    <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      Not a probability
                    </span>
                  </div>
                </div>

                <div className="mt-3 rounded-lg border border-slate-800 border-l-2 border-l-rose-500 bg-navy-950 p-3">
                  <div className="flex items-start gap-2.5">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
                    <div className="text-xs">
                      <p className="font-semibold text-white">Urgency &amp; Fear</p>
                      <p className="mt-0.5 text-slate-400">
                        Pressures immediate action before verifying through official bank channels.
                      </p>
                    </div>
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-slate-800 pt-3">
                  <p className="text-[11px] text-slate-500">
                    Static sample. Try live Mock Mode in the scanner.
                  </p>
                  <Link
                    to="/scanner#scam-dna"
                    className="inline-flex shrink-0 items-center gap-1 font-mono text-xs font-semibold text-teal-400 hover:text-teal-300"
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
              Built to surface concrete evidence, psychological manipulation tactics, and safe next
              steps — transparently engineered phase by phase.
            </p>
          </div>

          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              if (cap.status === "active" && cap.to) {
                return (
                  <Link
                    key={cap.title}
                    to={cap.to}
                    className="group block rounded-xl focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-400"
                  >
                    <Card hoverable className="flex h-full flex-col border-slate-800">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-700 bg-navy-950 text-teal-400">
                          <Icon className="h-[18px] w-[18px]" aria-hidden="true" />
                        </div>
                        <Badge variant="info">{cap.badge}</Badge>
                      </div>
                      <h3 className="mt-4 text-base font-semibold text-white group-hover:text-teal-200">
                        {cap.title}
                      </h3>
                      <p className="mt-2 flex-1 text-sm leading-relaxed text-slate-400">
                        {cap.description}
                      </p>
                      <span className="mt-4 inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-teal-400 transition-transform group-hover:translate-x-0.5">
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
                  className="flex h-full cursor-default flex-col border-slate-800/70 bg-navy-900/50 opacity-80"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-navy-950 text-slate-500">
                      <Icon className="h-[18px] w-[18px]" aria-hidden="true" />
                    </div>
                    <Badge variant="planned">{cap.badge}</Badge>
                  </div>
                  <h3 className="mt-4 text-base font-semibold text-slate-300">{cap.title}</h3>
                  <p className="mt-2 flex-1 text-sm leading-relaxed text-slate-500">
                    {cap.description}
                  </p>
                  <span className="mt-4 font-mono text-xs text-slate-500">
                    Planned — not yet implemented
                  </span>
                </Card>
              );
            })}
          </div>
        </section>

        {/* Roadmap */}
        <section id="roadmap" className="border-y border-slate-800/80 bg-navy-900/40">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
            <div className="max-w-2xl">
              <Badge variant="neutral">Development Progress</Badge>
              <h2 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
                Built step by step, honestly labeled
              </h2>
              <p className="mt-2 text-sm text-slate-400 sm:text-base">
                Every active phase runs tested code without fabricated data or fake integrations.
              </p>
            </div>

            <div className="mt-8 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {ROADMAP.map((step) => {
                const isCompleted = step.status === "Completed";
                const isActive = step.status === "Active";
                const rowClass = isCompleted
                  ? "border-slate-800 border-l-2 border-l-emerald-500 bg-navy-900"
                  : isActive
                    ? "border-teal-500/35 border-l-2 border-l-teal-400 bg-navy-900"
                    : "border-slate-800/70 bg-navy-950/60";
                const badgeVariant = isCompleted ? "success" : isActive ? "info" : "neutral";
                return (
                  <div
                    key={step.phase}
                    className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 ${rowClass}`}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className="font-mono text-xs font-semibold text-slate-500">
                        {step.phase}
                      </span>
                      <p className="truncate text-sm font-medium text-white">{step.title}</p>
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
              Do not share OTPs, PINs, or passwords. Report suspected cyber fraud through official
              government channels immediately.
            </p>
          </div>

          <div className="mt-8 grid gap-4 md:grid-cols-3">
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
                  className="mt-5 inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-teal-400 hover:text-teal-300"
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

      <footer className="border-t border-slate-800/80 bg-navy-950">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-4 px-4 py-8 sm:flex-row sm:items-center sm:px-6 lg:px-8">
          <BrandLogo showTagline />
          <p className="font-mono text-[11px] text-slate-500">
            PhishGuard v0.6.0 · Phase 6 (Mock Mode, Local OCR &amp; CrowdShield). Never guarantees
            a message is safe — verify through official channels.
          </p>
        </div>
      </footer>
    </div>
  );
}
