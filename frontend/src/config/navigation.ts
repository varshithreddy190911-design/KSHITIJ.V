import type { LucideIcon } from "lucide-react";
import {
  BookOpen,
  History,
  Image,
  LayoutDashboard,
  Link2,
  MessageSquareWarning,
  Settings,
  ShieldAlert,
} from "lucide-react";

export interface NavItem {
  label: string;
  to: string;
  icon: LucideIcon;
  phase: number;
  status: "active" | "planned";
  shortDescription: string;
}

/**
 * Single source of truth for dashboard navigation.
 * Planned items remain navigable so users see transparent roadmap status
 * without pretending unfinished capabilities already work.
 */
export const APP_NAV_ITEMS: NavItem[] = [
  {
    label: "Dashboard",
    to: "/dashboard",
    icon: LayoutDashboard,
    phase: 1,
    status: "active",
    shortDescription: "Platform overview, live API status, and roadmap progress.",
  },
  {
    label: "Universal Scanner",
    to: "/scanner",
    icon: MessageSquareWarning,
    phase: 2,
    status: "active",
    shortDescription: "Analyze suspicious SMS, WhatsApp, email, job offers, and payment alerts (Mock Mode).",
  },
  {
    label: "Scan History",
    to: "/history",
    icon: History,
    phase: 3,
    status: "active",
    shortDescription: "View or delete scans you explicitly consented to save privately.",
  },
  {
    label: "URL Checker",
    to: "/url-checker",
    icon: Link2,
    phase: 4,
    status: "active",
    shortDescription: "Zero-fetch URL structure inspection (optional threat intel disabled by default).",
  },
  {
    label: "Screenshot Scanner",
    to: "/screenshot",
    icon: Image,
    phase: 5,
    status: "active",
    shortDescription: "Upload screenshots for local backend OCR and scam analysis (images are never stored).",
  },
  {
    label: "CrowdShield",
    to: "/crowdshield",
    icon: ShieldAlert,
    phase: 6,
    status: "active",
    shortDescription: "Privacy-preserving community scam patterns and impact stats (2+ distinct users).",
  },
  {
    label: "Scam Academy",
    to: "/academy",
    icon: BookOpen,
    phase: 7,
    status: "planned",
    shortDescription: "Interactive scam awareness lessons in English, Hindi, and Telugu.",
  },
  {
    label: "Settings & Safety",
    to: "/settings",
    icon: Settings,
    phase: 1,
    status: "active",
    shortDescription: "Privacy principles, India cybercrime helplines, and account roadmap.",
  },
];

export const INDIA_CYBER_RESOURCES = [
  {
    name: "National Cyber Crime Reporting Portal",
    detail: "File official complaints for online financial or digital fraud.",
    href: "https://cybercrime.gov.in/",
    label: "cybercrime.gov.in",
  },
  {
    name: "Cybercrime Helpline (1930)",
    detail: "Immediate toll-free helpline for reporting financial cyber fraud in India.",
    href: "tel:1930",
    label: "Dial 1930",
  },
  {
    name: "Sanchar Saathi",
    detail: "Report suspected fraudulent calls, SMS, and manage mobile connections.",
    href: "https://sancharsaathi.gov.in/",
    label: "sancharsaathi.gov.in",
  },
] as const;
