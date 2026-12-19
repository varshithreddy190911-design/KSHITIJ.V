import {
  BookOpen,
  Image,
  Link2,
  ShieldAlert,
} from "lucide-react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { PlannedFeatureView } from "./components/features/PlannedFeatureView";
import { DashboardPage } from "./pages/DashboardPage";
import { LandingPage } from "./pages/LandingPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { ScannerPage } from "./pages/ScannerPage";
import { SettingsPrivacyPage } from "./pages/SettingsPrivacyPage";

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/dashboard" element={<DashboardPage />} />
      <Route path="/scanner" element={<ScannerPage />} />
      <Route
        path="/url-checker"
        element={
          <PlannedFeatureView
            title="URL Intelligence Checker"
            subtitle="Inspect suspicious links safely before clicking."
            phase={4}
            icon={Link2}
            description="Analyze URL structure, suspicious subdomains, lookalike domains, and external threat intelligence feeds without blindly visiting untrusted websites."
            plannedCapabilities={[
              "URL structure inspection (homoglyphs, IP-based hosts, excessive redirects)",
              "Google Safe Browsing and VirusTotal reputation checks via backend",
              "Domain age and registration signals where technically and legally available",
              "Plain-language guidance explaining what to verify manually",
            ]}
            securityNotes={[
              "Strict SSRF protection — never auto-fetch untrusted URLs from the backend",
              "API keys for threat intelligence providers stored strictly server-side",
              "Validated URL parsing with strict scheme allowlist (http/https only)",
            ]}
          />
        }
      />
      <Route
        path="/screenshot"
        element={
          <PlannedFeatureView
            title="Screenshot Scanner (OCR)"
            subtitle="Extract text from suspicious screenshots for scam analysis."
            phase={5}
            icon={Image}
            description="Upload screenshots of WhatsApp chats, SMS alerts, QR payment scams, or fake job letters. OCR extracts the text and feeds it into the PhishGuard analysis pipeline."
            plannedCapabilities={[
              "Secure drag-and-drop image upload for mobile and desktop users",
              "Tesseract or equivalent OCR text extraction with editable preview",
              "Suspicious phrase highlighting and Scam DNA analysis on extracted text",
            ]}
            securityNotes={[
              "Strict file type, magic-byte, and file size validation",
              "Temporary in-memory or ephemeral processing — no permanent image retention",
              "Safe error handling for corrupted or unsupported files",
            ]}
          />
        }
      />
      <Route
        path="/crowdshield"
        element={
          <PlannedFeatureView
            title="CrowdShield Community Intelligence"
            subtitle="Shared, privacy-safe scam reporting to protect others."
            phase={6}
            icon={ShieldAlert}
            description="Allow users to report suspicious phone numbers, fraudulent links, fake job offers, and impersonation attempts with community confidence indicators."
            plannedCapabilities={[
              "Report suspicious numbers, domains, and scam templates",
              "Confidence levels based on corroborated reports and verification",
              "Searchable scam pattern alerts relevant to India and globally",
            ]}
            securityNotes={[
              "Moderation queue and abuse prevention to block false reports",
              "Strict privacy controls — never expose personal reporter information",
              "Input sanitization and rate limiting on submissions",
            ]}
          />
        }
      />
      <Route
        path="/academy"
        element={
          <PlannedFeatureView
            title="Scam Academy & Multilingual Support"
            subtitle="Learn how scams operate in English, Hindi, and Telugu."
            phase={7}
            icon={BookOpen}
            description="Simple, interactive guides designed for students, job seekers, families, senior citizens, and small businesses to recognize modern digital fraud before reacting."
            plannedCapabilities={[
              "Interactive walkthroughs for phishing, fake job offers, UPI fraud, and OTP theft",
              "Real-world inspired red-flag breakdowns with safe learning examples",
              "Multilingual interface and AI explanations in English, Hindi, and Telugu",
            ]}
            securityNotes={[
              "Educational examples use neutralized, non-clickable mock links",
              "Accessible, mobile-first typography designed for older adults",
            ]}
          />
        }
      />
      <Route path="/settings" element={<SettingsPrivacyPage />} />
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  );
}

export default App;
