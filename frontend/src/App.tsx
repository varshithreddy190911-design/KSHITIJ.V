import {
  BookOpen,
  Image,
  ShieldAlert,
} from "lucide-react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./components/auth/ProtectedRoute";
import { PlannedFeatureView } from "./components/features/PlannedFeatureView";
import { AuthProvider } from "./context/AuthContext";
import { AuthCallbackPage } from "./pages/AuthCallbackPage";
import { AuthPage } from "./pages/AuthPage";
import { DashboardPage } from "./pages/DashboardPage";
import { LandingPage } from "./pages/LandingPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { ScanHistoryDetailPage } from "./pages/ScanHistoryDetailPage";
import { ScanHistoryPage } from "./pages/ScanHistoryPage";
import { ScannerPage } from "./pages/ScannerPage";
import { SettingsPrivacyPage } from "./pages/SettingsPrivacyPage";
import { UrlCheckerPage } from "./pages/UrlCheckerPage";

export function AppRoutes() {
  return (
    <AuthProvider>
      <Routes>
        {/* Public routes — scanner, URL checker & safety helplines remain open to everyone */}
        <Route path="/" element={<LandingPage />} />
        <Route path="/scanner" element={<ScannerPage />} />
        <Route path="/url-checker" element={<UrlCheckerPage />} />
        <Route path="/settings" element={<SettingsPrivacyPage />} />
        <Route path="/login" element={<AuthPage mode="login" />} />
        <Route path="/signup" element={<AuthPage mode="signup" />} />
        <Route path="/auth/callback" element={<AuthCallbackPage />} />

        {/* Protected workspace routes */}
        <Route
          path="/dashboard"
          element={
            <ProtectedRoute>
              <DashboardPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/history"
          element={
            <ProtectedRoute>
              <ScanHistoryPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/history/:id"
          element={
            <ProtectedRoute>
              <ScanHistoryDetailPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/screenshot"
          element={
            <ProtectedRoute>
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
            </ProtectedRoute>
          }
        />
        <Route
          path="/crowdshield"
          element={
            <ProtectedRoute>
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
            </ProtectedRoute>
          }
        />
        <Route
          path="/academy"
          element={
            <ProtectedRoute>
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
            </ProtectedRoute>
          }
        />

        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </AuthProvider>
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
