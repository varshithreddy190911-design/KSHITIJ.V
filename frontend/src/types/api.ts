export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "INCONCLUSIVE";
export type SeverityLevel = "LOW" | "MEDIUM" | "HIGH";
export type ConfidenceLevel = "LOW" | "MEDIUM" | "HIGH";
export type AnalysisMode = "mock" | "ai";

export type MessageType =
  | "auto"
  | "sms"
  | "whatsapp"
  | "email"
  | "job_offer"
  | "payment_request"
  | "bank_kyc"
  | "other";

export type SubsystemStatus =
  | "ok"
  | "mock_mode"
  | "planned_phase_2"
  | "planned_phase_3"
  | "planned_phase_4"
  | "planned_phase_5"
  | "not_configured"
  | "ready";

export interface HealthResponse {
  status: "ok";
  service: string;
  tagline: string;
  version: string;
  phase: string;
  environment: "development" | "staging" | "production";
  timestamp: string;
  checks: {
    api: "ok";
    ai_scanner: SubsystemStatus;
    database: SubsystemStatus;
    url_intelligence: SubsystemStatus;
    screenshot_ocr: SubsystemStatus;
  };
}

export interface FeatureStatus {
  id: string;
  name: string;
  phase: number;
  status: "implemented" | "mock_mode" | "planned";
  summary: string;
}

export interface ApiInfoResponse {
  service: string;
  tagline: string;
  version: string;
  current_phase: string;
  features: FeatureStatus[];
}

export interface ScanRequest {
  message: string;
  language?: string;
  message_type?: MessageType;
  consent: boolean;
}

export interface DetectedTactic {
  name: string;
  severity: SeverityLevel;
  explanation: string;
  evidence: string[];
}

export interface EvidenceItem {
  text: string;
  reason: string;
  category: string;
  start_index?: number | null;
  end_index?: number | null;
}

export interface ScanResponse {
  analysis_mode: AnalysisMode;
  provider: string;
  risk_score: number;
  risk_level: RiskLevel;
  risk_label: string;
  summary: string;
  detected_tactics: DetectedTactic[];
  evidence: EvidenceItem[];
  suspicious_indicators: string[];
  missing_verification: string[];
  recommended_actions: string[];
  confidence: ConfidenceLevel;
  limitations: string[];
  prompt_injection_detected: boolean;
  disclaimer: string;
}
