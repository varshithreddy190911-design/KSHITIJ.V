import type {
  AnalysisMode,
  ConfidenceLevel,
  DetectedTactic,
  EvidenceItem,
  MessageType,
  RiskLevel,
} from "./api";

export interface ScanHistoryRecord {
  id: string;
  user_id: string;
  scan_input: string;
  message_type: MessageType;
  language: string;
  risk_score: number;
  risk_level: RiskLevel;
  risk_label: string;
  summary: string;
  detected_indicators: string[];
  scam_dna_results: DetectedTactic[];
  evidence: EvidenceItem[];
  missing_verification: string[];
  recommended_actions: string[];
  limitations: string[];
  confidence: ConfidenceLevel;
  prompt_injection_detected: boolean;
  analysis_mode: AnalysisMode;
  provider: string;
  created_at: string;
}
