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
  | "heuristic_only"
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
  status: "implemented" | "mock_mode" | "heuristic_only" | "planned";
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
  crowdshield?: CrowdShieldScanMatch | null;
}

export type UrlAnalysisMode = "heuristic_only" | "hybrid";
export type ThreatIntelStatus =
  | "disabled"
  | "unconfigured"
  | "consent_required"
  | "skipped_private_target"
  | "clean"
  | "flagged"
  | "error";

export interface UrlCheckRequest {
  url: string;
  consent: boolean;
  external_lookup_consent: boolean;
}

export interface UrlComponents {
  scheme: string;
  hostname: string;
  port: number | null;
  path: string;
  query_param_count: number;
  has_fragment: boolean;
  has_userinfo: boolean;
  is_https: boolean;
  is_ip_literal: boolean;
  is_private_or_reserved_ip: boolean;
  is_punycode: boolean;
  has_non_ascii_host: boolean;
  subdomain_depth: number;
  is_shortener: boolean;
  url_length: number;
}

export interface UrlIndicator {
  id: string;
  title: string;
  severity: SeverityLevel;
  category: string;
  evidence: string;
  explanation: string;
}

export interface ThreatIntelProviderResult {
  provider: "google_safe_browsing" | "virustotal";
  display_name: string;
  status: ThreatIntelStatus;
  summary: string;
  details: string[];
}

export interface UrlCheckResponse {
  submitted_url: string;
  defanged_url: string;
  analysis_mode: UrlAnalysisMode;
  risk_score: number;
  risk_level: RiskLevel;
  risk_label: string;
  summary: string;
  components: UrlComponents;
  indicators: UrlIndicator[];
  threat_intelligence: ThreatIntelProviderResult[];
  recommended_actions: string[];
  limitations: string[];
  disclaimer: string;
}

export interface ScreenshotMetadata {
  format: "PNG" | "JPEG" | "WEBP";
  mime_type: "image/png" | "image/jpeg" | "image/webp";
  width: number;
  height: number;
  size_bytes: number;
}

export interface OcrResult {
  extracted_text: string;
  character_count: number;
  engine: string;
  language_requested: string;
  language_used: string;
  ocr_succeeded: boolean;
  warnings: string[];
}

export type CrowdShieldMatchStatus = "matched" | "no_match" | "unavailable";
export type CrowdShieldMatchType = "new" | "exact" | "similar";
export type CrowdShieldSourceType = "text_scan" | "screenshot_ocr";

export interface ImpactMetric {
  yes_count: number | null;
  no_count: number | null;
  answered_count: number | null;
  percentage: number | null;
  suppressed: boolean;
}

export interface CrowdShieldImpactStats {
  warning_helpful: ImpactMetric;
  helped_recognize_scam: ImpactMetric;
  avoided_suspicious_action: ImpactMetric;
}

export interface CrowdShieldScanMatch {
  status: CrowdShieldMatchStatus;
  match_type?: "exact" | "similar" | null;
  similarity_score?: number | null;
  cluster_id?: string | null;
  scam_category?: string | null;
  risk_level?: RiskLevel | null;
  tactic_names: string[];
  total_reports?: number | null;
  distinct_users?: number | null;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  impact?: CrowdShieldImpactStats | null;
  note?: string | null;
}

export interface CrowdShieldContributionResult {
  cluster_id: string;
  match_type: CrowdShieldMatchType;
  report_recorded: boolean;
  is_new_distinct_user: boolean;
  source_type: CrowdShieldSourceType;
  scam_category: string;
  risk_level: RiskLevel;
  tactic_names: string[];
  total_reports: number;
  distinct_users: number;
  first_seen_at: string;
  last_seen_at: string;
  visible_publicly: boolean;
  note: string;
}

export interface CrowdShieldContributeRequest {
  message: string;
  language?: string;
  community_consent: boolean;
  source_type: "text_scan";
}

export interface CrowdShieldFeedbackRequest {
  cluster_id: string;
  warning_helpful?: boolean | null;
  helped_recognize_scam?: boolean | null;
  avoided_suspicious_action?: boolean | null;
}

export interface CrowdShieldFeedbackResponse {
  cluster_id: string;
  warning_helpful: boolean | null;
  helped_recognize_scam: boolean | null;
  avoided_suspicious_action: boolean | null;
  updated_at: string;
}

export interface CategoryStat {
  category: string;
  pattern_count: number;
  report_count: number;
}

export interface TacticStat {
  tactic: string;
  pattern_count: number;
}

export interface CrowdShieldStatsResponse {
  min_distinct_users_threshold: number;
  active_patterns: number;
  total_reports: number;
  distinct_contributors: number;
  top_categories: CategoryStat[];
  top_tactics: TacticStat[];
  impact: CrowdShieldImpactStats;
}

export interface CrowdShieldClusterSummary {
  cluster_id: string;
  scam_category: string;
  risk_level: RiskLevel;
  tactic_names: string[];
  total_reports: number;
  distinct_users: number;
  first_seen_at: string;
  last_seen_at: string;
  impact: CrowdShieldImpactStats;
}

export interface CrowdShieldClusterListResponse {
  min_distinct_users_threshold: number;
  limit: number;
  offset: number;
  items: CrowdShieldClusterSummary[];
}

export interface CrowdShieldDeleteContributionsResponse {
  reports_deleted: number;
  feedback_deleted: number;
  clusters_affected: number;
  clusters_removed: number;
}

export interface ScreenshotScanResponse {
  analysis_source: "ocr_extracted_text";
  external_ai_used: boolean;
  screenshot: ScreenshotMetadata;
  ocr: OcrResult;
  analysis: ScanResponse | null;
  crowdshield_contribution?: CrowdShieldContributionResult | null;
  retention_notice: string;
}
