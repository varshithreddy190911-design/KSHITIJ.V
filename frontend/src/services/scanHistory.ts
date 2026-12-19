import { getSupabaseClient } from "../lib/supabase";
import type { MessageType, ScanResponse } from "../types/api";
import type { ScanHistoryRecord } from "../types/history";

export interface SaveScanParams {
  userId: string;
  message: string;
  messageType: MessageType;
  language: string;
  consent: boolean;
  result: ScanResponse;
}

const DEFAULT_DISCLAIMER =
  "This heuristic score is not a statistically calibrated probability and cannot " +
  "guarantee that any message is safe. Always verify through official channels.";

function formatHistoryError(error: unknown, fallback: string): string {
  const code =
    typeof error === "object" && error !== null && "code" in error
      ? String((error as { code?: unknown }).code ?? "")
      : "";
  const message =
    error instanceof Error
      ? error.message
      : typeof error === "object" &&
          error !== null &&
          "message" in error &&
          typeof (error as { message?: unknown }).message === "string"
        ? (error as { message: string }).message
        : "";
  const normalized = message.toLowerCase();

  if (code === "42P01" || (normalized.includes("scan_history") && normalized.includes("does not exist"))) {
    return (
      "Scan history table is not created yet. Run the SQL migration at " +
      "supabase/migrations/20261219000001_create_scan_history.sql in your Supabase SQL Editor."
    );
  }
  if (code === "42501" || normalized.includes("row-level security") || normalized.includes("permission denied")) {
    return "You do not have permission to access this scan history record.";
  }
  if (normalized.includes("fetch") || normalized.includes("network")) {
    return "Could not reach Supabase right now. Check your connection and try again.";
  }
  return message || fallback;
}

/**
 * Save a completed scan to public.scan_history.
 *
 * Enforces explicit consent and authenticated user ownership on the client
 * (in addition to Postgres Row Level Security on the server).
 */
export async function saveScanToHistory(params: SaveScanParams): Promise<ScanHistoryRecord> {
  if (!params.consent) {
    throw new Error("Explicit consent is required before saving a scan to history.");
  }
  if (!params.userId.trim()) {
    throw new Error("You must be signed in to save scans to history.");
  }

  const client = getSupabaseClient();
  const payload = {
    user_id: params.userId,
    scan_input: params.message,
    message_type: params.messageType,
    language: params.language || "en",
    risk_score: params.result.risk_score,
    risk_level: params.result.risk_level,
    risk_label: params.result.risk_label,
    summary: params.result.summary,
    detected_indicators: params.result.suspicious_indicators,
    scam_dna_results: params.result.detected_tactics,
    evidence: params.result.evidence,
    missing_verification: params.result.missing_verification,
    recommended_actions: params.result.recommended_actions,
    limitations: params.result.limitations,
    confidence: params.result.confidence,
    prompt_injection_detected: params.result.prompt_injection_detected,
    analysis_mode: params.result.analysis_mode,
    provider: params.result.provider,
  };

  const { data, error } = await client
    .from("scan_history")
    .insert(payload)
    .select("*")
    .single();

  if (error || !data) {
    throw new Error(formatHistoryError(error, "Could not save this scan to your history."));
  }

  return data as ScanHistoryRecord;
}

/**
 * List saved scans belonging strictly to the signed-in user (newest first).
 */
export async function listScanHistory(userId: string): Promise<ScanHistoryRecord[]> {
  if (!userId.trim()) {
    throw new Error("You must be signed in to view scan history.");
  }

  const client = getSupabaseClient();
  const { data, error } = await client
    .from("scan_history")
    .select("*")
    .eq("user_id", userId)
    .order("created_at", { ascending: false });

  if (error) {
    throw new Error(formatHistoryError(error, "Could not load your scan history."));
  }

  return (data ?? []) as ScanHistoryRecord[];
}

/**
 * Retrieve one scan record owned by the signed-in user.
 * Returns null if missing or protected from access by RLS.
 */
export async function getScanHistoryById(
  id: string,
  userId: string,
): Promise<ScanHistoryRecord | null> {
  if (!userId.trim()) {
    throw new Error("You must be signed in to view scan details.");
  }
  if (!id.trim()) {
    return null;
  }

  const client = getSupabaseClient();
  const { data, error } = await client
    .from("scan_history")
    .select("*")
    .eq("id", id)
    .eq("user_id", userId)
    .maybeSingle();

  if (error) {
    throw new Error(formatHistoryError(error, "Could not load this scan record."));
  }

  return (data as ScanHistoryRecord | null) ?? null;
}

/**
 * Delete a single scan record owned by the signed-in user.
 * Returns true if a matching record was deleted, false otherwise.
 */
export async function deleteScanHistoryRecord(id: string, userId: string): Promise<boolean> {
  if (!userId.trim()) {
    throw new Error("You must be signed in to delete scan history records.");
  }
  if (!id.trim()) {
    return false;
  }

  const client = getSupabaseClient();
  const { data, error } = await client
    .from("scan_history")
    .delete()
    .eq("id", id)
    .eq("user_id", userId)
    .select("id")
    .maybeSingle();

  if (error) {
    throw new Error(formatHistoryError(error, "Could not delete this scan record."));
  }

  return Boolean(data);
}

/**
 * Map a stored scan_history row back to ScanResponse so ScanResultsPanel can
 * render historical scans identically to live scans.
 */
export function historyRecordToScanResponse(record: ScanHistoryRecord): ScanResponse {
  return {
    analysis_mode: record.analysis_mode,
    provider: record.provider,
    risk_score: record.risk_score,
    risk_level: record.risk_level,
    risk_label: record.risk_label,
    summary: record.summary,
    detected_tactics: record.scam_dna_results ?? [],
    evidence: record.evidence ?? [],
    suspicious_indicators: record.detected_indicators ?? [],
    missing_verification: record.missing_verification ?? [],
    recommended_actions: record.recommended_actions ?? [],
    confidence: record.confidence,
    limitations: record.limitations ?? [],
    prompt_injection_detected: record.prompt_injection_detected,
    disclaimer: DEFAULT_DISCLAIMER,
  };
}
