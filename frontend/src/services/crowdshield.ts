import type {
  CrowdShieldClusterListResponse,
  CrowdShieldContributeRequest,
  CrowdShieldContributionResult,
  CrowdShieldDeleteContributionsResponse,
  CrowdShieldFeedbackRequest,
  CrowdShieldFeedbackResponse,
  CrowdShieldStatsResponse,
} from "../types/api";
import { requestJson } from "./api";

/**
 * Public read-only aggregate statistics (enforces >= 2 distinct-user floor on backend).
 */
export function fetchCrowdShieldStats(
  signal?: AbortSignal,
): Promise<CrowdShieldStatsResponse> {
  return requestJson<CrowdShieldStatsResponse>("/api/v1/crowdshield/stats", {
    method: "GET",
    signal,
  });
}

/**
 * Public paginated list of anonymized scam patterns (>= 2 distinct users only).
 */
export function fetchCrowdShieldClusters(
  params: { limit?: number; offset?: number } = {},
  signal?: AbortSignal,
): Promise<CrowdShieldClusterListResponse> {
  const limit = Math.max(1, Math.min(params.limit ?? 12, 50));
  const offset = Math.max(0, params.offset ?? 0);
  const query = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  return requestJson<CrowdShieldClusterListResponse>(
    `/api/v1/crowdshield/clusters?${query.toString()}`,
    { method: "GET", signal },
  );
}

/**
 * Contribute an explicitly consented anonymized pattern from a text scan.
 * Requires a verified Supabase Bearer JWT; never accepts client-claimed screenshot_ocr provenance.
 */
export function contributeTextScan(
  payload: CrowdShieldContributeRequest,
  accessToken: string,
  signal?: AbortSignal,
): Promise<CrowdShieldContributionResult> {
  if (!payload.community_consent) {
    throw new Error("Explicit community contribution consent is required.");
  }
  return requestJson<CrowdShieldContributionResult>("/api/v1/crowdshield/contribute", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
    body: JSON.stringify({
      message: payload.message,
      language: payload.language ?? "en",
      community_consent: true,
      source_type: "text_scan",
    }),
    signal,
  });
}

/**
 * Submit or update deduplicated Community Impact feedback (one row per user per cluster).
 */
export function submitCrowdShieldFeedback(
  payload: CrowdShieldFeedbackRequest,
  accessToken: string,
  signal?: AbortSignal,
): Promise<CrowdShieldFeedbackResponse> {
  return requestJson<CrowdShieldFeedbackResponse>("/api/v1/crowdshield/feedback", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
    body: JSON.stringify(payload),
    signal,
  });
}

/**
 * Delete all of the authenticated user's own CrowdShield reports and feedback.
 */
export function deleteMyCrowdShieldContributions(
  accessToken: string,
  signal?: AbortSignal,
): Promise<CrowdShieldDeleteContributionsResponse> {
  return requestJson<CrowdShieldDeleteContributionsResponse>(
    "/api/v1/crowdshield/my-contributions",
    {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
      signal,
    },
  );
}
