import { env } from "../config/env";
import type {
  ApiInfoResponse,
  HealthResponse,
  ScanRequest,
  ScanResponse,
  ScreenshotScanResponse,
  UrlCheckRequest,
  UrlCheckResponse,
} from "../types/api";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function extractErrorMessage(response: Response): Promise<string> {
  try {
    const data = (await response.json()) as {
      message?: string;
      detail?: { message?: string } | string;
    };
    if (typeof data.message === "string" && data.message.trim()) {
      return data.message;
    }
    if (typeof data.detail === "string" && data.detail.trim()) {
      return data.detail;
    }
    if (data.detail && typeof data.detail === "object" && data.detail.message) {
      return data.detail.message;
    }
  } catch {
    // Fallback below if response body is not JSON.
  }
  return `Request failed with HTTP ${response.status}.`;
}

export async function requestJson<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const isFormData = options.body instanceof FormData;
  const response = await fetch(`${env.apiBaseUrl}${path}`, {
    ...options,
    headers: {
      Accept: "application/json",
      ...(!isFormData && options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
  });

  if (!response.ok) {
    const message = await extractErrorMessage(response);
    throw new ApiError(message, response.status);
  }

  return (await response.json()) as T;
}

export function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/api/v1/health", { method: "GET", signal });
}

export function fetchApiInfo(signal?: AbortSignal): Promise<ApiInfoResponse> {
  return requestJson<ApiInfoResponse>("/api/v1/info", { method: "GET", signal });
}

export function scanMessage(
  payload: ScanRequest,
  signal?: AbortSignal,
): Promise<ScanResponse> {
  return requestJson<ScanResponse>("/api/v1/scan", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function checkUrl(
  payload: UrlCheckRequest,
  signal?: AbortSignal,
): Promise<UrlCheckResponse> {
  return requestJson<UrlCheckResponse>("/api/v1/url-check", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function scanScreenshot(
  params: {
    file: File;
    consent: boolean;
    externalAiConsent: boolean;
    language: string;
    communityConsent?: boolean;
    accessToken?: string | null;
  },
  signal?: AbortSignal,
): Promise<ScreenshotScanResponse> {
  const formData = new FormData();
  formData.append("file", params.file);
  formData.append("consent", String(params.consent));
  formData.append("external_ai_consent", String(params.externalAiConsent));
  formData.append("language", params.language);
  if (params.communityConsent) {
    formData.append("community_consent", "true");
  }

  const headers: Record<string, string> = {};
  if (params.communityConsent && params.accessToken) {
    headers.Authorization = `Bearer ${params.accessToken}`;
  }

  return requestJson<ScreenshotScanResponse>("/api/v1/screenshot-scan", {
    method: "POST",
    body: formData,
    headers,
    signal,
  });
}
