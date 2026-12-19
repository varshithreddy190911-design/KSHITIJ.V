/**
 * Typed frontend runtime configuration.
 * Only public, non-secret values are permitted here.
 */
const rawBaseUrl = import.meta.env.VITE_API_BASE_URL?.trim();

export const env = {
  apiBaseUrl: (rawBaseUrl || "http://localhost:8000").replace(/\/+$/, ""),
} as const;
