/**
 * Typed frontend runtime configuration.
 * Only public, non-secret values are permitted here.
 */
const rawBaseUrl = import.meta.env.VITE_API_BASE_URL?.trim();
const rawSupabaseUrl = import.meta.env.VITE_SUPABASE_URL?.trim();
const rawSupabasePublishableKey = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY?.trim();

export const env = {
  apiBaseUrl: (rawBaseUrl || "http://localhost:8000").replace(/\/+$/, ""),
  supabaseUrl: (rawSupabaseUrl || "").replace(/\/+$/, ""),
  supabasePublishableKey: rawSupabasePublishableKey || "",
} as const;
