import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { env } from "../config/env";

const PLACEHOLDER_MARKERS = ["your-project-ref", "your-supabase-publishable-key"];

function isPlaceholder(value: string): boolean {
  return PLACEHOLDER_MARKERS.some((marker) => value.includes(marker));
}

function isValidSupabaseConfig(url: string, key: string): boolean {
  if (!url || !key) {
    return false;
  }
  if (isPlaceholder(url) || isPlaceholder(key)) {
    return false;
  }
  // Defensive guard: secret keys must NEVER be placed in frontend code.
  if (key.startsWith("sb_secret_")) {
    throw new Error(
      "Refusing to initialize Supabase in the browser with a secret key. " +
        "Use VITE_SUPABASE_PUBLISHABLE_KEY (public/anon key) only.",
    );
  }
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export const isSupabaseConfigured = isValidSupabaseConfig(
  env.supabaseUrl,
  env.supabasePublishableKey,
);

/**
 * Shared Supabase browser client.
 *
 * Uses Supabase SDK session persistence, automatic token refresh, and URL
 * session detection for email verification callbacks. Never stores passwords.
 * Remains `null` until valid public env vars are provided in frontend/.env.
 */
export const supabase: SupabaseClient | null = isSupabaseConfigured
  ? createClient(env.supabaseUrl, env.supabasePublishableKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
      },
    })
  : null;

/**
 * Return the initialized Supabase client or throw a clear error if unconfigured.
 */
export function getSupabaseClient(): SupabaseClient {
  if (!supabase) {
    throw new Error(
      "Supabase is not configured. Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in frontend/.env.",
    );
  }
  return supabase;
}
