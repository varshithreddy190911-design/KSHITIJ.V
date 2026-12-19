import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("Supabase client configuration", () => {
  it("stays safely unconfigured when env vars are missing", async () => {
    vi.stubEnv("VITE_SUPABASE_URL", "");
    vi.stubEnv("VITE_SUPABASE_PUBLISHABLE_KEY", "");

    const { isSupabaseConfigured, supabase, getSupabaseClient } = await import(
      "../lib/supabase"
    );

    expect(isSupabaseConfigured).toBe(false);
    expect(supabase).toBeNull();
    expect(() => getSupabaseClient()).toThrow(/Supabase is not configured/i);
  });

  it("ignores .env.example placeholder values", async () => {
    vi.stubEnv("VITE_SUPABASE_URL", "https://your-project-ref.supabase.co");
    vi.stubEnv("VITE_SUPABASE_PUBLISHABLE_KEY", "your-supabase-publishable-key");

    const { isSupabaseConfigured, supabase } = await import("../lib/supabase");

    expect(isSupabaseConfigured).toBe(false);
    expect(supabase).toBeNull();
  });

  it("rejects secret keys in frontend code", async () => {
    vi.stubEnv("VITE_SUPABASE_URL", "https://example.supabase.co");
    vi.stubEnv("VITE_SUPABASE_PUBLISHABLE_KEY", "sb_secret_should_never_be_here");

    await expect(import("../lib/supabase")).rejects.toThrow(
      /Refusing to initialize Supabase in the browser with a secret key/i,
    );
  });

  it("initializes client when valid public URL and publishable key are provided", async () => {
    vi.stubEnv("VITE_SUPABASE_URL", "https://example.supabase.co");
    vi.stubEnv("VITE_SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test_key_123");

    const { isSupabaseConfigured, supabase, getSupabaseClient } = await import(
      "../lib/supabase"
    );

    expect(isSupabaseConfigured).toBe(true);
    expect(supabase).not.toBeNull();
    expect(getSupabaseClient()).toBe(supabase);
  });
});
