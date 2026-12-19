import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as AuthContextModule from "../context/AuthContext";
import { CrowdShieldPage } from "../pages/CrowdShieldPage";
import type { CrowdShieldClusterListResponse, CrowdShieldStatsResponse } from "../types/api";

afterEach(() => {
  vi.restoreAllMocks();
});

function mockAuthState(overrides: Partial<AuthContextModule.AuthContextValue> = {}) {
  const base: AuthContextModule.AuthContextValue = {
    user: null,
    session: null,
    loading: false,
    isConfigured: true,
    signUp: vi.fn().mockResolvedValue({ needsEmailVerification: true, error: null }),
    signIn: vi.fn().mockResolvedValue({ error: null }),
    signOut: vi.fn().mockResolvedValue({ error: null }),
    resendVerification: vi.fn().mockResolvedValue({ error: null }),
    ...overrides,
  };
  vi.spyOn(AuthContextModule, "useAuth").mockReturnValue(base);
  return base;
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={["/crowdshield"]}>
      <CrowdShieldPage />
    </MemoryRouter>,
  );
}

const SAMPLE_STATS: CrowdShieldStatsResponse = {
  active_patterns: 2,
  total_reports: 7,
  distinct_contributors: 4,
  min_distinct_users_threshold: 2,
  impact: {
    warning_helpful: {
      yes_count: 3,
      no_count: 1,
      answered_count: 4,
      percentage: 75,
      suppressed: false,
    },
    helped_recognize_scam: {
      yes_count: 2,
      no_count: 0,
      answered_count: 2,
      percentage: 100,
      suppressed: false,
    },
    avoided_suspicious_action: {
      yes_count: null,
      no_count: null,
      answered_count: null,
      percentage: null,
      suppressed: true,
    },
  },
  top_categories: [
    { category: "bank_kyc", pattern_count: 1, report_count: 4 },
    { category: "job_offer", pattern_count: 1, report_count: 3 },
  ],
  top_tactics: [
    { tactic: "Urgency & Pressure", pattern_count: 2 },
    { tactic: "Advance Payment Trap", pattern_count: 1 },
  ],
};

const SUPPRESSED_IMPACT = {
  warning_helpful: {
    yes_count: null,
    no_count: null,
    answered_count: null,
    percentage: null,
    suppressed: true,
  },
  helped_recognize_scam: {
    yes_count: null,
    no_count: null,
    answered_count: null,
    percentage: null,
    suppressed: true,
  },
  avoided_suspicious_action: {
    yes_count: null,
    no_count: null,
    answered_count: null,
    percentage: null,
    suppressed: true,
  },
};

const SAMPLE_CLUSTERS: CrowdShieldClusterListResponse = {
  items: [
    {
      cluster_id: "cluster-1",
      scam_category: "bank_kyc",
      risk_level: "HIGH",
      tactic_names: ["Urgency & Pressure", "Fear & Threat"],
      total_reports: 4,
      distinct_users: 3,
      first_seen_at: "2026-12-01T10:00:00Z",
      last_seen_at: "2026-12-10T10:00:00Z",
      impact: SAMPLE_STATS.impact,
    },
    {
      cluster_id: "cluster-2",
      scam_category: "job_offer",
      risk_level: "MEDIUM",
      tactic_names: ["Greed & Rewards", "Advance Payment Trap"],
      total_reports: 3,
      distinct_users: 2,
      first_seen_at: "2026-12-05T10:00:00Z",
      last_seen_at: "2026-12-12T10:00:00Z",
      impact: SUPPRESSED_IMPACT,
    },
  ],
  limit: 12,
  offset: 0,
  min_distinct_users_threshold: 2,
};

function mockCrowdShieldResponses(
  stats: CrowdShieldStatsResponse = SAMPLE_STATS,
  clusters: CrowdShieldClusterListResponse = SAMPLE_CLUSTERS,
) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    if (url.includes("/api/v1/crowdshield/stats")) {
      return { ok: true, status: 200, json: async () => stats } as Response;
    }
    if (url.includes("/api/v1/crowdshield/clusters")) {
      return { ok: true, status: 200, json: async () => clusters } as Response;
    }
    return { ok: false, status: 404, json: async () => ({ detail: "Not found" }) } as Response;
  });
}

describe("CrowdShieldPage (Phase 6 Stage 3)", () => {
  it("loads publicly without authentication, renders aggregate metrics, independent suppressed/unsuppressed denominators, and zero raw data", async () => {
    mockAuthState({ user: null, session: null });
    mockCrowdShieldResponses();
    renderPage();

    expect(screen.getByText(/Loading CrowdShield statistics…/i)).toBeInTheDocument();

    expect(await screen.findByText("Public Patterns")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
    expect(screen.getByText("7")).toBeInTheDocument();
    expect(screen.getByText("2+")).toBeInTheDocument();

    // Unsuppressed independent denominators
    expect(screen.getByText("75%")).toBeInTheDocument();
    expect(screen.getByText("3 of 4 answered Yes")).toBeInTheDocument();
    expect(screen.getByText("100%")).toBeInTheDocument();
    expect(screen.getByText("2 of 2 answered Yes")).toBeInTheDocument();

    // Suppressed third metric (< 2 responses)
    expect(
      screen.getByText(/Hidden for privacy \(< 2 responses for this question\)/i),
    ).toBeInTheDocument();

    // Anonymized cluster cards & non-proof disclaimer
    const cards = screen.getAllByTestId("crowdshield-cluster-card");
    expect(cards).toHaveLength(2);
    expect(within(cards[0]).getByText(/bank kyc/i)).toBeInTheDocument();
    expect(within(cards[0]).getByText(/4 reports · 3 distinct users/i)).toBeInTheDocument();
    expect(within(cards[0]).getByText(/not proof of fraud/i)).toBeInTheDocument();

    // Guest sees Sign In button instead of Delete My Contributions
    expect(screen.queryByRole("button", { name: /Delete My Contributions/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Sign in to contribute anonymized patterns/i)).toBeInTheDocument();
  });

  it("shows honest disabled banner on HTTP 503 without fabricating stats or patterns", async () => {
    mockAuthState({ user: null });
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: false,
      status: 503,
      json: async () => ({
        detail: "CrowdShield is disabled until Supabase credentials and HMAC keys are configured.",
      }),
    } as Response);

    renderPage();

    const banner = await screen.findByTestId("crowdshield-disabled-banner");
    expect(banner).toHaveTextContent(/CrowdShield Community Backend Is Not Enabled Yet/i);
    expect(banner).toHaveTextContent(/No fabricated metrics or sample community reports/i);
    expect(screen.queryByText("Public Patterns")).not.toBeInTheDocument();
    expect(screen.queryAllByTestId("crowdshield-cluster-card")).toHaveLength(0);
  });

  it("renders empty state when backend is enabled but no patterns meet the 2-user threshold", async () => {
    mockAuthState({ user: null });
    mockCrowdShieldResponses(
      {
        ...SAMPLE_STATS,
        active_patterns: 0,
        total_reports: 0,
        distinct_contributors: 0,
        top_categories: [],
        top_tactics: [],
      },
      { items: [], limit: 12, offset: 0, min_distinct_users_threshold: 2 },
    );

    renderPage();

    expect(await screen.findByTestId("crowdshield-empty-state")).toBeInTheDocument();
    expect(screen.getByText(/No corroborated public patterns yet/i)).toBeInTheDocument();
  });

  it("displays error alert with retry button when stats request fails", async () => {
    mockAuthState({ user: null });
    let shouldFail = true;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (shouldFail) {
        return {
          ok: false,
          status: 500,
          json: async () => ({ detail: "Database timeout" }),
        } as Response;
      }
      const url = String(input);
      if (url.includes("/stats")) {
        return { ok: true, status: 200, json: async () => SAMPLE_STATS } as Response;
      }
      return { ok: true, status: 200, json: async () => SAMPLE_CLUSTERS } as Response;
    });

    renderPage();
    expect(await screen.findByRole("alert")).toHaveTextContent(/Database timeout/i);

    shouldFail = false;
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText("Public Patterns")).toBeInTheDocument();
  });

  it("allows authenticated users to delete their own contributions via two-step confirmation", async () => {
    mockAuthState({
      user: { id: "user-1", email: "member@example.com" } as never,
      session: { access_token: "jwt-abc" } as never,
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/my-contributions") && init?.method === "DELETE") {
        expect((init.headers as Record<string, string>).Authorization).toBe("Bearer jwt-abc");
        return {
          ok: true,
          status: 200,
          json: async () => ({
            reports_deleted: 2,
            feedback_deleted: 1,
            clusters_removed: 1,
          }),
        } as Response;
      }
      if (url.includes("/stats")) {
        return { ok: true, status: 200, json: async () => SAMPLE_STATS } as Response;
      }
      return { ok: true, status: 200, json: async () => SAMPLE_CLUSTERS } as Response;
    });

    renderPage();
    expect(await screen.findByText("Public Patterns")).toBeInTheDocument();

    // First click reveals confirmation controls without calling DELETE.
    fireEvent.click(screen.getByRole("button", { name: /Delete My Contributions/i }));
    expect(fetchSpy.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(false);

    // Cancel aborts deletion.
    fireEvent.click(screen.getByRole("button", { name: /Cancel/i }));
    expect(screen.getByRole("button", { name: /Delete My Contributions/i })).toBeInTheDocument();

    // Confirm triggers DELETE and shows accurate deletion summary.
    fireEvent.click(screen.getByRole("button", { name: /Delete My Contributions/i }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm Delete/i }));

    await waitFor(() => {
      expect(fetchSpy.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(true);
    });
    expect(
      await screen.findByText(/Deleted 2 reports and 1 feedback response \(1 empty pattern removed\)/i),
    ).toBeInTheDocument();
  });
});
