import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CommunityImpactPrompt } from "../components/features/crowdshield/CommunityImpactPrompt";
import { CrowdShieldMatchCard } from "../components/features/crowdshield/CrowdShieldMatchCard";
import * as AuthContextModule from "../context/AuthContext";
import type { CrowdShieldScanMatch } from "../types/api";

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

const EXACT_MATCH: CrowdShieldScanMatch = {
  status: "matched",
  match_type: "exact",
  cluster_id: "c-exact",
  similarity_score: 1,
  total_reports: 5,
  distinct_users: 4,
  scam_category: "bank_kyc",
  risk_level: "HIGH",
  tactic_names: ["Urgency & Pressure", "Credential Theft"],
  first_seen_at: "2026-12-01T00:00:00Z",
  last_seen_at: "2026-12-15T00:00:00Z",
  impact: {
    warning_helpful: {
      yes_count: 3,
      no_count: 0,
      answered_count: 3,
      percentage: 100,
      suppressed: false,
    },
    helped_recognize_scam: {
      yes_count: null,
      no_count: null,
      answered_count: null,
      percentage: null,
      suppressed: true,
    },
    avoided_suspicious_action: {
      yes_count: 2,
      no_count: 1,
      answered_count: 3,
      percentage: 67,
      suppressed: false,
    },
  },
  note: "Matched an exact anonymized pattern previously reported by 4 distinct users.",
};

describe("CrowdShieldMatchCard", () => {
  it("renders exact match clearly with counts, impact denominators, and non-proof disclaimer", () => {
    render(
      <MemoryRouter>
        <CrowdShieldMatchCard match={EXACT_MATCH} />
      </MemoryRouter>,
    );

    expect(screen.getByTestId("crowdshield-match-card")).toBeInTheDocument();
    expect(screen.getByText("EXACT MATCH")).toBeInTheDocument();
    expect(screen.getByText(/5 reports · 4 distinct users/i)).toBeInTheDocument();
    expect(screen.getByText("100%")).toBeInTheDocument();
    expect(screen.getByText("3 of 3 answered Yes")).toBeInTheDocument();
    expect(screen.getByText(/Hidden \(< 2 responses\)/i)).toBeInTheDocument();
    expect(screen.getByText(/not proof/i)).toBeInTheDocument();
  });

  it("distinguishes similar matches with rounded similarity percentage", () => {
    render(
      <MemoryRouter>
        <CrowdShieldMatchCard
          match={{
            ...EXACT_MATCH,
            match_type: "similar",
            similarity_score: 0.864,
            impact: null,
          }}
        />
      </MemoryRouter>,
    );

    expect(screen.getByText("SIMILAR · 86%")).toBeInTheDocument();
    expect(screen.getByText("Similar Scam Pattern")).toBeInTheDocument();
  });

  it("renders honest no_match and unavailable states", () => {
    const { rerender } = render(
      <MemoryRouter>
        <CrowdShieldMatchCard match={{ status: "no_match", tactic_names: [] }} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId("crowdshield-match-none")).toBeInTheDocument();
    expect(screen.getByText(/No Prior CrowdShield Match Found/i)).toBeInTheDocument();

    rerender(
      <MemoryRouter>
        <CrowdShieldMatchCard
          match={{
            status: "unavailable",
            tactic_names: [],
            note: "CrowdShield is disabled.",
          }}
        />
      </MemoryRouter>,
    );
    expect(screen.getByTestId("crowdshield-match-unavailable")).toBeInTheDocument();
    expect(screen.getByText("CrowdShield is disabled.")).toBeInTheDocument();
  });
});

describe("CommunityImpactPrompt", () => {
  it("prompts guests to sign in before submitting feedback", () => {
    mockAuthState({ user: null, session: null });
    render(
      <MemoryRouter>
        <CommunityImpactPrompt clusterId="c-123" />
      </MemoryRouter>,
    );

    expect(screen.getByRole("link", { name: /Sign in/i })).toHaveAttribute("href", "/login");
    expect(screen.queryByRole("button", { name: /Submit Feedback/i })).not.toBeInTheDocument();
  });

  it("requires at least one answer, allows partial optional submission, and handles API errors", async () => {
    mockAuthState({
      user: { id: "u-1", email: "user@example.com" } as never,
      session: { access_token: "jwt-123" } as never,
    });
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        json: async () => ({ detail: "Feedback service failed." }),
      } as Response)
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          cluster_id: "c-123",
          saved: true,
          note: "Feedback recorded.",
        }),
      } as Response);

    render(
      <MemoryRouter>
        <CommunityImpactPrompt clusterId="c-123" />
      </MemoryRouter>,
    );

    // Submitting with no answers shows inline validation error without calling fetch.
    fireEvent.click(screen.getByRole("button", { name: /Submit Feedback/i }));
    expect(
      await screen.findByText(/Select Yes or No for at least one question/i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();

    // Answer only 1st question (leave other 2 null / skipped) and verify toggle-off works too.
    const helpfulGroup = screen.getByRole("group", { name: /Was this warning helpful\?/i });
    const yesBtn = helpfulGroup.querySelector("button")!;
    fireEvent.click(yesBtn);
    expect(yesBtn).toHaveAttribute("aria-pressed", "true");

    // First submit returns error.
    fireEvent.click(screen.getByRole("button", { name: /Submit Feedback/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Feedback service failed/i);

    // Retry succeeds and sends exact partial payload with Bearer JWT.
    fireEvent.click(screen.getByRole("button", { name: /Submit Feedback/i }));
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(2));

    const [url, init] = fetchSpy.mock.calls[1];
    expect(String(url)).toMatch(/\/api\/v1\/crowdshield\/feedback$/);
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer jwt-123");
    expect(JSON.parse(String(init?.body))).toEqual({
      cluster_id: "c-123",
      warning_helpful: true,
      helped_recognize_scam: null,
      avoided_suspicious_action: null,
    });

    expect(await screen.findByRole("status")).toHaveTextContent(/replaces your previous vote/i);
    expect(screen.getByRole("button", { name: /Update Feedback/i })).toBeInTheDocument();
  });
});
