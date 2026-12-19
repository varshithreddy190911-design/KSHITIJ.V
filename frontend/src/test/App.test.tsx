import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import { RiskBadge } from "../components/ui/RiskBadge";
import * as AuthContextModule from "../context/AuthContext";

afterEach(() => {
  vi.restoreAllMocks();
});

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
    </MemoryRouter>,
  );
}

describe("PhishGuard Core UI", () => {
  it("renders the landing page tagline and Phase 2 Mock Mode status", () => {
    renderAt("/");
    expect(screen.getAllByText(/Don't Trust\./i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Open Scam Scanner/i)).toBeInTheDocument();
    expect(screen.getByText(/Open Security Workspace/i)).toBeInTheDocument();
    expect(screen.getByText(/Mock Mode Available/i)).toBeInTheDocument();
  });

  it("renders dashboard with connected API health when user is authenticated", async () => {
    vi.spyOn(AuthContextModule, "useAuth").mockReturnValue({
      user: { id: "user-123", email: "alice@example.com" } as never,
      session: { access_token: "token" } as never,
      loading: false,
      isConfigured: true,
      signUp: vi.fn(),
      signIn: vi.fn(),
      signOut: vi.fn().mockResolvedValue({ error: null }),
      resendVerification: vi.fn(),
    });

    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({
        status: "ok",
        service: "PhishGuard API",
        tagline: "Don't Trust. Verify.",
        version: "0.2.0",
        phase: "Phase 2 — Core Scam Scanner (Mock Mode)",
        environment: "development",
        timestamp: "2026-12-19T12:00:00Z",
        checks: {
          api: "ok",
          ai_scanner: "mock_mode",
          database: "planned_phase_3",
          url_intelligence: "planned_phase_4",
          screenshot_ocr: "planned_phase_5",
        },
      }),
    } as Response);

    renderAt("/dashboard");
    expect(await screen.findByText("Connected")).toBeInTheDocument();
    expect(screen.getByText("Operational")).toBeInTheDocument();
    expect(screen.getByText("Mock Mode")).toBeInTheDocument();
    expect(screen.getByText("alice@example.com")).toBeInTheDocument();
  });

  it("renders the live Mock Mode scanner on /scanner route without requiring login", () => {
    renderAt("/scanner");
    expect(screen.getByText("MOCK MODE")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Analyze Message/i })).toBeInTheDocument();
  });

  it("renders India cybercrime helpline links on Settings & Safety page", () => {
    renderAt("/settings");
    expect(screen.getByText(/cybercrime\.gov\.in/i)).toBeInTheDocument();
    expect(screen.getByText(/Dial 1930/i)).toBeInTheDocument();
    expect(screen.getByText(/sancharsaathi\.gov\.in/i)).toBeInTheDocument();
  });

  it("renders all four RiskBadge states cleanly without misleading LOW RISK wording", () => {
    render(
      <div>
        <RiskBadge level="LOW" />
        <RiskBadge level="MEDIUM" />
        <RiskBadge level="HIGH" />
        <RiskBadge level="INCONCLUSIVE" />
      </div>,
    );
    expect(screen.getByText("Few Indicators Detected")).toBeInTheDocument();
    expect(screen.getByText("Suspicious")).toBeInTheDocument();
    expect(screen.getByText("High Risk")).toBeInTheDocument();
    expect(screen.getByText("Inconclusive")).toBeInTheDocument();
    expect(screen.queryByText(/LOW RISK/i)).not.toBeInTheDocument();
  });
});
