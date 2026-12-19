import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import { RiskBadge } from "../components/ui/RiskBadge";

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

describe("PhishGuard Phase 1 UI", () => {
  it("renders the landing page tagline and Phase 2 Mock Mode status", () => {
    renderAt("/");
    expect(screen.getAllByText(/Don't Trust\./i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Open Scam Scanner/i)).toBeInTheDocument();
    expect(screen.getByText(/Open Security Workspace/i)).toBeInTheDocument();
    expect(screen.getByText(/Mock Mode Available/i)).toBeInTheDocument();
  });

  it("renders dashboard with connected API health when backend responds", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({
        status: "ok",
        service: "PhishGuard API",
        tagline: "Don't Trust. Verify.",
        version: "0.1.0",
        phase: "Phase 1 — Foundation",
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
  });

  it("renders the live Mock Mode scanner on /scanner route", () => {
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
