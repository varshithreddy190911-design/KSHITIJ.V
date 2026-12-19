import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import type { ScanResponse } from "../types/api";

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

describe("Feature cards and navigation audit", () => {
  it("clicking the Universal Scam Scanner capability card navigates to ScannerPage", async () => {
    renderAt("/");
    const capabilitiesSection = document.getElementById("capabilities")!;
    const cardLink = within(capabilitiesSection).getByRole("link", {
      name: /Universal Scam Scanner/i,
    });
    expect(cardLink).toHaveAttribute("href", "/scanner");

    fireEvent.click(cardLink);
    expect(
      await screen.findByRole("heading", { name: /Universal Scam Scanner/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Analyze Message/i })).toBeInTheDocument();
  });

  it("clicking the Scam DNA Analysis capability card navigates to ScannerPage #scam-dna section", async () => {
    renderAt("/");
    const capabilitiesSection = document.getElementById("capabilities")!;
    const dnaLink = within(capabilitiesSection).getByRole("link", {
      name: /Scam DNA Analysis/i,
    });
    expect(dnaLink).toHaveAttribute("href", "/scanner#scam-dna");

    fireEvent.click(dnaLink);
    expect(
      await screen.findByRole("heading", { name: /How Scam DNA Works/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Analyze Message/i })).toBeInTheDocument();
  });

  it("clicking the URL Intelligence capability card navigates to public UrlCheckerPage", async () => {
    renderAt("/");
    const capabilitiesSection = document.getElementById("capabilities")!;
    const urlLink = within(capabilitiesSection).getByRole("link", {
      name: /URL Intelligence/i,
    });
    expect(urlLink).toHaveAttribute("href", "/url-checker");

    fireEvent.click(urlLink);
    expect(
      await screen.findByRole("heading", { name: /URL Intelligence Checker/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Inspect URL/i })).toBeInTheDocument();
  });

  it("clicking the Screenshot Scanner capability card navigates to public ScreenshotScannerPage", async () => {
    renderAt("/");
    const capabilitiesSection = document.getElementById("capabilities")!;
    const screenshotLink = within(capabilitiesSection).getByRole("link", {
      name: /Screenshot Scanner/i,
    });
    expect(screenshotLink).toHaveAttribute("href", "/screenshot");

    fireEvent.click(screenshotLink);
    expect(
      await screen.findByRole("heading", { name: /Screenshot Scanner & OCR/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Scan Screenshot/i })).toBeInTheDocument();
  });

  it("clicking the CrowdShield capability card navigates to public CrowdShieldPage", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: false,
      status: 503,
      json: async () => ({ detail: "CrowdShield is disabled." }),
    } as Response);

    renderAt("/");
    const capabilitiesSection = document.getElementById("capabilities")!;
    const crowdLink = within(capabilitiesSection).getByRole("link", {
      name: /CrowdShield/i,
    });
    expect(crowdLink).toHaveAttribute("href", "/crowdshield");

    fireEvent.click(crowdLink);
    expect(
      await screen.findByRole("heading", { name: /CrowdShield Community Intelligence/i }),
    ).toBeInTheDocument();
  });

  it("keeps future Phase 7 capability card non-clickable and clearly labeled as planned", () => {
    renderAt("/");
    const capabilitiesSection = document.getElementById("capabilities")!;

    expect(
      within(capabilitiesSection).queryByRole("link", { name: /Scam Academy & Multilingual/i }),
    ).not.toBeInTheDocument();
    expect(within(capabilitiesSection).getByText("Scam Academy & Multilingual")).toBeInTheDocument();

    expect(
      within(capabilitiesSection).getAllByText(/Planned — not yet implemented/i),
    ).toHaveLength(1);
  });

  it("provides direct Scanner access from main navbar", async () => {
    renderAt("/");
    const nav = screen.getByRole("navigation", { name: /Primary/i });
    const scannerNavLink = within(nav).getByRole("link", { name: /^Scanner$/i });
    fireEvent.click(scannerNavLink);
    expect(
      await screen.findByRole("button", { name: /Analyze Message/i }),
    ).toBeInTheDocument();
  });

  it("renders NotFoundPage for unknown routes with working recovery links", () => {
    renderAt("/does-not-exist");
    expect(screen.getByRole("heading", { name: /Page not found/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^Home$/i })).toHaveAttribute("href", "/");
    expect(screen.getByRole("link", { name: /^Scanner$/i })).toHaveAttribute("href", "/scanner");
    expect(screen.getByRole("link", { name: /^Dashboard$/i })).toHaveAttribute(
      "href",
      "/dashboard",
    );
  });

  it("submits to POST /api/v1/scan with exact payload and renders full analysis results", async () => {
    const sampleResponse: ScanResponse = {
      analysis_mode: "mock",
      provider: "mock_rule_engine",
      risk_score: 76,
      risk_level: "HIGH",
      risk_label: "High Risk",
      summary: "MOCK ANALYSIS: High Risk — strong scam indicators detected.",
      detected_tactics: [
        {
          name: "Urgency",
          severity: "HIGH",
          explanation: "Creates artificial time pressure.",
          evidence: ["URGENT"],
        },
      ],
      evidence: [
        {
          text: "URGENT",
          reason: "Pressures immediate action.",
          category: "urgency",
          start_index: 0,
          end_index: 6,
        },
      ],
      suspicious_indicators: ["Urgent action request"],
      missing_verification: ["Confirm via official bank app."],
      recommended_actions: ["Never share OTPs or PINs."],
      confidence: "MEDIUM",
      limitations: ["MOCK ANALYSIS ONLY."],
      prompt_injection_detected: false,
      disclaimer: "Heuristic score is not a probability.",
    };

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => sampleResponse,
    } as Response);

    renderAt("/scanner");
    fireEvent.change(screen.getByLabelText(/Suspicious Message Text/i), {
      target: { value: "URGENT: Verify your bank account now." },
    });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /Analyze Message/i }));

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    const [url, init] = fetchSpy.mock.calls[0];
    expect(String(url)).toMatch(/\/api\/v1\/scan$/);
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toEqual({
      message: "URGENT: Verify your bank account now.",
      language: "en",
      message_type: "auto",
      consent: true,
    });

    expect(await screen.findByTestId("scan-results-panel")).toBeInTheDocument();
    expect(screen.getByText("76")).toBeInTheDocument();
    expect(screen.getByText("High Risk")).toBeInTheDocument();
    expect(screen.getByText("Pressures immediate action.")).toBeInTheDocument();
    expect(screen.getByText("Creates artificial time pressure.")).toBeInTheDocument();
    expect(screen.getByText("Never share OTPs or PINs.")).toBeInTheDocument();
  });
});
