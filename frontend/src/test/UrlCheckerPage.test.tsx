import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import type { UrlCheckResponse } from "../types/api";

afterEach(() => {
  vi.restoreAllMocks();
});

const SAMPLE_URL_RESPONSE: UrlCheckResponse = {
  submitted_url: "https://sbi.verify-kyc.evil.xyz/update/login",
  defanged_url: "hxxps://sbi[.]verify-kyc[.]evil[.]xyz/update/login",
  analysis_mode: "heuristic_only",
  risk_score: 72,
  risk_level: "HIGH",
  risk_label: "High Risk",
  summary: "High Risk — 3 suspicious structural indicators detected offline.",
  components: {
    scheme: "https",
    hostname: "sbi.verify-kyc.evil.xyz",
    port: null,
    path: "/update/login",
    query_param_count: 0,
    has_fragment: false,
    has_userinfo: false,
    is_https: true,
    is_ip_literal: false,
    is_private_or_reserved_ip: false,
    is_punycode: false,
    has_non_ascii_host: false,
    subdomain_depth: 2,
    is_shortener: false,
    url_length: 45,
  },
  indicators: [
    {
      id: "brand_impersonation_pattern",
      title: "Possible brand or banking keyword on unofficial domain",
      severity: "HIGH",
      category: "impersonation",
      evidence: "sbi, kyc on 'evil.xyz'",
      explanation: "Keywords appear on an unofficial domain.",
    },
    {
      id: "high_risk_tld",
      title: "Frequently abused top-level domain",
      severity: "MEDIUM",
      category: "suspicious_tld",
      evidence: ".xyz",
      explanation: "Low-cost TLD often used in phishing.",
    },
  ],
  threat_intelligence: [
    {
      provider: "google_safe_browsing",
      display_name: "Google Safe Browsing",
      status: "disabled",
      summary: "Disabled by default (URL_INTEL_ENABLED is false).",
      details: [],
    },
    {
      provider: "virustotal",
      display_name: "VirusTotal",
      status: "disabled",
      summary: "Disabled by default (URL_INTEL_ENABLED is false).",
      details: [],
    },
  ],
  recommended_actions: ["Do NOT click, open, or forward this link."],
  limitations: ["PhishGuard NEVER opens or fetches user-submitted URLs."],
  disclaimer: "No threats detected does NOT guarantee a URL is safe.",
};

function renderUrlChecker() {
  return render(
    <MemoryRouter initialEntries={["/url-checker"]}>
      <AppRoutes />
    </MemoryRouter>,
  );
}

describe("UrlCheckerPage (Phase 4 — Public & Stateless)", () => {
  it("is publicly accessible without authentication and renders both unchecked consent boxes", () => {
    renderUrlChecker();
    expect(
      screen.getByRole("heading", { name: /URL Intelligence Checker/i }),
    ).toBeInTheDocument();

    const analysisConsent = screen.getByLabelText(/inspecting this URL statelessly/i);
    const externalConsent = screen.getByLabelText(/allow third-party threat-intelligence lookup/i);
    expect(analysisConsent).not.toBeChecked();
    expect(externalConsent).not.toBeChecked();
  });

  it("blocks empty URL and unsafe schemes client-side without calling backend", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    renderUrlChecker();

    fireEvent.click(screen.getByRole("button", { name: /Inspect URL/i }));
    expect(
      await screen.findByText(/Please paste a suspicious URL before inspecting/i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "javascript:alert(1)" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Inspect URL/i }));
    expect(
      await screen.findByText(/starting with http:\/\/ or https:\/\//i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("requires analysis consent before calling POST /api/v1/url-check", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    renderUrlChecker();

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://example.org/test" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Inspect URL/i }));
    expect(
      await screen.findByText(/Please confirm consent before inspecting this URL/i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("sends external_lookup_consent=false by default and true only when separately checked", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => SAMPLE_URL_RESPONSE,
    } as Response);

    renderUrlChecker();
    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://sbi.verify-kyc.evil.xyz/update/login" },
    });
    fireEvent.click(screen.getByLabelText(/inspecting this URL statelessly/i));
    fireEvent.click(screen.getByRole("button", { name: /Inspect URL/i }));

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });
    const firstCall = fetchSpy.mock.calls[0];
    expect(String(firstCall[0])).toMatch(/\/api\/v1\/url-check$/);
    expect(JSON.parse(String(firstCall[1]?.body))).toEqual({
      url: "https://sbi.verify-kyc.evil.xyz/update/login",
      consent: true,
      external_lookup_consent: false,
    });

    // Enable optional third-party consent and submit again
    fireEvent.click(screen.getByLabelText(/allow third-party threat-intelligence lookup/i));
    fireEvent.click(screen.getByRole("button", { name: /Inspect URL/i }));

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });
    expect(JSON.parse(String(fetchSpy.mock.calls[1][1]?.body)).external_lookup_consent).toBe(true);
  });

  it("renders defanged non-clickable URL, indicators, and separate disabled threat-intel cards", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => SAMPLE_URL_RESPONSE,
    } as Response);

    renderUrlChecker();
    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: SAMPLE_URL_RESPONSE.submitted_url },
    });
    fireEvent.click(screen.getByLabelText(/inspecting this URL statelessly/i));
    fireEvent.click(screen.getByRole("button", { name: /Inspect URL/i }));

    const panel = await screen.findByTestId("url-results-panel");
    expect(within(panel).getByText("HEURISTIC ONLY")).toBeInTheDocument();
    expect(within(panel).getByText("72")).toBeInTheDocument();
    expect(within(panel).getByText("High Risk")).toBeInTheDocument();
    expect(within(panel).getByText(SAMPLE_URL_RESPONSE.defanged_url)).toBeInTheDocument();

    // Verify submitted URL is NEVER rendered as a clickable <a> link!
    const links = within(panel).queryAllByRole("link");
    for (const link of links) {
      expect(link.getAttribute("href")).not.toContain("evil.xyz");
    }

    const intel = within(panel).getByTestId("external-threat-intel");
    expect(within(intel).getByText("Google Safe Browsing")).toBeInTheDocument();
    expect(within(intel).getByText("VirusTotal")).toBeInTheDocument();
    expect(within(intel).getAllByText("Disabled")).toHaveLength(2);
  });

  it("shows API error alert with Retry button when backend fails", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce({
        ok: false,
        status: 400,
        json: async () => ({ detail: { message: "Unsupported or unsafe URL scheme." } }),
      } as Response)
      .mockResolvedValueOnce({
        ok: true,
        json: async () => SAMPLE_URL_RESPONSE,
      } as Response);

    renderUrlChecker();
    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://example.org" },
    });
    fireEvent.click(screen.getByLabelText(/inspecting this URL statelessly/i));
    fireEvent.click(screen.getByRole("button", { name: /Inspect URL/i }));

    expect(await screen.findByText(/Unsupported or unsafe URL scheme/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });
    expect(await screen.findByTestId("url-results-panel")).toBeInTheDocument();
  });
});
