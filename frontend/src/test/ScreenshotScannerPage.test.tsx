import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import * as AuthContextModule from "../context/AuthContext";
import * as ScanHistoryService from "../services/scanHistory";
import type { ScreenshotScanResponse } from "../types/api";

function makePngFile(name = "scam-sms.png", size = 128): File {
  const bytes = new Uint8Array(size);
  bytes[0] = 0x89;
  bytes[1] = 0x50;
  bytes[2] = 0x4e;
  bytes[3] = 0x47;
  return new File([bytes], name, { type: "image/png" });
}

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

function renderScreenshotPage() {
  return render(
    <MemoryRouter initialEntries={["/screenshot"]}>
      <AppRoutes />
    </MemoryRouter>,
  );
}

const SAMPLE_SUCCESS_RESPONSE: ScreenshotScanResponse = {
  analysis_source: "ocr_extracted_text",
  external_ai_used: false,
  screenshot: {
    format: "PNG",
    mime_type: "image/png",
    width: 640,
    height: 480,
    size_bytes: 2048,
  },
  ocr: {
    extracted_text: "URGENT: Your bank account will be blocked. Share OTP now.",
    character_count: 56,
    engine: "tesseract_local",
    language_requested: "hi",
    language_used: "eng",
    ocr_succeeded: true,
    warnings: [
      "Requested OCR language 'hi' (hin) is not installed; fell back to English (eng).",
    ],
  },
  analysis: {
    analysis_mode: "mock",
    provider: "mock_rule_engine",
    risk_score: 82,
    risk_level: "HIGH",
    risk_label: "High Risk",
    summary: "MOCK ANALYSIS: High Risk — strong scam indicators detected in extracted text.",
    detected_tactics: [
      {
        name: "Urgency",
        severity: "HIGH",
        explanation: "Creates immediate time pressure.",
        evidence: ["URGENT"],
      },
    ],
    evidence: [
      {
        text: "URGENT",
        reason: "Creates artificial urgency.",
        category: "urgency",
        start_index: 0,
        end_index: 6,
      },
    ],
    suspicious_indicators: ["OTP request", "Urgent account-blocking threat"],
    missing_verification: ["Confirm via your bank's official app."],
    recommended_actions: ["Never share OTPs or PINs."],
    confidence: "MEDIUM",
    limitations: ["Extracted via OCR — verify wording manually."],
    prompt_injection_detected: false,
    disclaimer: "Heuristic score is not a probability.",
  },
  retention_notice:
    "Screenshot was processed in memory on the PhishGuard backend and discarded immediately.",
};

const SAMPLE_EMPTY_OCR_RESPONSE: ScreenshotScanResponse = {
  analysis_source: "ocr_extracted_text",
  external_ai_used: false,
  screenshot: {
    format: "PNG",
    mime_type: "image/png",
    width: 320,
    height: 240,
    size_bytes: 1024,
  },
  ocr: {
    extracted_text: "",
    character_count: 0,
    engine: "tesseract_local",
    language_requested: "en",
    language_used: "eng",
    ocr_succeeded: false,
    warnings: ["No readable text was detected in this screenshot."],
  },
  analysis: null,
  retention_notice:
    "Screenshot was processed in memory on the PhishGuard backend and discarded immediately.",
};

beforeEach(() => {
  Object.defineProperty(URL, "createObjectURL", {
    writable: true,
    value: vi.fn(() => "blob:phishguard-preview"),
  });
  Object.defineProperty(URL, "revokeObjectURL", {
    writable: true,
    value: vi.fn(),
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ScreenshotScannerPage (Phase 5)", () => {
  it("is publicly accessible with unchecked consents and accurate backend privacy notice", () => {
    mockAuthState({ user: null });
    renderScreenshotPage();

    expect(
      screen.getByRole("heading", { name: /Screenshot Scanner & OCR/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/PhishGuard backend server/i)).toBeInTheDocument();
    expect(screen.getByText(/not on your device/i)).toBeInTheDocument();

    const checkboxes = screen.getAllByRole("checkbox");
    expect(checkboxes).toHaveLength(2);
    for (const cb of checkboxes) {
      expect(cb).not.toBeChecked();
    }
  });

  it("rejects unsupported and oversized files client-side without calling fetch", async () => {
    mockAuthState({ user: null });
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    renderScreenshotPage();

    const input = screen.getByLabelText(/Choose screenshot image/i);

    const svgFile = new File(["<svg></svg>"], "evil.svg", { type: "image/svg+xml" });
    fireEvent.change(input, { target: { files: [svgFile] } });
    expect(await screen.findByRole("alert")).toHaveTextContent(/Unsupported file type/i);

    const emptyFile = new File([], "empty.png", { type: "image/png" });
    fireEvent.change(input, { target: { files: [emptyFile] } });
    expect(await screen.findByRole("alert")).toHaveTextContent(/file is empty/i);

    const bigFile = makePngFile("huge.png", 5 * 1024 * 1024 + 10);
    fireEvent.change(input, { target: { files: [bigFile] } });
    expect(await screen.findByRole("alert")).toHaveTextContent(/5\.0 MB upload limit/i);

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("shows image preview without auto-uploading and allows removing the selected file", async () => {
    mockAuthState({ user: null });
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    renderScreenshotPage();

    const input = screen.getByLabelText(/Choose screenshot image/i);
    fireEvent.change(input, { target: { files: [makePngFile("offer.png")] } });

    expect(await screen.findByAltText(/Preview of offer\.png/i)).toBeInTheDocument();
    expect(screen.getByText(/not sent yet/i)).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /Remove/i }));
    expect(screen.queryByAltText(/Preview of offer\.png/i)).not.toBeInTheDocument();
    expect(URL.revokeObjectURL).toHaveBeenCalled();
  });

  it("requires local OCR consent before sending FormData and keeps external_ai_consent false by default", async () => {
    mockAuthState({ user: null });
    let resolveFetch: (val: Response) => void = () => {};
    const fetchPromise = new Promise<Response>((resolve) => {
      resolveFetch = resolve;
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockReturnValue(fetchPromise);

    renderScreenshotPage();

    const input = screen.getByLabelText(/Choose screenshot image/i);
    fireEvent.change(input, { target: { files: [makePngFile("kyc.png")] } });

    // Submitting without consent must block upload.
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/confirm consent/i);
    expect(fetchSpy).not.toHaveBeenCalled();

    // Check only required local OCR consent; leave external AI unchecked.
    fireEvent.click(screen.getByLabelText(/I consent/i));
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));

    expect(await screen.findByText(/Validating & extracting text…/i)).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    const [url, init] = fetchSpy.mock.calls[0];
    expect(String(url)).toMatch(/\/api\/v1\/screenshot-scan$/);
    expect(init?.method).toBe("POST");
    expect(init?.body).toBeInstanceOf(FormData);
    const fd = init?.body as FormData;
    expect(fd.get("consent")).toBe("true");
    expect(fd.get("external_ai_consent")).toBe("false");
    expect(fd.get("language")).toBe("en");

    resolveFetch({
      ok: true,
      json: async () => SAMPLE_SUCCESS_RESPONSE,
    } as Response);

    expect(await screen.findByTestId("screenshot-results-panel")).toBeInTheDocument();
    expect(screen.getByText(/Analysis Source: OCR-Extracted Text/i)).toBeInTheDocument();
    expect(screen.getByText(/Offline Rule Engine/i)).toBeInTheDocument();
    expect(screen.getByText(/fell back to English/i)).toBeInTheDocument();
    expect(screen.getByTestId("scan-results-panel")).toBeInTheDocument();
    expect(screen.getByText("82")).toBeInTheDocument();
  });

  it("sends external_ai_consent=true only when separately checked", async () => {
    mockAuthState({ user: null });
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => SAMPLE_SUCCESS_RESPONSE,
    } as Response);

    renderScreenshotPage();
    fireEvent.change(screen.getByLabelText(/Choose screenshot image/i), {
      target: { files: [makePngFile()] },
    });
    fireEvent.click(screen.getByLabelText(/I consent/i));
    fireEvent.click(screen.getByLabelText(/allow third-party AI analysis/i));
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));

    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(1));
    const fd = fetchSpy.mock.calls[0][1]?.body as FormData;
    expect(fd.get("consent")).toBe("true");
    expect(fd.get("external_ai_consent")).toBe("true");
  });

  it("handles empty/unreadable OCR cleanly without rendering fake scam analysis", async () => {
    mockAuthState({ user: null });
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => SAMPLE_EMPTY_OCR_RESPONSE,
    } as Response);

    renderScreenshotPage();
    fireEvent.change(screen.getByLabelText(/Choose screenshot image/i), {
      target: { files: [makePngFile("blank.png")] },
    });
    fireEvent.click(screen.getByLabelText(/I consent/i));
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));

    expect(await screen.findByText("No Readable Text")).toBeInTheDocument();
    expect(screen.getByText(/could not extract readable text/i)).toBeInTheDocument();
    expect(screen.queryByTestId("scan-results-panel")).not.toBeInTheDocument();
  });

  it("saves OCR text only (never the image) for authenticated users only when opted in", async () => {
    mockAuthState({
      user: { id: "user-123", email: "demo@example.com" } as never,
      session: { access_token: "tok" } as never,
    });
    const saveSpy = vi
      .spyOn(ScanHistoryService, "saveScanToHistory")
      .mockResolvedValue({ id: "hist-99" } as never);
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => SAMPLE_SUCCESS_RESPONSE,
    } as Response);

    renderScreenshotPage();

    const saveCheckbox = screen.getByLabelText(/save extracted text & analysis/i);
    expect(saveCheckbox).not.toBeChecked();

    fireEvent.change(screen.getByLabelText(/Choose screenshot image/i), {
      target: { files: [makePngFile()] },
    });
    fireEvent.click(screen.getByLabelText(/I consent/i));
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));

    expect(await screen.findByTestId("screenshot-results-panel")).toBeInTheDocument();
    expect(saveSpy).not.toHaveBeenCalled();

    // Opt in and re-scan — should save extracted text & analysis only.
    fireEvent.click(saveCheckbox);
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));

    await waitFor(() => expect(saveSpy).toHaveBeenCalledTimes(1));
    expect(saveSpy).toHaveBeenCalledWith({
      userId: "user-123",
      message: SAMPLE_SUCCESS_RESPONSE.ocr.extracted_text,
      messageType: "other",
      language: "en",
      consent: true,
      result: SAMPLE_SUCCESS_RESPONSE.analysis,
    });
    expect(await screen.findByRole("link", { name: /View in History/i })).toHaveAttribute(
      "href",
      "/history/hist-99",
    );
  });

  it("displays API error messages and supports retrying the screenshot scan", async () => {
    mockAuthState({ user: null });
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        json: async () => ({
          detail: "Local OCR engine (Tesseract) is not installed on this server.",
        }),
      } as Response)
      .mockResolvedValueOnce({
        ok: true,
        json: async () => SAMPLE_SUCCESS_RESPONSE,
      } as Response);

    renderScreenshotPage();
    fireEvent.change(screen.getByLabelText(/Choose screenshot image/i), {
      target: { files: [makePngFile()] },
    });
    fireEvent.click(screen.getByLabelText(/I consent/i));
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/Tesseract/i);
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));

    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(2));
    expect(await screen.findByTestId("screenshot-results-panel")).toBeInTheDocument();
  });

  it("exposes 4 separate unchecked consents for signed-in users and sends inline community_consent with Bearer JWT only when opted in", async () => {
    mockAuthState({
      user: { id: "user-cs", email: "member@example.com" } as never,
      session: { access_token: "jwt-screen" } as never,
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        ...SAMPLE_SUCCESS_RESPONSE,
        analysis: {
          ...SAMPLE_SUCCESS_RESPONSE.analysis!,
          crowdshield: {
            status: "matched",
            match_type: "exact",
            cluster_id: "cluster-ocr-1",
            similarity_score: 1,
            total_reports: 3,
            distinct_users: 2,
            scam_category: "bank_kyc",
            risk_level: "HIGH",
            tactic_names: ["Urgency & Pressure"],
            note: "Exact match found.",
          },
        },
        crowdshield_contribution: {
          cluster_id: "cluster-ocr-1",
          match_type: "exact",
          total_reports: 3,
          distinct_users: 2,
          visible_publicly: true,
          note: "Your anonymized OCR pattern joined an existing cluster.",
        },
      }),
    } as Response);

    renderScreenshotPage();

    const checkboxes = screen.getAllByRole("checkbox");
    expect(checkboxes).toHaveLength(4);
    for (const cb of checkboxes) {
      expect(cb).not.toBeChecked();
    }

    // Accurate privacy wording required for screenshot OCR contributions
    expect(
      screen.getByText(/OCR text is processed temporarily in backend memory/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/screenshots are never persisted/i)).toBeInTheDocument();
    expect(
      screen.getByText(/privacy-preserving keyed signatures are retained/i),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Choose screenshot image/i), {
      target: { files: [makePngFile("scam.png")] },
    });
    fireEvent.click(screen.getByLabelText(/^I consent/i));
    fireEvent.click(screen.getByLabelText(/contribute anonymized OCR pattern to CrowdShield/i));
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));

    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(1));
    const [, init] = fetchSpy.mock.calls[0];
    const fd = init?.body as FormData;
    expect(fd.get("consent")).toBe("true");
    expect(fd.get("external_ai_consent")).toBe("false");
    expect(fd.get("community_consent")).toBe("true");
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer jwt-screen");

    expect(await screen.findByTestId("screenshot-crowdshield-contribution")).toBeInTheDocument();
    expect(screen.getByTestId("crowdshield-match-card")).toBeInTheDocument();
    expect(screen.getByTestId("community-impact-prompt")).toBeInTheDocument();
  });
});

