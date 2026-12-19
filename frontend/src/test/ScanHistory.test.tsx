import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import * as AuthContextModule from "../context/AuthContext";
import * as SupabaseModule from "../lib/supabase";
import {
  deleteScanHistoryRecord,
  getScanHistoryById,
  listScanHistory,
  saveScanToHistory,
} from "../services/scanHistory";
import type { ScanResponse } from "../types/api";
import type { ScanHistoryRecord } from "../types/history";

afterEach(() => {
  vi.restoreAllMocks();
});

const SAMPLE_RESPONSE: ScanResponse = {
  analysis_mode: "mock",
  provider: "mock_rule_engine",
  risk_score: 76,
  risk_level: "HIGH",
  risk_label: "High Risk",
  summary: "MOCK ANALYSIS: High Risk — strong scam indicators detected.",
  detected_tactics: [
    {
      name: "Urgency",
      severity: "MEDIUM",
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
  missing_verification: ["Verify via official bank app."],
  recommended_actions: ["Do not click suspicious links."],
  confidence: "MEDIUM",
  limitations: ["MOCK ANALYSIS ONLY."],
  prompt_injection_detected: false,
  disclaimer: "Heuristic score is not a probability.",
};

const SAMPLE_RECORD: ScanHistoryRecord = {
  id: "11111111-1111-1111-1111-111111111111",
  user_id: "user-a",
  scan_input: "URGENT: Your SBI KYC expired today. Update immediately.",
  message_type: "bank_kyc",
  language: "en",
  risk_score: 76,
  risk_level: "HIGH",
  risk_label: "High Risk",
  summary: SAMPLE_RESPONSE.summary,
  detected_indicators: SAMPLE_RESPONSE.suspicious_indicators,
  scam_dna_results: SAMPLE_RESPONSE.detected_tactics,
  evidence: SAMPLE_RESPONSE.evidence,
  missing_verification: SAMPLE_RESPONSE.missing_verification,
  recommended_actions: SAMPLE_RESPONSE.recommended_actions,
  limitations: SAMPLE_RESPONSE.limitations,
  confidence: "MEDIUM",
  prompt_injection_detected: false,
  analysis_mode: "mock",
  provider: "mock_rule_engine",
  created_at: "2026-12-19T12:30:00Z",
};

function mockAuthenticated(userId = "user-a", email = "usera@example.com") {
  vi.spyOn(AuthContextModule, "useAuth").mockReturnValue({
    user: { id: userId, email } as never,
    session: { access_token: "token" } as never,
    loading: false,
    isConfigured: true,
    signUp: vi.fn(),
    signIn: vi.fn(),
    signOut: vi.fn().mockResolvedValue({ error: null }),
    resendVerification: vi.fn(),
  });
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
    </MemoryRouter>,
  );
}

describe("scanHistory service (authorization & DB integration)", () => {
  it("refuses to save without explicit consent", async () => {
    const clientSpy = vi.spyOn(SupabaseModule, "getSupabaseClient");
    await expect(
      saveScanToHistory({
        userId: "user-a",
        message: "Test message",
        messageType: "sms",
        language: "en",
        consent: false,
        result: SAMPLE_RESPONSE,
      }),
    ).rejects.toThrow(/Explicit consent is required/i);
    expect(clientSpy).not.toHaveBeenCalled();
  });

  it("refuses to save when userId is empty (unauthenticated)", async () => {
    const clientSpy = vi.spyOn(SupabaseModule, "getSupabaseClient");
    await expect(
      saveScanToHistory({
        userId: "",
        message: "Test message",
        messageType: "sms",
        language: "en",
        consent: true,
        result: SAMPLE_RESPONSE,
      }),
    ).rejects.toThrow(/must be signed in/i);
    expect(clientSpy).not.toHaveBeenCalled();
  });

  it("inserts expected row payload when authenticated and consented", async () => {
    const single = vi.fn().mockResolvedValue({ data: SAMPLE_RECORD, error: null });
    const select = vi.fn().mockReturnValue({ single });
    const insert = vi.fn().mockReturnValue({ select });
    const from = vi.fn().mockReturnValue({ insert });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({ from } as never);

    const saved = await saveScanToHistory({
      userId: "user-a",
      message: SAMPLE_RECORD.scan_input,
      messageType: "bank_kyc",
      language: "en",
      consent: true,
      result: SAMPLE_RESPONSE,
    });

    expect(from).toHaveBeenCalledWith("scan_history");
    expect(insert).toHaveBeenCalledWith(
      expect.objectContaining({
        user_id: "user-a",
        scan_input: SAMPLE_RECORD.scan_input,
        risk_score: 76,
        risk_level: "HIGH",
        risk_label: "High Risk",
        analysis_mode: "mock",
        detected_indicators: SAMPLE_RESPONSE.suspicious_indicators,
        scam_dna_results: SAMPLE_RESPONSE.detected_tactics,
      }),
    );
    expect(saved.id).toBe(SAMPLE_RECORD.id);
  });

  it("filters listScanHistory by user_id and translates missing-table errors", async () => {
    const order = vi.fn().mockResolvedValue({
      data: null,
      error: { code: "42P01", message: 'relation "public.scan_history" does not exist' },
    });
    const eq = vi.fn().mockReturnValue({ order });
    const select = vi.fn().mockReturnValue({ eq });
    const from = vi.fn().mockReturnValue({ select });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({ from } as never);

    await expect(listScanHistory("user-a")).rejects.toThrow(/SQL migration/i);
    expect(eq).toHaveBeenCalledWith("user_id", "user-a");
  });

  it("returns null safely from getScanHistoryById when RLS hides another user's row", async () => {
    const maybeSingle = vi.fn().mockResolvedValue({ data: null, error: null });
    const eqUser = vi.fn().mockReturnValue({ maybeSingle });
    const eqId = vi.fn().mockReturnValue({ eq: eqUser });
    const select = vi.fn().mockReturnValue({ eq: eqId });
    const from = vi.fn().mockReturnValue({ select });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({ from } as never);

    const record = await getScanHistoryById("other-users-id", "user-b");
    expect(record).toBeNull();
    expect(eqId).toHaveBeenCalledWith("id", "other-users-id");
    expect(eqUser).toHaveBeenCalledWith("user_id", "user-b");
  });

  it("returns false when deleting a missing or unauthorized record and translates RLS error", async () => {
    const maybeSingleMissing = vi.fn().mockResolvedValue({ data: null, error: null });
    const selectMissing = vi.fn().mockReturnValue({ maybeSingle: maybeSingleMissing });
    const eqUserMissing = vi.fn().mockReturnValue({ select: selectMissing });
    const eqIdMissing = vi.fn().mockReturnValue({ eq: eqUserMissing });
    const delMissing = vi.fn().mockReturnValue({ eq: eqIdMissing });
    const from = vi.fn().mockReturnValue({ delete: delMissing });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({ from } as never);

    expect(await deleteScanHistoryRecord("other-id", "user-b")).toBe(false);

    maybeSingleMissing.mockResolvedValueOnce({
      data: null,
      error: { code: "42501", message: "new row violates row-level security policy" },
    });
    await expect(deleteScanHistoryRecord("other-id", "user-b")).rejects.toThrow(
      /do not have permission/i,
    );
  });
});

describe("ScanHistory pages & Scanner opt-in integration", () => {
  it("redirects unauthenticated visitors on /history to /login", async () => {
    vi.spyOn(AuthContextModule, "useAuth").mockReturnValue({
      user: null,
      session: null,
      loading: false,
      isConfigured: true,
      signUp: vi.fn(),
      signIn: vi.fn(),
      signOut: vi.fn(),
      resendVerification: vi.fn(),
    });

    renderAt("/history");
    expect(
      await screen.findByRole("heading", { name: /Sign in to KSHITIJ\.V/i }),
    ).toBeInTheDocument();
  });

  it("renders empty state when user has no saved scans", async () => {
    mockAuthenticated();
    const order = vi.fn().mockResolvedValue({ data: [], error: null });
    const eq = vi.fn().mockReturnValue({ order });
    const select = vi.fn().mockReturnValue({ eq });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({
      from: vi.fn().mockReturnValue({ select }),
    } as never);

    renderAt("/history");
    expect(await screen.findByText(/No saved scans yet/i)).toBeInTheDocument();
  });

  it("renders error state with Retry on history fetch failure", async () => {
    mockAuthenticated();
    const order = vi
      .fn()
      .mockResolvedValueOnce({ data: null, error: { message: "Network fetch error" } })
      .mockResolvedValueOnce({ data: [SAMPLE_RECORD], error: null });
    const eq = vi.fn().mockReturnValue({ order });
    const select = vi.fn().mockReturnValue({ eq });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({
      from: vi.fn().mockReturnValue({ select }),
    } as never);

    renderAt("/history");
    expect(await screen.findByText(/Could not load scan history/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByTestId("scan-history-list")).toBeInTheDocument();
  });

  it("lists records with View Result link and deletes after confirmation", async () => {
    mockAuthenticated();
    const order = vi.fn().mockResolvedValue({ data: [SAMPLE_RECORD], error: null });
    const eqList = vi.fn().mockReturnValue({ order });
    const selectList = vi.fn().mockReturnValue({ eq: eqList });

    const maybeSingleDel = vi.fn().mockResolvedValue({ data: { id: SAMPLE_RECORD.id }, error: null });
    const selectDel = vi.fn().mockReturnValue({ maybeSingle: maybeSingleDel });
    const eqUserDel = vi.fn().mockReturnValue({ select: selectDel });
    const eqIdDel = vi.fn().mockReturnValue({ eq: eqUserDel });
    const deleteFn = vi.fn().mockReturnValue({ eq: eqIdDel });

    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({
      from: vi.fn().mockReturnValue({ select: selectList, delete: deleteFn }),
    } as never);

    renderAt("/history");
    expect(await screen.findByText(/URGENT: Your SBI KYC expired today/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /View Result/i })).toHaveAttribute(
      "href",
      `/history/${SAMPLE_RECORD.id}`,
    );

    fireEvent.click(screen.getByRole("button", { name: /Delete scan from/i }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm Delete/i }));

    expect(await screen.findByText(/No saved scans yet/i)).toBeInTheDocument();
    expect(eqIdDel).toHaveBeenCalledWith("id", SAMPLE_RECORD.id);
    expect(eqUserDel).toHaveBeenCalledWith("user_id", "user-a");
  });

  it("renders saved scan detail view and handles unauthorized/missing record safely", async () => {
    mockAuthenticated();
    const maybeSingle = vi
      .fn()
      .mockResolvedValueOnce({ data: SAMPLE_RECORD, error: null });
    const eqUser = vi.fn().mockReturnValue({ maybeSingle });
    const eqId = vi.fn().mockReturnValue({ eq: eqUser });
    const select = vi.fn().mockReturnValue({ eq: eqId });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({
      from: vi.fn().mockReturnValue({ select }),
    } as never);

    renderAt(`/history/${SAMPLE_RECORD.id}`);
    expect(await screen.findByTestId("scan-results-panel")).toBeInTheDocument();
    expect(screen.getByText("76")).toBeInTheDocument();
    expect(screen.getByText("High Risk")).toBeInTheDocument();
    expect(screen.getByText("MOCK ANALYSIS")).toBeInTheDocument();
  });

  it("shows not-found/unauthorized state when detail query returns null", async () => {
    mockAuthenticated("user-b", "userb@example.com");
    const maybeSingle = vi.fn().mockResolvedValue({ data: null, error: null });
    const eqUser = vi.fn().mockReturnValue({ maybeSingle });
    const eqId = vi.fn().mockReturnValue({ eq: eqUser });
    const select = vi.fn().mockReturnValue({ eq: eqId });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({
      from: vi.fn().mockReturnValue({ select }),
    } as never);

    renderAt("/history/some-other-users-scan");
    expect(
      await screen.findByText(/Scan record not found or you do not have access/i),
    ).toBeInTheDocument();
  });

  it("saves scan from ScannerPage only when authenticated user checks the opt-in save box", async () => {
    mockAuthenticated();
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => SAMPLE_RESPONSE,
    } as Response);

    const single = vi.fn().mockResolvedValue({ data: SAMPLE_RECORD, error: null });
    const select = vi.fn().mockReturnValue({ single });
    const insert = vi.fn().mockReturnValue({ select });
    vi.spyOn(SupabaseModule, "getSupabaseClient").mockReturnValue({
      from: vi.fn().mockReturnValue({ insert }),
    } as never);

    renderAt("/scanner");
    fireEvent.change(screen.getByLabelText(/Suspicious Message Text/i), {
      target: { value: SAMPLE_RECORD.scan_input },
    });
    // Analysis consent checked, save checkbox left UNCHECKED
    fireEvent.click(screen.getByLabelText(/I consent/i));
    fireEvent.click(screen.getByRole("button", { name: /Analyze Message/i }));
    expect(await screen.findByTestId("scan-results-panel")).toBeInTheDocument();
    expect(insert).not.toHaveBeenCalled();

    // Now opt in to saving and scan again
    fireEvent.click(screen.getByLabelText(/Save to my private Scan History/i));
    fireEvent.click(screen.getByRole("button", { name: /Analyze Message/i }));

    await waitFor(() => {
      expect(insert).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByRole("link", { name: /View in History/i })).toHaveAttribute(
      "href",
      `/history/${SAMPLE_RECORD.id}`,
    );
  });
});
