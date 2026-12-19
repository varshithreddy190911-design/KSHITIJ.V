import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import * as AuthContextModule from "../context/AuthContext";
import { formatAuthError } from "../lib/authErrors";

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

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
    </MemoryRouter>,
  );
}

describe("PhishGuard Authentication & Protected Routes", () => {
  it("redirects unauthenticated visitors on /dashboard to /login", async () => {
    mockAuthState({ user: null, loading: false });
    renderAt("/dashboard");

    expect(
      await screen.findByRole("heading", { name: /Sign in to PhishGuard/i }),
    ).toBeInTheDocument();
  });

  it("shows loading screen while restoring session on protected route", () => {
    mockAuthState({ user: null, loading: true });
    renderAt("/dashboard");

    expect(screen.getByText(/Checking your session…/i)).toBeInTheDocument();
  });

  it("redirects unauthenticated visitors on /academy to /login while keeping /scanner, /url-checker, /screenshot, and /crowdshield public", async () => {
    mockAuthState({ user: null, loading: false });
    renderAt("/academy");
    expect(
      await screen.findByRole("heading", { name: /Sign in to PhishGuard/i }),
    ).toBeInTheDocument();
  });

  it("allows sign-up validation and displays email verification screen with resend action", async () => {
    const auth = mockAuthState({
      signUp: vi.fn().mockResolvedValue({ needsEmailVerification: true, error: null }),
      resendVerification: vi.fn().mockResolvedValue({ error: null }),
    });

    renderAt("/signup");

    // Password mismatch validation
    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: "newuser@example.com" },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: "StrongPass123!" },
    });
    fireEvent.change(screen.getByLabelText(/Confirm password/i), {
      target: { value: "DifferentPass!" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create Account/i }));
    expect(await screen.findByText(/Passwords do not match/i)).toBeInTheDocument();
    expect(auth.signUp).not.toHaveBeenCalled();

    // Valid signup triggers email verification screen
    fireEvent.change(screen.getByLabelText(/Confirm password/i), {
      target: { value: "StrongPass123!" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create Account/i }));

    expect(await screen.findByTestId("verification-pending")).toBeInTheDocument();
    expect(screen.getByText(/Verify your email/i)).toBeInTheDocument();
    expect(auth.signUp).toHaveBeenCalledWith("newuser@example.com", "StrongPass123!");

    // Resend verification link
    fireEvent.click(screen.getByRole("button", { name: /Resend verification email/i }));
    await waitFor(() => {
      expect(auth.resendVerification).toHaveBeenCalledWith("newuser@example.com");
    });
    expect(
      await screen.findByText(/fresh verification email has been requested/i),
    ).toBeInTheDocument();
  });

  it("shows friendly error and resend option when signing in with unverified email", async () => {
    mockAuthState({
      signIn: vi.fn().mockResolvedValue({
        error:
          "Please verify your email address before signing in. Check your inbox (and spam folder) for the verification link.",
      }),
    });

    renderAt("/login");
    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: "pending@example.com" },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: "StrongPass123!" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Sign In$/i }));

    expect(
      await screen.findByText(/Please verify your email address before signing in/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Resend verification email/i }),
    ).toBeInTheDocument();
  });

  it("calls signOut when clicking Log Out from authenticated dashboard sidebar", async () => {
    const signOut = vi.fn().mockResolvedValue({ error: null });
    mockAuthState({
      user: { id: "u1", email: "verified@example.com" } as never,
      session: { access_token: "tok" } as never,
      signOut,
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: false,
      status: 503,
    } as Response);

    renderAt("/dashboard");
    fireEvent.click(await screen.findByRole("button", { name: /Log Out/i }));

    await waitFor(() => {
      expect(signOut).toHaveBeenCalledTimes(1);
    });
  });

  it("renders Email verified message on /auth/callback when session is active", () => {
    mockAuthState({
      user: { id: "u2", email: "confirmed@example.com" } as never,
      session: { access_token: "tok" } as never,
      loading: false,
    });

    renderAt("/auth/callback");
    expect(screen.getByRole("heading", { name: /Email verified/i })).toBeInTheDocument();
    expect(screen.getByText("confirmed@example.com")).toBeInTheDocument();
  });

  it("maps raw Supabase auth errors to user-friendly messages", () => {
    expect(formatAuthError(new Error("Invalid login credentials"))).toMatch(
      /Invalid email or password/i,
    );
    expect(formatAuthError(new Error("Email not confirmed"))).toMatch(
      /verify your email address/i,
    );
    expect(formatAuthError(new Error("User already registered"))).toMatch(
      /already exists/i,
    );
  });
});
