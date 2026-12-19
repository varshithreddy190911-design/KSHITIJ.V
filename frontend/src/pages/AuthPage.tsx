import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  MailCheck,
  ShieldCheck,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { BrandLogo } from "../components/layout/BrandLogo";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { useAuth } from "../context/AuthContext";

interface AuthPageProps {
  mode: "login" | "signup";
}

function getSafeRedirectTarget(state: unknown): string {
  if (typeof state === "object" && state !== null && "from" in state) {
    const from = (state as { from?: { pathname?: string; search?: string; hash?: string } }).from;
    const candidate = `${from?.pathname ?? ""}${from?.search ?? ""}${from?.hash ?? ""}`;
    // Allow strictly relative app paths to prevent open-redirect attacks.
    if (candidate.startsWith("/") && !candidate.startsWith("//")) {
      return candidate;
    }
  }
  return "/dashboard";
}

export function AuthPage({ mode }: AuthPageProps) {
  const { user, loading, isConfigured, signIn, signUp, resendVerification } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTo = getSafeRedirectTarget(location.state);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingVerificationEmail, setPendingVerificationEmail] = useState<string | null>(null);
  const [resendMessage, setResendMessage] = useState<string | null>(null);
  const [resending, setResending] = useState(false);

  const isSignUp = mode === "signup";

  if (!loading && user) {
    return <Navigate to={redirectTo} replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setResendMessage(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes("@")) {
      setError("Please enter a valid email address.");
      return;
    }
    if (!password) {
      setError("Please enter your password.");
      return;
    }
    if (isSignUp && password.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }
    if (isSignUp && password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      if (isSignUp) {
        const result = await signUp(trimmedEmail, password);
        if (result.error) {
          setError(result.error);
          return;
        }
        if (result.needsEmailVerification) {
          setPendingVerificationEmail(trimmedEmail);
          setPassword("");
          setConfirmPassword("");
          return;
        }
        navigate(redirectTo, { replace: true });
      } else {
        const result = await signIn(trimmedEmail, password);
        if (result.error) {
          setError(result.error);
          if (result.error.toLowerCase().includes("verify your email")) {
            setPendingVerificationEmail(trimmedEmail);
          }
          return;
        }
        navigate(redirectTo, { replace: true });
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleResendVerification() {
    if (!pendingVerificationEmail) return;
    setResending(true);
    setError(null);
    setResendMessage(null);
    try {
      const result = await resendVerification(pendingVerificationEmail);
      if (result.error) {
        setError(result.error);
      } else {
        setResendMessage(
          `A fresh verification email has been requested for ${pendingVerificationEmail}. Please check your inbox and spam folder.`,
        );
      }
    } finally {
      setResending(false);
    }
  }

  return (
    <div className="pg-grid-bg flex min-h-screen flex-col items-center justify-center bg-navy-950 px-4 py-10 text-slate-100">
      <div className="w-full max-w-md space-y-5">
        <div className="flex flex-col items-center text-center">
          <Link to="/" aria-label="PhishGuard Home">
            <BrandLogo showTagline />
          </Link>
          <Badge variant="info" className="mt-4">
            <ShieldCheck className="h-3 w-3" aria-hidden="true" />
            Protected Workspace Access
          </Badge>
        </div>

        <Card className="border-slate-800 bg-navy-900 shadow-2xl shadow-black/50">
          {!isConfigured && (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-100"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
              <span>
                Supabase environment variables are not configured. Set{" "}
                <code className="font-mono">VITE_SUPABASE_URL</code> and{" "}
                <code className="font-mono">VITE_SUPABASE_PUBLISHABLE_KEY</code> in{" "}
                <code className="font-mono">frontend/.env</code>.
              </span>
            </div>
          )}

          {pendingVerificationEmail && isSignUp ? (
            <div className="space-y-4 text-center" data-testid="verification-pending">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg border border-teal-400/30 bg-teal-500/15 text-teal-300">
                <MailCheck className="h-5 w-5" aria-hidden="true" />
              </div>
              <h1 className="text-xl font-bold text-white">Verify your email</h1>
              <p className="text-sm leading-relaxed text-slate-300">
                We sent a verification link to{" "}
                <span className="font-semibold text-white">{pendingVerificationEmail}</span>. Open
                that link to activate your account before signing in.
              </p>

              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-left text-xs text-rose-100"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
                  <span>{error}</span>
                </div>
              )}

              {resendMessage && (
                <div className="flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-left text-xs text-emerald-100">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
                  <span>{resendMessage}</span>
                </div>
              )}

              <div className="flex flex-col gap-2.5 pt-2">
                <Button
                  variant="secondary"
                  onClick={() => void handleResendVerification()}
                  disabled={resending}
                >
                  {resending ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      Sending link…
                    </>
                  ) : (
                    "Resend verification email"
                  )}
                </Button>
                <Link
                  to="/login"
                  className="text-xs font-semibold text-teal-400 hover:text-teal-300"
                >
                  Return to Sign In
                </Link>
              </div>
            </div>
          ) : (
            <>
              <div className="mb-5">
                <h1 className="text-xl font-bold text-white">
                  {isSignUp ? "Create your account" : "Sign in to PhishGuard"}
                </h1>
                <p className="mt-1 text-xs text-slate-400 sm:text-sm">
                  {isSignUp
                    ? "Sign up to access your protected PhishGuard dashboard. Email verification is required."
                    : "Enter your verified email and password to open your dashboard."}
                </p>
              </div>

              <form onSubmit={handleSubmit} noValidate className="space-y-4">
                <div>
                  <label htmlFor="auth-email" className="block text-xs font-semibold text-slate-300">
                    Email address
                  </label>
                  <input
                    id="auth-email"
                    name="email"
                    type="email"
                    autoComplete="email"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      if (error) setError(null);
                    }}
                    placeholder="you@example.com"
                    className="mt-1.5 w-full rounded-lg border border-slate-700 bg-navy-950 px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-teal-400 focus:outline-none focus:ring-2 focus:ring-teal-500/30"
                  />
                </div>

                <div>
                  <label
                    htmlFor="auth-password"
                    className="block text-xs font-semibold text-slate-300"
                  >
                    Password
                  </label>
                  <div className="relative mt-1.5">
                    <input
                      id="auth-password"
                      name="password"
                      type={showPassword ? "text" : "password"}
                      autoComplete={isSignUp ? "new-password" : "current-password"}
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (error) setError(null);
                      }}
                      placeholder={isSignUp ? "At least 8 characters" : "Enter your password"}
                      className="w-full rounded-lg border border-slate-700 bg-navy-950 px-3.5 py-2.5 pr-10 text-sm text-white placeholder:text-slate-500 focus:border-teal-400 focus:outline-none focus:ring-2 focus:ring-teal-500/30"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-slate-200"
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4" aria-hidden="true" />
                      ) : (
                        <Eye className="h-4 w-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>

                {isSignUp && (
                  <div>
                    <label
                      htmlFor="auth-confirm-password"
                      className="block text-xs font-semibold text-slate-300"
                    >
                      Confirm password
                    </label>
                    <input
                      id="auth-confirm-password"
                      name="confirmPassword"
                      type={showPassword ? "text" : "password"}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => {
                        setConfirmPassword(e.target.value);
                        if (error) setError(null);
                      }}
                      placeholder="Re-enter your password"
                      className="mt-1.5 w-full rounded-lg border border-slate-700 bg-navy-950 px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-teal-400 focus:outline-none focus:ring-2 focus:ring-teal-500/30"
                    />
                  </div>
                )}

                {error && (
                  <div
                    role="alert"
                    className="flex flex-col gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-100"
                  >
                    <div className="flex items-start gap-2">
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
                      <span>{error}</span>
                    </div>
                    {!isSignUp && pendingVerificationEmail && (
                      <button
                        type="button"
                        onClick={() => void handleResendVerification()}
                        disabled={resending}
                        className="self-start text-xs font-semibold text-teal-300 hover:underline disabled:opacity-60"
                      >
                        {resending ? "Sending verification email…" : "Resend verification email"}
                      </button>
                    )}
                  </div>
                )}

                {resendMessage && (
                  <div className="flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-100">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
                    <span>{resendMessage}</span>
                  </div>
                )}

                <Button
                  type="submit"
                  size="lg"
                  className="w-full"
                  disabled={submitting || !isConfigured}
                >
                  {submitting ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      {isSignUp ? "Creating account…" : "Signing in…"}
                    </>
                  ) : isSignUp ? (
                    "Create Account"
                  ) : (
                    "Sign In"
                  )}
                </Button>
              </form>

              <p className="mt-5 text-center text-xs text-slate-400">
                {isSignUp ? "Already have an account? " : "Don't have an account? "}
                <Link
                  to={isSignUp ? "/login" : "/signup"}
                  state={location.state}
                  className="font-semibold text-teal-400 hover:text-teal-300"
                >
                  {isSignUp ? "Sign In" : "Create Account"}
                </Link>
              </p>
            </>
          )}
        </Card>

        <div className="flex items-center justify-center gap-5 text-xs text-slate-400">
          <Link to="/" className="inline-flex items-center gap-1 hover:text-white">
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            Home
          </Link>
          <Link to="/scanner" className="hover:text-teal-300">
            Use Scanner without account
          </Link>
        </div>
      </div>
    </div>
  );
}
