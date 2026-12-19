import { AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import { Link } from "react-router-dom";
import { BrandLogo } from "../components/layout/BrandLogo";
import { Card } from "../components/ui/Card";
import { useAuth } from "../context/AuthContext";

/**
 * Landing target for Supabase email verification links.
 * Relies on Supabase SDK `detectSessionInUrl: true` to complete session exchange.
 */
export function AuthCallbackPage() {
  const { user, loading } = useAuth();

  return (
    <div className="pg-grid-bg flex min-h-screen flex-col items-center justify-center bg-navy-950 px-4 py-10 text-slate-100">
      <div className="w-full max-w-md space-y-5 text-center">
        <div className="flex justify-center">
          <Link to="/" aria-label="PhishGuard Home">
            <BrandLogo showTagline />
          </Link>
        </div>

        <Card className="border-blue-400/25 bg-navy-900/95">
          {loading ? (
            <div className="space-y-3 py-4" role="status" aria-live="polite">
              <Loader2 className="mx-auto h-8 w-8 animate-spin text-sky-400" aria-hidden="true" />
              <h1 className="text-lg font-bold text-white">Verifying your email…</h1>
              <p className="text-xs text-slate-400">
                Please wait while Supabase confirms your session.
              </p>
            </div>
          ) : user ? (
            <div className="space-y-4 py-2">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
                <CheckCircle2 className="h-6 w-6" aria-hidden="true" />
              </div>
              <h1 className="text-xl font-bold text-white">Email verified</h1>
              <p className="text-sm text-slate-300">
                Your account (<span className="font-semibold text-white">{user.email}</span>) is
                ready to use.
              </p>
              <Link
                to="/dashboard"
                className="inline-flex items-center justify-center rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-blue-900/40 hover:from-blue-500 hover:to-sky-400"
              >
                Go to Dashboard
              </Link>
            </div>
          ) : (
            <div className="space-y-4 py-2">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-amber-500/35 bg-amber-500/15 text-amber-300">
                <AlertCircle className="h-6 w-6" aria-hidden="true" />
              </div>
              <h1 className="text-xl font-bold text-white">Verification link processed</h1>
              <p className="text-sm text-slate-300">
                If your link was valid, you can now sign in with your email and password. If the
                link expired, sign in or request a fresh verification email.
              </p>
              <Link
                to="/login"
                className="inline-flex items-center justify-center rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-5 py-2.5 text-sm font-semibold text-white"
              >
                Continue to Sign In
              </Link>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
