import { ArrowRight, LogOut, Menu, X } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";
import { BrandLogo } from "./BrandLogo";

export function Navbar() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  async function handleSignOut() {
    setLoggingOut(true);
    try {
      await signOut();
      setMobileOpen(false);
      navigate("/");
    } finally {
      setLoggingOut(false);
    }
  }

  return (
    <header className="sticky top-0 z-40 border-b border-blue-500/15 bg-navy-950/85 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <Link to="/" className="shrink-0" aria-label="PhishGuard Home">
          <BrandLogo showTagline />
        </Link>

        <nav className="hidden items-center gap-6 text-sm font-medium text-slate-300 md:flex" aria-label="Primary">
          <Link to="/scanner" className="font-semibold text-sky-300 transition-colors hover:text-white">
            Scanner
          </Link>
          <Link to="/url-checker" className="font-semibold text-sky-300 transition-colors hover:text-white">
            URL Checker
          </Link>
          <Link to="/screenshot" className="font-semibold text-sky-300 transition-colors hover:text-white">
            Screenshot
          </Link>
          <Link to="/crowdshield" className="font-semibold text-sky-300 transition-colors hover:text-white">
            CrowdShield
          </Link>
          <a href="#capabilities" className="transition-colors hover:text-white">
            Capabilities
          </a>
          <a href="#roadmap" className="transition-colors hover:text-white">
            Roadmap
          </a>
          <a href="#india-safety" className="transition-colors hover:text-white">
            Safety Helplines
          </a>
        </nav>

        <div className="hidden items-center gap-3 md:flex">
          {user ? (
            <>
              <button
                type="button"
                onClick={() => void handleSignOut()}
                disabled={loggingOut}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-slate-700 bg-navy-900 px-3 py-2 text-xs font-semibold text-slate-200 hover:border-slate-500 hover:text-white disabled:opacity-50"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                {loggingOut ? "Signing out…" : "Log Out"}
              </button>
              <Link
                to="/dashboard"
                className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-blue-900/40 transition-all hover:from-blue-500 hover:to-sky-400"
              >
                Open Dashboard
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
            </>
          ) : (
            <>
              <Link
                to="/login"
                className="rounded-xl px-3 py-2 text-sm font-semibold text-slate-200 transition-colors hover:text-white"
              >
                Sign In
              </Link>
              <Link
                to="/dashboard"
                className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-blue-900/40 transition-all hover:from-blue-500 hover:to-sky-400"
              >
                Open Dashboard
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
            </>
          )}
        </div>

        <button
          type="button"
          className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-blue-500/20 bg-navy-900 text-slate-200 md:hidden"
          onClick={() => setMobileOpen((prev) => !prev)}
          aria-expanded={mobileOpen}
          aria-label="Toggle navigation menu"
        >
          {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {mobileOpen && (
        <div className="border-t border-blue-500/15 bg-navy-950 px-4 py-4 md:hidden">
          <div className="flex flex-col gap-3 text-sm font-medium text-slate-200">
            <Link
              to="/scanner"
              onClick={() => setMobileOpen(false)}
              className="rounded-lg px-2 py-2 font-semibold text-sky-300 hover:bg-navy-900"
            >
              Scam Scanner (Mock Mode)
            </Link>
            <Link
              to="/url-checker"
              onClick={() => setMobileOpen(false)}
              className="rounded-lg px-2 py-2 font-semibold text-sky-300 hover:bg-navy-900"
            >
              URL Checker (Zero-Fetch)
            </Link>
            <Link
              to="/screenshot"
              onClick={() => setMobileOpen(false)}
              className="rounded-lg px-2 py-2 font-semibold text-sky-300 hover:bg-navy-900"
            >
              Screenshot Scanner (Local OCR)
            </Link>
            <Link
              to="/crowdshield"
              onClick={() => setMobileOpen(false)}
              className="rounded-lg px-2 py-2 font-semibold text-sky-300 hover:bg-navy-900"
            >
              CrowdShield (Community)
            </Link>
            <a href="#capabilities" onClick={() => setMobileOpen(false)} className="rounded-lg px-2 py-2 hover:bg-navy-900">
              Capabilities
            </a>
            <a href="#scam-dna" onClick={() => setMobileOpen(false)} className="rounded-lg px-2 py-2 hover:bg-navy-900">
              Scam DNA
            </a>
            <a href="#roadmap" onClick={() => setMobileOpen(false)} className="rounded-lg px-2 py-2 hover:bg-navy-900">
              Roadmap
            </a>
            <a href="#india-safety" onClick={() => setMobileOpen(false)} className="rounded-lg px-2 py-2 hover:bg-navy-900">
              Safety Helplines
            </a>

            {user ? (
              <>
                <Link
                  to="/dashboard"
                  onClick={() => setMobileOpen(false)}
                  className="mt-2 inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-4 py-2.5 font-semibold text-white"
                >
                  Open Dashboard
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
                <button
                  type="button"
                  onClick={() => void handleSignOut()}
                  disabled={loggingOut}
                  className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-700 px-4 py-2.5 font-semibold text-slate-200 hover:bg-navy-900"
                >
                  <LogOut className="h-4 w-4" aria-hidden="true" />
                  {loggingOut ? "Signing out…" : "Log Out"}
                </button>
              </>
            ) : (
              <>
                <Link
                  to="/login"
                  onClick={() => setMobileOpen(false)}
                  className="mt-2 inline-flex items-center justify-center rounded-xl border border-blue-400/30 px-4 py-2.5 font-semibold text-slate-100 hover:bg-navy-900"
                >
                  Sign In
                </Link>
                <Link
                  to="/dashboard"
                  onClick={() => setMobileOpen(false)}
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-4 py-2.5 font-semibold text-white"
                >
                  Open Dashboard
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
              </>
            )}
          </div>
        </div>
      )}
    </header>
  );
}
