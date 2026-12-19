import { Home, LogIn, LogOut, Menu, User, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import { APP_NAV_ITEMS } from "../../config/navigation";
import { useAuth } from "../../context/AuthContext";
import { Badge } from "../ui/Badge";
import { BrandLogo } from "./BrandLogo";

interface AppShellProps {
  title: string;
  subtitle?: string;
  children: ReactNode;
}

export function AppShell({ title, subtitle, children }: AppShellProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  async function handleSignOut() {
    setLoggingOut(true);
    try {
      await signOut();
      setSidebarOpen(false);
      navigate("/login");
    } finally {
      setLoggingOut(false);
    }
  }

  const renderNavLinks = (onNavigate?: () => void) => (
    <nav className="flex flex-col gap-1" aria-label="Workspace navigation">
      {APP_NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            onClick={onNavigate}
            className={({ isActive }) =>
              `group flex items-center justify-between gap-2 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors ${
                isActive
                  ? "border border-blue-400/30 bg-blue-500/15 text-white"
                  : "border border-transparent text-slate-300 hover:bg-navy-850 hover:text-white"
              }`
            }
          >
            <span className="flex items-center gap-2.5 truncate">
              <Icon className="h-4 w-4 shrink-0 text-sky-400/90" aria-hidden="true" />
              <span className="truncate">{item.label}</span>
            </span>
            {item.status === "planned" && (
              <span className="shrink-0 rounded-md border border-slate-700 bg-navy-950 px-1.5 py-0.5 text-[10px] font-semibold text-slate-400">
                P{item.phase}
              </span>
            )}
          </NavLink>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      {/* Mobile drawer backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-xs lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar (fixed on desktop, slide-over on mobile) */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-72 flex-col border-r border-blue-500/15 bg-navy-900/95 backdrop-blur-md transition-transform duration-200 lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-blue-500/15 px-5">
          <Link to="/" onClick={() => setSidebarOpen(false)} aria-label="Back to landing page">
            <BrandLogo showTagline />
          </Link>
          <button
            type="button"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white lg:hidden"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-3 py-4">
          <p className="mb-2 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Security Workspace
          </p>
          {renderNavLinks(() => setSidebarOpen(false))}
        </div>

        <div className="space-y-3 border-t border-blue-500/15 p-4">
          {/* Account status / logout */}
          {user ? (
            <div className="rounded-xl border border-blue-500/20 bg-navy-950/90 p-3">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <User className="h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
                <span className="truncate font-medium" title={user.email ?? undefined}>
                  {user.email}
                </span>
              </div>
              <button
                type="button"
                onClick={() => void handleSignOut()}
                disabled={loggingOut}
                className="mt-2.5 flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-navy-900 px-3 py-1.5 text-xs font-semibold text-slate-200 transition-colors hover:border-rose-400/40 hover:text-rose-200 disabled:opacity-50"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                {loggingOut ? "Signing out…" : "Log Out"}
              </button>
            </div>
          ) : (
            <Link
              to="/login"
              onClick={() => setSidebarOpen(false)}
              className="flex items-center justify-center gap-1.5 rounded-xl border border-blue-400/30 bg-blue-500/10 px-3 py-2 text-xs font-semibold text-sky-200 transition-colors hover:bg-blue-500/20"
            >
              <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
              Sign In / Create Account
            </Link>
          )}

          <div className="rounded-xl border border-blue-500/20 bg-navy-950/80 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-white">Phase 4 · Active</span>
              <Badge variant="warning">Heuristic</Badge>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Items marked <span className="font-mono text-slate-300">P5–P7</span> are planned for
              upcoming phases and clearly labeled.
            </p>
            <Link
              to="/"
              className="mt-3 inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:text-sky-300"
            >
              <Home className="h-3.5 w-3.5" aria-hidden="true" />
              Return to Landing Page
            </Link>
          </div>
        </div>
      </aside>

      {/* Main content area */}
      <div className="flex min-h-screen flex-col lg:pl-72">
        <header className="sticky top-0 z-30 flex min-h-16 items-center justify-between gap-4 border-b border-blue-500/15 bg-navy-950/85 px-4 py-3 backdrop-blur-md sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-blue-500/20 bg-navy-900 text-slate-200 lg:hidden"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open sidebar"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-white sm:text-xl">{title}</h1>
              {subtitle && <p className="text-xs text-slate-400 sm:text-sm">{subtitle}</p>}
            </div>
          </div>

          <div className="hidden items-center gap-2 sm:flex">
            <Badge variant="planned">Don&apos;t Trust. Verify.</Badge>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
