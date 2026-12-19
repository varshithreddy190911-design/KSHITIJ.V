import { Home, LogIn, LogOut, Menu, User, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import { APP_NAV_ITEMS, type NavItem } from "../../config/navigation";
import { useAuth } from "../../context/AuthContext";
import { Badge } from "../ui/Badge";
import { BrandLogo } from "./BrandLogo";

interface AppShellProps {
  title: string;
  subtitle?: string;
  children: ReactNode;
}

const NAV_GROUPS: { heading: string; routes: string[] }[] = [
  { heading: "Overview", routes: ["/dashboard"] },
  { heading: "Analyzers", routes: ["/scanner", "/url-checker", "/screenshot"] },
  { heading: "Intelligence", routes: ["/crowdshield", "/history"] },
  { heading: "Resources", routes: ["/academy", "/settings"] },
];

export function AppShell({ title, subtitle, children }: AppShellProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  const itemByRoute = new Map<string, NavItem>(APP_NAV_ITEMS.map((item) => [item.to, item]));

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
    <nav className="flex flex-col gap-5" aria-label="Workspace navigation">
      {NAV_GROUPS.map((group) => {
        const items = group.routes
          .map((route) => itemByRoute.get(route))
          .filter((item): item is NavItem => Boolean(item));
        if (items.length === 0) return null;
        return (
          <div key={group.heading}>
            <p className="mb-1.5 px-3 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              {group.heading}
            </p>
            <div className="flex flex-col gap-0.5">
              {items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={onNavigate}
                    className={({ isActive }) =>
                      `group flex items-center justify-between gap-2 border-l-2 px-3 py-1.5 text-[13px] font-medium transition-colors ${
                        isActive
                          ? "border-teal-400 bg-navy-850 text-white"
                          : "border-transparent text-slate-400 hover:bg-navy-850/60 hover:text-slate-100"
                      }`
                    }
                  >
                    <span className="flex items-center gap-2.5 truncate">
                      <Icon
                        className="h-3.5 w-3.5 shrink-0 text-slate-500 transition-colors group-hover:text-teal-400"
                        aria-hidden="true"
                      />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.status === "planned" && (
                      <span className="shrink-0 rounded border border-slate-700/80 bg-navy-950 px-1 py-0.5 font-mono text-[9px] font-medium text-slate-500">
                        P{item.phase}
                      </span>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/75 lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Compact grouped SOC left rail */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-60 flex-col border-r border-slate-800 bg-navy-900 transition-transform duration-200 lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-800 px-3.5">
          <Link to="/" onClick={() => setSidebarOpen(false)} aria-label="Back to landing page">
            <BrandLogo showTagline />
          </Link>
          <button
            type="button"
            className="rounded-md p-1 text-slate-400 hover:bg-navy-850 hover:text-white lg:hidden"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-2 py-4">
          {renderNavLinks(() => setSidebarOpen(false))}
        </div>

        <div className="space-y-2 border-t border-slate-800 p-2.5">
          {user ? (
            <div className="rounded-lg border border-slate-800 bg-navy-950 p-2.5">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <User className="h-3.5 w-3.5 shrink-0 text-teal-400" aria-hidden="true" />
                <span className="truncate font-mono text-[11px]" title={user.email ?? undefined}>
                  {user.email}
                </span>
              </div>
              <button
                type="button"
                onClick={() => void handleSignOut()}
                disabled={loggingOut}
                className="mt-2 flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-50"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                {loggingOut ? "Signing out…" : "Log Out"}
              </button>
            </div>
          ) : (
            <Link
              to="/login"
              onClick={() => setSidebarOpen(false)}
              className="flex items-center justify-center gap-1.5 rounded-lg border border-teal-500/35 bg-teal-500/10 px-3 py-2 text-xs font-semibold text-teal-200 transition-colors hover:bg-teal-500/20"
            >
              <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
              Sign In / Create Account
            </Link>
          )}

          <div className="flex items-center justify-between px-1 pt-0.5 text-[10px] font-mono text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-teal-400" aria-hidden="true" />
              Phase 6 · Active
            </span>
            <Link
              to="/"
              className="inline-flex items-center gap-1 text-slate-400 hover:text-teal-300"
            >
              <Home className="h-3 w-3" aria-hidden="true" />
              Home
            </Link>
          </div>
        </div>
      </aside>

      {/* Main wide console workspace */}
      <div className="flex min-h-screen flex-col lg:pl-60">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-slate-800 bg-navy-950/95 px-4 backdrop-blur-sm sm:px-6 lg:px-7">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-slate-700 bg-navy-900 text-slate-200 lg:hidden"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open sidebar"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="truncate text-sm font-bold tracking-tight text-white sm:text-base">
                {title}
              </h1>
              {subtitle && (
                <p className="hidden truncate font-mono text-[11px] text-slate-500 sm:block">
                  {subtitle}
                </p>
              )}
            </div>
          </div>

          <div className="hidden shrink-0 items-center gap-2 sm:flex">
            <Badge variant="neutral">Don&apos;t Trust. Verify.</Badge>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-5 sm:px-6 lg:px-7">
          {children}
        </main>
      </div>
    </div>
  );
}
