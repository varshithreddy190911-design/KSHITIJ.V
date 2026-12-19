import { ArrowLeft, ShieldQuestion } from "lucide-react";
import { Link } from "react-router-dom";
import { Card } from "../components/ui/Card";

export function NotFoundPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-navy-950 px-4">
      <Card className="max-w-md text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-blue-500/25 bg-blue-500/10 text-sky-400">
          <ShieldQuestion className="h-6 w-6" aria-hidden="true" />
        </div>
        <h1 className="mt-4 text-2xl font-bold text-white">Page not found</h1>
        <p className="mt-2 text-sm text-slate-400">
          That route does not exist in PhishGuard. Return to the landing page or dashboard.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <Link
            to="/"
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 px-4 py-2 text-sm font-semibold text-white"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Home
          </Link>
          <Link
            to="/scanner"
            className="inline-flex items-center rounded-xl border border-sky-400/35 bg-blue-500/15 px-4 py-2 text-sm font-semibold text-sky-200 hover:bg-blue-500/25"
          >
            Scanner
          </Link>
          <Link
            to="/dashboard"
            className="inline-flex items-center rounded-xl border border-blue-500/25 px-4 py-2 text-sm font-semibold text-slate-200 hover:bg-navy-850"
          >
            Dashboard
          </Link>
        </div>
      </Card>
    </div>
  );
}
