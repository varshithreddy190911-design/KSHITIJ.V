import { ArrowLeft, ShieldQuestion } from "lucide-react";
import { Link } from "react-router-dom";
import { Card } from "../components/ui/Card";

export function NotFoundPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-navy-950 px-4">
      <Card className="max-w-md border-slate-800 bg-navy-900 text-center">
        <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg border border-slate-700 bg-navy-950 text-teal-400">
          <ShieldQuestion className="h-5 w-5" aria-hidden="true" />
        </div>
        <h1 className="mt-4 text-xl font-bold text-white">Page not found</h1>
        <p className="mt-2 text-sm text-slate-400">
          That route does not exist in PhishGuard. Return to the landing page or dashboard.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-2.5">
          <Link
            to="/"
            className="inline-flex items-center gap-2 rounded-lg border border-teal-400/60 bg-teal-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-teal-400"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Home
          </Link>
          <Link
            to="/scanner"
            className="inline-flex items-center rounded-lg border border-teal-400/35 bg-teal-500/10 px-4 py-2 text-sm font-semibold text-teal-200 hover:bg-teal-500/20"
          >
            Scanner
          </Link>
          <Link
            to="/dashboard"
            className="inline-flex items-center rounded-lg border border-slate-700 px-4 py-2 text-sm font-semibold text-slate-200 hover:bg-navy-850"
          >
            Dashboard
          </Link>
        </div>
      </Card>
    </div>
  );
}
