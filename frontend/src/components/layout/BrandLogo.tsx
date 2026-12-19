import { ShieldCheck } from "lucide-react";

interface BrandLogoProps {
  showTagline?: boolean;
  compact?: boolean;
}

export function BrandLogo({ showTagline = false, compact = false }: BrandLogoProps) {
  return (
    <div className="inline-flex items-center gap-2.5">
      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-sky-400/30 bg-gradient-to-br from-blue-600/30 to-sky-400/15 text-sky-300 shadow-inner shadow-sky-400/20">
        <ShieldCheck className="h-5 w-5" aria-hidden="true" />
      </div>
      {!compact && (
        <div className="flex flex-col leading-tight">
          <span className="text-base font-bold tracking-tight text-white">
            Phish<span className="text-sky-400">Guard</span>
          </span>
          {showTagline && (
            <span className="text-[11px] font-medium tracking-wide text-slate-400">
              Don&apos;t Trust. Verify.
            </span>
          )}
        </div>
      )}
    </div>
  );
}
