interface BrandLogoProps {
  showTagline?: boolean;
  compact?: boolean;
}

export function BrandLogo({ showTagline = false, compact = false }: BrandLogoProps) {
  return (
    <div className="inline-flex items-center gap-2.5">
      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-teal-500/40 bg-navy-900 text-teal-400">
        <svg
          viewBox="0 0 24 24"
          className="h-[18px] w-[18px]"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M12 2L4 5.5v6c0 5.1 3.4 9.5 8 10.5 4.6-1 8-5.4 8-10.5v-6L12 2z" />
          <path d="M9 12l2 2 4-4" />
        </svg>
      </div>
      {!compact && (
        <div className="flex flex-col leading-tight">
          <span className="text-sm font-bold tracking-tight text-white">
            Phish<span className="text-teal-400">Guard</span>
          </span>
          {showTagline && (
            <span className="font-mono text-[10px] font-medium tracking-wider text-slate-500 uppercase">
              Don&apos;t Trust. Verify.
            </span>
          )}
        </div>
      )}
    </div>
  );
}
