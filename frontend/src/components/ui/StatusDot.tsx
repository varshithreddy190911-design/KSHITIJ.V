type DotTone = "ok" | "warn" | "error" | "idle";

interface StatusDotProps {
  tone: DotTone;
  pulse?: boolean;
}

const toneClasses: Record<DotTone, string> = {
  ok: "bg-emerald-400",
  warn: "bg-amber-400",
  error: "bg-rose-400",
  idle: "bg-slate-400",
};

export function StatusDot({ tone, pulse = false }: StatusDotProps) {
  return (
    <span className="relative inline-flex h-2.5 w-2.5 shrink-0" aria-hidden="true">
      {pulse && (
        <span
          className={`absolute inline-flex h-full w-full animate-ping rounded-full opacity-60 ${toneClasses[tone]}`}
        />
      )}
      <span className={`relative inline-flex h-2.5 w-2.5 rounded-full ${toneClasses[tone]}`} />
    </span>
  );
}
