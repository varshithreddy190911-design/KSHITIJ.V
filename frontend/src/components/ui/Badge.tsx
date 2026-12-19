import type { HTMLAttributes, ReactNode } from "react";

type BadgeVariant = "info" | "success" | "warning" | "danger" | "neutral" | "planned";

interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
  children: ReactNode;
}

const variantClasses: Record<BadgeVariant, string> = {
  info: "border-teal-500/35 bg-teal-500/10 text-teal-300",
  success: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  danger: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  neutral: "border-slate-700/80 bg-navy-850 text-slate-300",
  planned: "border-slate-600/70 bg-slate-800/60 text-slate-300",
};

export function Badge({
  variant = "neutral",
  className = "",
  children,
  ...props
}: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium tracking-wide ${variantClasses[variant]} ${className}`}
      {...props}
    >
      {children}
    </span>
  );
}
