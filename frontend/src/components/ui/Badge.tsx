import type { HTMLAttributes, ReactNode } from "react";

type BadgeVariant = "info" | "success" | "warning" | "danger" | "neutral" | "planned";

interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
  children: ReactNode;
}

const variantClasses: Record<BadgeVariant, string> = {
  info: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  success: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  danger: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  neutral: "border-slate-600/40 bg-slate-800/70 text-slate-300",
  planned: "border-sky-500/25 bg-sky-500/10 text-sky-300",
};

export function Badge({
  variant = "neutral",
  className = "",
  children,
  ...props
}: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium tracking-wide ${variantClasses[variant]} ${className}`}
      {...props}
    >
      {children}
    </span>
  );
}
