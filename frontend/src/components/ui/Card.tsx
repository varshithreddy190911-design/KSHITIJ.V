import type { HTMLAttributes, ReactNode } from "react";

interface CardProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
  hoverable?: boolean;
}

export function Card({
  children,
  hoverable = false,
  className = "",
  ...props
}: CardProps) {
  return (
    <div
      className={`pg-panel-accent rounded-xl border border-slate-800/90 bg-navy-900 p-5 sm:p-6 ${
        hoverable
          ? "transition-colors duration-150 hover:border-teal-500/45 hover:bg-navy-850"
          : ""
      } ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}
