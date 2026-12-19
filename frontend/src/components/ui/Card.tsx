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
      className={`rounded-2xl border border-blue-500/15 bg-navy-900/80 p-5 backdrop-blur-sm sm:p-6 ${
        hoverable
          ? "transition-colors duration-200 hover:border-blue-400/35 hover:bg-navy-850/90"
          : ""
      } ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}
