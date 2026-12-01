import type { ReactNode } from "react";
import type { VerdictTone } from "../../types/api";
import { cn } from "../../utils/cn";
import { mapToneBadgeClasses } from "../../utils/format";

export interface BadgeProps {
  tone?: VerdictTone | string;
  children: ReactNode;
  className?: string;
}

export function Badge({ tone = "neutral", children, className }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 text-xs font-semibold tracking-wide",
        mapToneBadgeClasses(tone),
        className
      )}
    >
      {children}
    </span>
  );
}
