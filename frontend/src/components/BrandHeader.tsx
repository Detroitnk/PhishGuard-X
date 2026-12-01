import type { ReactNode } from "react";

export function PhishGuardShieldLogo({ size = 40 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="pgxLogoGrad" x1="8" y1="6" x2="40" y2="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1760E8" />
          <stop offset="100%" stopColor="#071B50" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="44" height="44" rx="14" fill="#DCE9FF" />
      <path
        d="M24 8L37 13.5V23.2C37 31.3 31.5 38.4 24 40.8C16.5 38.4 11 31.3 11 23.2V13.5L24 8Z"
        fill="url(#pgxLogoGrad)"
      />
      <circle cx="24" cy="23" r="6.5" stroke="#DCE9FF" strokeWidth="2" />
      <path
        d="M24 14.5V17.5M24 28.5V31.5M15.5 23H18.5M29.5 23H32.5"
        stroke="#93C5FD"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <circle cx="24" cy="23" r="2.3" fill="#FFFFFF" />
    </svg>
  );
}

export function HeroShieldEmblem() {
  return (
    <svg
      width="68"
      height="68"
      viewBox="0 0 72 72"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="mx-auto"
    >
      <defs>
        <linearGradient id="pgxHeroGrad" x1="12" y1="8" x2="60" y2="64" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1760E8" />
          <stop offset="100%" stopColor="#071B50" />
        </linearGradient>
      </defs>
      <circle cx="36" cy="36" r="34" fill="#DCE9FF" stroke="#BBD2FF" strokeWidth="1.5" />
      <path
        d="M36 13L54 20.5V34.2C54 45.6 46.4 55.6 36 59C25.6 55.6 18 45.6 18 34.2V20.5L36 13Z"
        fill="url(#pgxHeroGrad)"
      />
      <path
        d="M28.5 35.5L33.5 40.5L44.5 29.5"
        stroke="#FFFFFF"
        strokeWidth="3.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-[#C7D2FE] bg-[#F8F9FF] px-6 py-10 text-center">
      {icon && <div className="mb-3 text-[#1760E8]">{icon}</div>}
      <h3 className="text-base font-bold text-[#071B50]">{title}</h3>
      <p className="mt-1 max-w-md text-sm text-[#51607E]">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
