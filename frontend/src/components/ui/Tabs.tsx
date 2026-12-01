import { useId, type KeyboardEvent, type ReactNode } from "react";
import { cn } from "../../utils/cn";

export interface TabDefinition {
  id: string;
  label: string;
  badge?: string | number;
  content: ReactNode;
}

interface TabsProps {
  tabs: TabDefinition[];
  activeTab: string;
  onChange: (id: string) => void;
  ariaLabel?: string;
}

export function Tabs({ tabs, activeTab, onChange, ariaLabel = "Section tabs" }: TabsProps) {
  const baseId = useId();
  const activeItem = tabs.find((t) => t.id === activeTab) || tabs[0];

  const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (event.key === "ArrowRight") {
      event.preventDefault();
      const next = tabs[(index + 1) % tabs.length];
      onChange(next.id);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      const prev = tabs[(index - 1 + tabs.length) % tabs.length];
      onChange(prev.id);
    }
  };

  return (
    <div>
      <div
        role="tablist"
        aria-label={ariaLabel}
        className="flex flex-wrap gap-1 border-b border-[#E8E7F2] pb-2"
      >
        {tabs.map((tab, idx) => {
          const isSelected = tab.id === activeItem?.id;
          return (
            <button
              key={tab.id}
              role="tab"
              type="button"
              id={`${baseId}-tab-${tab.id}`}
              aria-selected={isSelected}
              aria-controls={`${baseId}-panel-${tab.id}`}
              tabIndex={isSelected ? 0 : -1}
              onKeyDown={(e) => handleKeyDown(e, idx)}
              onClick={() => onChange(tab.id)}
              className={cn(
                "inline-flex items-center gap-2 rounded-full px-3.5 py-1.5 text-sm font-medium transition-colors cursor-pointer",
                isSelected
                  ? "bg-[#DCE9FF] text-[#0B3C9E] font-semibold"
                  : "text-[#51607E] hover:bg-[#F5F6FC] hover:text-[#071B50]"
              )}
            >
              <span>{tab.label}</span>
              {tab.badge !== undefined && (
                <span className="rounded-full bg-white/80 px-2 py-0.5 text-[11px] font-semibold text-[#071B50]">
                  {tab.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {activeItem && (
        <div
          role="tabpanel"
          id={`${baseId}-panel-${activeItem.id}`}
          aria-labelledby={`${baseId}-tab-${activeItem.id}`}
          className="pt-4"
        >
          {activeItem.content}
        </div>
      )}
    </div>
  );
}
