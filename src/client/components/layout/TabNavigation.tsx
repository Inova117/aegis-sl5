import React, { useRef } from 'react';
import type { HealthResponse } from '../../api';

export type ActiveTab = 'ops' | 'auditor' | 'merkle' | 'simulation' | 'optimizer' | 'corpus' | 'benchmark';

export const NAV_TABS: Array<{ id: ActiveTab; label: string; shortcut: string }> = [
  { id: 'ops', label: 'Attack Graph Ops', shortcut: '1' },
  { id: 'auditor', label: '6-Gate Auditor', shortcut: '2' },
  { id: 'merkle', label: 'Verify Receipt', shortcut: '3' },
  { id: 'simulation', label: 'Monte Carlo & Physics', shortcut: '4' },
  { id: 'optimizer', label: 'SL5 Optimizer', shortcut: '5' },
  { id: 'corpus', label: 'Intel Corpus', shortcut: '6' },
  { id: 'benchmark', label: 'Benchmark & NLI Ablation', shortcut: '7' },
];

interface TabNavigationProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  health: HealthResponse | null;
}

export const TabNavigation: React.FC<TabNavigationProps> = ({ activeTab, onSelectTab, health }) => {
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleKeyDown = (e: React.KeyboardEvent, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % NAV_TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + NAV_TABS.length) % NAV_TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = NAV_TABS.length - 1;

    if (nextIdx !== null) {
      e.preventDefault();
      onSelectTab(NAV_TABS[nextIdx].id);
      tabRefs.current[nextIdx]?.focus();
    }
  };

  return (
    <nav
      aria-label="AEGIS-SL5 workspace views"
      className="bg-[#FAF9F6] border-t border-[#E3E0D8] w-full overflow-hidden"
    >
      <div className="max-w-[1600px] mx-auto px-4 sm:px-5 flex items-center justify-between gap-4">
        <div
          role="tablist"
          aria-label="Primary analytical modules"
          className="flex items-center gap-4 sm:gap-5 overflow-x-auto min-w-0 flex-1 py-0.5"
        >
          {NAV_TABS.map((item, idx) => {
            const active = activeTab === item.id;
            return (
              <button
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                type="button"
                role="tab"
                id={`tab-${item.id}`}
                aria-selected={active}
                aria-controls={`panel-${item.id}`}
                tabIndex={active ? 0 : -1}
                key={item.id}
                onClick={() => onSelectTab(item.id)}
                onKeyDown={(e) => handleKeyDown(e, idx)}
                className={`py-2 text-xs whitespace-nowrap border-b-2 shrink-0 transition ${
                  active
                    ? 'border-[#111110] text-[#111110] font-semibold'
                    : 'border-transparent text-[#57534E] hover:text-[#111110]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        {health && (
          <div className="hidden xl:flex items-center gap-2 font-mono text-[10px] text-[#78716C] shrink-0">
            <span className="w-1.5 h-1.5 rounded-full bg-[#166534]" aria-hidden="true" />
            <span>SHA-256 {health.corpusMerkleRoot.slice(0, 10)}…</span>
            <span aria-hidden="true">·</span>
            <span>
              {health.recordCounts.atlasTechniques} ATLAS · {health.recordCounts.attackTechniques} ATT&amp;CK ·{' '}
              {health.recordCounts.cisaKevs} KEV
            </span>
            <span aria-hidden="true">·</span>
            <span>SQLite WAL</span>
          </div>
        )}
      </div>
    </nav>
  );
};
