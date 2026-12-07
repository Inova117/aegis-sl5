import React from 'react';
import { FileText, Trash2 } from 'lucide-react';
import type { DatacenterArchitecture, OperationalCapacity, SimulationResult } from '../../../shared/types';

interface TopHeaderProps {
  architectures: DatacenterArchitecture[];
  architectureId: string;
  currentArch: DatacenterArchitecture | null;
  ocTier: OperationalCapacity;
  simulation: SimulationResult | null;
  onSelectArchitecture: (id: string) => void;
  onOpenTopologyModal: () => void;
  onDeleteCustomArch: () => void;
  onSelectOcTier: (tier: OperationalCapacity) => void;
  onOpenJudgeDemo: () => void;
}

export const TopHeader: React.FC<TopHeaderProps> = ({
  architectures,
  architectureId,
  currentArch,
  ocTier,
  simulation,
  onSelectArchitecture,
  onOpenTopologyModal,
  onDeleteCustomArch,
  onSelectOcTier,
  onOpenJudgeDemo,
}) => {
  const slInkColor =
    simulation?.achievedSecurityLevel === 'SL5'
      ? 'text-[#166534]'
      : simulation?.achievedSecurityLevel === 'SL4'
        ? 'text-[#1E3A5F]'
        : simulation?.achievedSecurityLevel === 'SL3'
          ? 'text-[#92400E]'
          : 'text-[#B91C1C]';

  return (
    <div className="max-w-[1600px] mx-auto px-4 sm:px-5 py-2 lg:py-0 lg:min-h-[52px] flex flex-wrap lg:flex-nowrap items-center justify-between gap-x-3 gap-y-2">
      {/* Left: Editorial Wordmark with semantic <h1> */}
      <div className="flex items-baseline gap-2 shrink-0">
        <h1 className="font-serif text-[19px] font-semibold tracking-tight text-[#111110] leading-none">
          AEGIS-SL5
        </h1>
        <span className="font-mono text-[10px] text-[#78716C] hidden xl:inline">
          SL1–SL5 Threat Monograph
        </span>
      </div>

      {/* Center: Twin Selector + Edit/Import + OC1-OC5 Hairline Toggle */}
      <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 min-w-0 flex-1 lg:flex-initial justify-start lg:justify-center">
        <select
          aria-label="Select AI datacenter digital twin architecture"
          value={architectureId}
          onChange={(e) => onSelectArchitecture(e.target.value)}
          className="bg-[#FAF9F6] border border-[#D6D3CB] rounded px-2 py-1 text-xs font-medium text-[#111110] min-w-0 w-[180px] sm:w-[200px] lg:w-[220px] xl:w-[270px] truncate"
        >
          {architectures.map((a) => (
            <option key={a.id} value={a.id}>
              {a.isCustom ? `[Custom] ${a.name}` : a.name}
            </option>
          ))}
        </select>

        <button
          type="button"
          onClick={onOpenTopologyModal}
          aria-label="Edit or import custom datacenter topology"
          className="px-2.5 py-1 rounded border border-[#D6D3CB] bg-white hover:border-[#111110] text-[11px] font-medium text-[#44403C] shrink-0 transition"
        >
          Edit / Import
        </button>

        {currentArch?.isCustom && (
          <button
            type="button"
            onClick={onDeleteCustomArch}
            aria-label="Delete custom SQLite topology"
            title="Delete custom SQLite topology"
            className="p-1 text-[#78716C] hover:text-[#B91C1C] shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        )}

        <fieldset
          aria-label="Adversary operational capacity tier OC1 through OC5"
          className="flex items-center border border-[#D6D3CB] rounded overflow-hidden font-mono text-[10.5px] shrink-0 p-0 m-0"
        >
          {(['OC1', 'OC2', 'OC3', 'OC4', 'OC5'] as const).map((tier) => (
            <button
              type="button"
              key={tier}
              aria-pressed={ocTier === tier}
              onClick={() => onSelectOcTier(tier)}
              className={`px-1.5 sm:px-2 py-1 transition border-r last:border-r-0 border-[#E3E0D8] ${
                ocTier === tier
                  ? tier === 'OC5'
                    ? 'bg-[#B91C1C] text-white font-semibold'
                    : 'bg-[#111110] text-white font-semibold'
                  : 'bg-white text-[#57534E] hover:bg-[#F7F6F2]'
              }`}
            >
              {tier}
            </button>
          ))}
        </fieldset>
      </div>

      {/* Right: Inline Telemetry Figures + Solid Charcoal Judge Demo Button */}
      <div className="flex items-center gap-3 shrink-0 ml-auto lg:ml-0">
        {simulation && (
          <div
            aria-live="polite"
            className="hidden lg:flex items-center gap-3 text-xs font-mono"
          >
            <div>
              <span className="text-[#78716C] mr-1">Posture</span>
              <strong className={slInkColor}>
                {simulation.achievedSecurityLevel} ({simulation.slPostureScore})
              </strong>
            </div>
            <span className="h-3.5 w-px bg-[#E3E0D8]" aria-hidden="true" />
            <div>
              <span className="text-[#78716C] mr-1">P(Exfil)</span>
              <strong
                className={
                  simulation.breachProbability > 0.3
                    ? 'text-[#B91C1C]'
                    : simulation.breachProbability > 0.1
                      ? 'text-[#92400E]'
                      : 'text-[#166534]'
                }
              >
                {(simulation.breachProbability * 100).toFixed(2)}%
              </strong>
            </div>
            <span className="h-3.5 w-px bg-[#E3E0D8] hidden xl:inline-block" aria-hidden="true" />
            <div className="hidden xl:block">
              <span className="text-[#78716C] mr-1">TTWE</span>
              <strong className="text-[#111110]">
                {simulation.medianTtweHours !== null ? `${simulation.medianTtweHours.toFixed(0)}h` : 'Blocked'}
              </strong>
            </div>
          </div>
        )}

        <a
          href="/monograph"
          target="_blank"
          rel="noopener noreferrer"
          aria-label="Open standalone printable AEGIS-SL5 research monograph and PDF print view"
          className="px-2.5 py-1.5 rounded border border-[#D6D3CB] bg-white hover:border-[#111110] text-[#111110] text-xs font-medium shrink-0 inline-flex items-center gap-1.5 transition"
        >
          <FileText className="w-3.5 h-3.5 text-[#57534E]" aria-hidden="true" />
          <span>Read Paper / PDF</span>
        </a>

        <button
          type="button"
          onClick={onOpenJudgeDemo}
          aria-label="Open 20-second interactive judge demonstration walkthrough"
          className="px-3 py-1.5 rounded bg-[#111110] hover:bg-[#292524] text-[#F7F6F2] text-xs font-medium shrink-0 transition"
        >
          Run Judge Demo
        </button>
      </div>
    </div>
  );
};
