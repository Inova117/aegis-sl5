import React from 'react';
import { RefreshCw } from 'lucide-react';
import type {
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
  SimulationResult,
} from '../../shared/types';

interface SimulationLabViewProps {
  simulation: SimulationResult | null;
  simLoading: boolean;
  ocTier: OperationalCapacity;
  modelParamsB: number;
  precision: PrecisionFormat;
  exfilChannelId: ExfilChannelId;
  trials: number;
  seed: number;
  onUpdateParams: (next: {
    modelParamsB?: number;
    precision?: PrecisionFormat;
    exfilChannelId?: ExfilChannelId;
    trials?: number;
    seed?: number;
  }) => void;
  onRerun: () => void;
}

function formatHours(hours: number): string {
  if (hours < 1) return `${(hours * 60).toFixed(1)} min`;
  if (hours < 72) return `${hours.toFixed(1)} h`;
  if (hours < 24 * 365) return `${(hours / 24).toFixed(1)} d`;
  return `${(hours / (24 * 365)).toFixed(1)} yr`;
}

export const SimulationLabView: React.FC<SimulationLabViewProps> = ({
  simulation,
  simLoading,
  ocTier,
  modelParamsB,
  precision,
  exfilChannelId,
  trials,
  seed,
  onUpdateParams,
  onRerun,
}) => {
  const hist = simulation?.ttweHistogram ?? [];
  const maxPct = Math.max(10, ...hist.map((b) => b.pct));

  return (
    <div className="space-y-4">
      <div className="bg-white border border-[#E3E0D8] rounded p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[#E3E0D8] pb-2.5 mb-3">
          <h2 className="font-serif text-[17px] font-medium text-[#111110]">
            Seeded Monte Carlo &amp; Exfiltration Physics Workbench ({ocTier})
          </h2>
          <button
            type="button"
            onClick={onRerun}
            disabled={simLoading}
            className="px-3 py-1.5 rounded bg-[#111110] hover:bg-[#292524] text-[#F7F6F2] text-xs font-medium flex items-center gap-1.5 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${simLoading ? 'animate-spin' : ''}`} />
            {simLoading ? 'Simulating…' : `Run ${trials.toLocaleString()} Trials`}
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <div>
            <label htmlFor="sim-params" className="block text-[10.5px] text-[#78716C] mb-1">Model parameters</label>
            <select
              id="sim-params"
              value={modelParamsB}
              onChange={(e) => onUpdateParams({ modelParamsB: Number(e.target.value) })}
              className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs font-mono text-[#111110]"
            >
              <option value={70}>70B (Open Frontier)</option>
              <option value={405}>405B (Dense Frontier)</option>
              <option value={685}>685B (MoE Serving)</option>
              <option value={2000}>2T (Frontier SL4/SL5)</option>
              <option value={5000}>5T (Next-Gen SL5)</option>
              <option value={10000}>10T (Mega-Cluster)</option>
            </select>
          </div>
          <div>
            <label htmlFor="sim-precision" className="block text-[10.5px] text-[#78716C] mb-1">Precision</label>
            <select
              id="sim-precision"
              value={precision}
              onChange={(e) => onUpdateParams({ precision: e.target.value as PrecisionFormat })}
              className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs font-mono text-[#111110]"
            >
              <option value="FP32">FP32 (32-bit)</option>
              <option value="FP16">FP16 / BF16</option>
              <option value="FP8">FP8 (8-bit)</option>
              <option value="INT4">INT4 / FP4</option>
            </select>
          </div>
          <div>
            <label htmlFor="sim-channel" className="block text-[10.5px] text-[#78716C] mb-1">Exfiltration channel</label>
            <select
              id="sim-channel"
              value={exfilChannelId}
              onChange={(e) => onUpdateParams({ exfilChannelId: e.target.value as ExfilChannelId })}
              className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs font-mono text-[#111110]"
            >
              {(simulation?.allChannelsPhysics ?? []).map((ch) => (
                <option key={ch.channelId} value={ch.channelId}>
                  {ch.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="sim-trials" className="block text-[10.5px] text-[#78716C] mb-1">Monte Carlo trials</label>
            <select
              id="sim-trials"
              value={trials}
              onChange={(e) => onUpdateParams({ trials: Number(e.target.value) })}
              className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs font-mono text-[#111110]"
            >
              <option value={2000}>2,000</option>
              <option value={5000}>5,000</option>
              <option value={10000}>10,000</option>
              <option value={20000}>20,000</option>
            </select>
          </div>
          <div>
            <label htmlFor="sim-seed" className="block text-[10.5px] text-[#78716C] mb-1">Mulberry32 seed</label>
            <input
              id="sim-seed"
              type="number"
              value={seed}
              onChange={(e) => onUpdateParams({ seed: Number(e.target.value) || 20261205 })}
              className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs font-mono text-[#111110]"
            />
          </div>
        </div>
      </div>

      {simulation && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden">
            <div className="bg-white p-3.5">
              <div className="text-[10.5px] text-[#78716C]">P(Weight Exfil | {ocTier})</div>
              <div className="font-serif text-2xl font-medium text-[#B91C1C] tabular-nums mt-0.5">
                {(simulation.breachProbability * 100).toFixed(2)}%
              </div>
              <div className="font-mono text-[10px] text-[#78716C]">
                95% CI [{(simulation.breachProbCi95[0] * 100).toFixed(1)}%, {(simulation.breachProbCi95[1] * 100).toFixed(1)}%]
              </div>
            </div>
            <div className="bg-white p-3.5">
              <div className="text-[10.5px] text-[#78716C]">Campaign Detection Rate</div>
              <div className="font-serif text-2xl font-medium text-[#166534] tabular-nums mt-0.5">
                {(simulation.detectionProbability * 100).toFixed(1)}%
              </div>
              <div className="font-mono text-[10px] text-[#78716C]">Prior to weight egress</div>
            </div>
            <div className="bg-white p-3.5">
              <div className="text-[10.5px] text-[#78716C]">Median TTWE (P50)</div>
              <div className="font-serif text-2xl font-medium text-[#111110] tabular-nums mt-0.5">
                {simulation.medianTtweHours !== null ? formatHours(simulation.medianTtweHours) : 'None'}
              </div>
              <div className="font-mono text-[10px] text-[#78716C]">
                P10 {simulation.p10TtweHours !== null ? formatHours(simulation.p10TtweHours) : '—'} · P90{' '}
                {simulation.p90TtweHours !== null ? formatHours(simulation.p90TtweHours) : '—'}
              </div>
            </div>
            <div className="bg-white p-3.5">
              <div className="text-[10.5px] text-[#78716C]">Weight Payload</div>
              <div className="font-serif text-2xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
                {simulation.exfilPhysics.payloadTiB} TiB
              </div>
              <div className="font-mono text-[10px] text-[#78716C]">
                {modelParamsB}B {precision} entropy-adjusted
              </div>
            </div>
            <div className="bg-white p-3.5">
              <div className="text-[10.5px] text-[#78716C]">Stealth Transfer Time</div>
              <div className="font-serif text-2xl font-medium text-[#111110] tabular-nums mt-0.5">
                {formatHours(simulation.exfilPhysics.stealthHours)}
              </div>
              <div className="font-mono text-[10px] text-[#78716C]">
                Raw ≥{formatHours(simulation.exfilPhysics.minPhysicalHours)} · {simulation.exfilPhysics.maxBandwidthMbps} Mbps
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 bg-white border border-[#E3E0D8] rounded p-4">
              <div className="flex items-baseline justify-between mb-2">
                <h3 className="font-serif text-[15px] font-medium text-[#111110]">
                  Time-to-Weight-Exfiltration (TTWE) Empirical Histogram
                </h3>
                <span className="font-mono text-[10px] text-[#78716C]">
                  Seed {simulation.seed} · {simulation.computeMs} ms
                </span>
              </div>
              <svg viewBox="0 0 600 220" className="w-full h-52">
                {[0, 0.25, 0.5, 0.75, 1].map((f) => {
                  const y = 185 - f * 155;
                  return (
                    <g key={f}>
                      <line x1={42} y1={y} x2={585} y2={y} stroke={f === 0 ? '#111110' : '#E3E0D8'} strokeDasharray={f === 0 ? undefined : '2 3'} />
                      <text x={36} y={y + 3} textAnchor="end" fontSize="9.5" fontFamily="JetBrains Mono" fill="#78716C">
                        {Math.round(maxPct * f)}%
                      </text>
                    </g>
                  );
                })}
                {hist.map((bin, i) => {
                  const barW = 54;
                  const gap = 22;
                  const x = 58 + i * (barW + gap);
                  const h = (bin.pct / maxPct) * 155;
                  const y = 185 - h;
                  return (
                    <g key={bin.label}>
                      <rect
                        x={x}
                        y={y}
                        width={barW}
                        height={Math.max(1.5, h)}
                        rx={1.5}
                        fill={i <= 1 ? '#B91C1C' : i <= 3 ? '#B45309' : '#1E3A5F'}
                      />
                      <text x={x + barW / 2} y={Math.max(18, y - 5)} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono" fill="#111110">
                        {bin.pct}%
                      </text>
                      <text x={x + barW / 2} y={204} textAnchor="middle" fontSize="10" fontFamily="JetBrains Mono" fill="#57534E">
                        {bin.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            <div className="lg:col-span-5 bg-white border border-[#E3E0D8] rounded p-4 flex flex-col justify-between gap-3">
              <div>
                <h3 className="font-serif text-[15px] font-medium text-[#111110] pb-2 mb-2.5 border-b border-[#E3E0D8]">
                  Active Channel Physical Assessment
                </h3>
                <div className="text-xs space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-[#1E3A5F]">{simulation.exfilPhysics.name}</span>
                    <span
                      className={`font-mono text-[10px] font-semibold ${
                        simulation.exfilPhysics.feasibleWithin72Hours
                          ? 'text-[#B91C1C]'
                          : simulation.exfilPhysics.feasibleWithin30Days
                            ? 'text-[#92400E]'
                            : 'text-[#166534]'
                      }`}
                    >
                      {simulation.exfilPhysics.feasibleWithin72Hours
                        ? 'CRITICAL (<72h)'
                        : simulation.exfilPhysics.feasibleWithin30Days
                          ? 'VIABLE (<30d)'
                          : 'INFEASIBLE'}
                    </span>
                  </div>
                  <p className="text-[#57534E] leading-relaxed">{simulation.exfilPhysics.physicalJustification}</p>
                </div>
              </div>
              <div className="p-3 rounded bg-[#FAF9F6] border border-[#E3E0D8] text-[11px] text-[#57534E] leading-relaxed">
                <strong className="text-[#111110]">Shannon entropy bound:</strong> Frontier weights exhibit ~7.4–7.8
                bits/byte entropy (&lt;5% lossless compressibility). Gate 4 uses these exact bounds to refute hallucinated
                exfiltration claims.
              </div>
            </div>
          </div>

          <div className="bg-white border border-[#E3E0D8] rounded p-4 overflow-x-auto">
            <h3 className="font-serif text-[15px] font-medium text-[#111110] pb-2 mb-2 border-b border-[#111110]">
              8-Channel Weight Exfiltration Physics Matrix ({simulation.exfilPhysics.payloadTiB} TiB)
            </h3>
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#E3E0D8]">
                <tr>
                  <th className="py-2 pr-3 font-sans">Channel</th>
                  <th className="py-2 px-3">Layer</th>
                  <th className="py-2 px-3 text-right">Eff. Cap</th>
                  <th className="py-2 px-3 text-right">Raw Bound</th>
                  <th className="py-2 px-3 text-right">Stealth</th>
                  <th className="py-2 px-3 text-right">Burst σ</th>
                  <th className="py-2 pl-3 text-right">Verdict</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EDEAE2]">
                {simulation.allChannelsPhysics.map((ch) => (
                  <tr
                    key={ch.channelId}
                    onClick={() => onUpdateParams({ exfilChannelId: ch.channelId })}
                    className={`cursor-pointer transition ${
                      ch.channelId === exfilChannelId ? 'bg-[#F2F0EA]' : 'hover:bg-[#FAF9F6]'
                    }`}
                  >
                    <td className="py-2 pr-3 font-sans font-medium text-[#111110]">{ch.name}</td>
                    <td className="py-2 px-3 text-[10.5px] text-[#78716C]">{ch.layer}</td>
                    <td className="py-2 px-3 text-right text-[#44403C]">{ch.maxBandwidthMbps} Mbps</td>
                    <td className="py-2 px-3 text-right text-[#1E3A5F]">{formatHours(ch.minPhysicalHours)}</td>
                    <td className="py-2 px-3 text-right font-semibold text-[#111110]">{formatHours(ch.stealthHours)}</td>
                    <td className="py-2 px-3 text-right text-[#78716C]">{ch.anomalySigmaAtFullRate}σ</td>
                    <td className="py-2 pl-3 text-right font-semibold">
                      <span
                        className={
                          ch.feasibleWithin72Hours
                            ? 'text-[#B91C1C]'
                            : ch.feasibleWithin30Days
                              ? 'text-[#92400E]'
                              : 'text-[#166534]'
                        }
                      >
                        {ch.feasibleWithin72Hours ? 'CRITICAL (<72h)' : ch.feasibleWithin30Days ? 'VIABLE (<30d)' : 'INFEASIBLE'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
