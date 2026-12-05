import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, Check } from 'lucide-react';
import type { OperationalCapacity, OptimizationResult, ParetoPortfolioPoint } from '../../shared/types';
import { api } from '../api';

interface OptimizerViewProps {
  architectureId: string;
  ocTier: OperationalCapacity;
  onApplyPortfolio: (controlIds: string[]) => void;
}

export const OptimizerView: React.FC<OptimizerViewProps> = ({ architectureId, ocTier, onApplyPortfolio }) => {
  const [maxBudgetM, setMaxBudgetM] = useState(12.5);
  const [maxOverheadPct, setMaxOverheadPct] = useState(6.0);
  const [result, setResult] = useState<OptimizationResult | null>(null);
  const [selectedPointIdx, setSelectedPointIdx] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);

  const runOptimizer = useCallback(
    async (budgetM: number, overhead: number) => {
      setLoading(true);
      try {
        const res = await api.optimize({
          architectureId,
          ocTier,
          maxBudgetUsd: Math.round(budgetM * 1_000_000),
          maxGpuOverheadPct: overhead,
        });
        setResult(res);
        const recIdx = res.paretoFrontier.findIndex((p) => p.isRecommended);
        setSelectedPointIdx(recIdx >= 0 ? recIdx : res.paretoFrontier.length - 1);
      } finally {
        setLoading(false);
      }
    },
    [architectureId, ocTier],
  );

  useEffect(() => {
    void runOptimizer(12.5, 6.0);
  }, [runOptimizer]);

  const frontier = result?.paretoFrontier ?? [];
  const activePoint: ParetoPortfolioPoint | null =
    selectedPointIdx !== null && frontier[selectedPointIdx]
      ? frontier[selectedPointIdx]
      : result?.recommended ?? null;

  const maxCostChart = Math.max(1_000_000, ...frontier.map((p) => p.totalCostUsd), maxBudgetM * 1_000_000);
  const maxRiskChart = Math.max(0.15, result?.baselineBreachProb ?? 0.8, ...frontier.map((p) => p.monteCarloBreachProb));

  const mapX = (costUsd: number) => 58 + (costUsd / maxCostChart) * 510;
  const mapY = (risk: number) => 220 - (risk / maxRiskChart) * 185;
  const polylinePoints = frontier.map((p) => `${mapX(p.totalCostUsd)},${mapY(p.monteCarloBreachProb)}`).join(' ');

  return (
    <div className="space-y-4">
      <div className="bg-white border border-[#E3E0D8] rounded p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[#E3E0D8] pb-2.5 mb-3">
          <h2 className="font-serif text-[17px] font-medium text-[#111110]">
            Exact Stackelberg / Pareto SL5 Defense Portfolio Optimizer ({ocTier})
          </h2>
          <button
            type="button"
            onClick={() => void runOptimizer(maxBudgetM, maxOverheadPct)}
            disabled={loading}
            className="px-3.5 py-1.5 rounded bg-[#111110] hover:bg-[#292524] text-[#F7F6F2] text-xs font-medium disabled:opacity-50"
          >
            {loading ? 'Solving 2^N Portfolios…' : 'Solve Exact Frontier'}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div>
            <div className="flex items-center justify-between text-xs mb-1.5">
              <span className="text-[#57534E]">Annualized security budget cap</span>
              <span className="font-mono font-semibold text-[#111110]">${maxBudgetM.toFixed(1)}M / yr</span>
            </div>
            <input
              type="range"
              min={1.0}
              max={24.0}
              step={0.5}
              value={maxBudgetM}
              onChange={(e) => setMaxBudgetM(Number(e.target.value))}
              onMouseUp={() => void runOptimizer(maxBudgetM, maxOverheadPct)}
              onTouchEnd={() => void runOptimizer(maxBudgetM, maxOverheadPct)}
              className="w-full accent-[#1E3A5F]"
            />
            <div className="flex justify-between text-[10px] font-mono text-[#78716C]">
              <span>$1M (SL3)</span>
              <span>$12M (SL4/SL5)</span>
              <span>$24M (Full SL5)</span>
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between text-xs mb-1.5">
              <span className="text-[#57534E]">Maximum GPU training throughput overhead</span>
              <span className="font-mono font-semibold text-[#111110]">≤ {maxOverheadPct.toFixed(1)}%</span>
            </div>
            <input
              type="range"
              min={0.5}
              max={10.0}
              step={0.5}
              value={maxOverheadPct}
              onChange={(e) => setMaxOverheadPct(Number(e.target.value))}
              onMouseUp={() => void runOptimizer(maxBudgetM, maxOverheadPct)}
              onTouchEnd={() => void runOptimizer(maxBudgetM, maxOverheadPct)}
              className="w-full accent-[#1E3A5F]"
            />
            <div className="flex justify-between text-[10px] font-mono text-[#78716C]">
              <span>0.5%</span>
              <span>5.0% (GPU CC viable)</span>
              <span>10.0%</span>
            </div>
          </div>
        </div>
      </div>

      {result && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-white border border-[#E3E0D8] rounded p-4">
            <div className="flex items-baseline justify-between mb-2">
              <h3 className="font-serif text-[15px] font-medium text-[#111110]">
                Cost vs. {ocTier} Breach Probability Pareto Frontier
              </h3>
              <span className="font-mono text-[10px] text-[#78716C]">
                {result.evaluatedPortfoliosCount.toLocaleString()} portfolios · {result.computeMs} ms
              </span>
            </div>

            <svg viewBox="0 0 600 265" className="w-full h-64">
              {[0, 0.25, 0.5, 0.75, 1].map((f) => {
                const y = 220 - f * 185;
                return (
                  <g key={f}>
                    <line x1={58} y1={y} x2={572} y2={y} stroke={f === 0 ? '#111110' : '#E3E0D8'} strokeDasharray={f === 0 ? undefined : '2 3'} />
                    <text x={50} y={y + 3} textAnchor="end" fontSize="9.5" fontFamily="JetBrains Mono" fill="#78716C">
                      {Math.round(maxRiskChart * f * 100)}%
                    </text>
                  </g>
                );
              })}

              {[0, 0.25, 0.5, 0.75, 1].map((f) => (
                <text key={f} x={58 + f * 510} y={240} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono" fill="#78716C">
                  ${((maxCostChart * f) / 1e6).toFixed(1)}M
                </text>
              ))}

              <text x={315} y={258} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono" fill="#57534E">
                ANNUALIZED DEFENSE PORTFOLIO COST (USD)
              </text>

              <line
                x1={58}
                y1={mapY(result.baselineBreachProb)}
                x2={572}
                y2={mapY(result.baselineBreachProb)}
                stroke="#B91C1C"
                strokeOpacity={0.55}
                strokeDasharray="4 4"
              />
              <text x={570} y={mapY(result.baselineBreachProb) - 5} textAnchor="end" fontSize="9" fontFamily="JetBrains Mono" fill="#B91C1C">
                Unprotected baseline: {(result.baselineBreachProb * 100).toFixed(1)}%
              </text>

              {frontier.length > 1 && (
                <polyline points={polylinePoints} fill="none" stroke="#1E3A5F" strokeWidth={2} />
              )}

              {frontier.map((pt, idx) => {
                const cx = mapX(pt.totalCostUsd);
                const cy = mapY(pt.monteCarloBreachProb);
                const isSelected = idx === selectedPointIdx;
                const ptKey = `${pt.totalCostUsd}-${pt.controlIds.join(',')}`;
                return (
                  // biome-ignore lint/a11y/useSemanticElements: SVG interactive data point cannot use HTML button
                  <g
                    key={ptKey}
                    role="button"
                    tabIndex={0}
                    aria-label={`Select portfolio ${pt.achievedSecurityLevel} costing $${(pt.totalCostUsd / 1e6).toFixed(2)}M`}
                    onClick={() => setSelectedPointIdx(idx)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedPointIdx(idx);
                      }
                    }}
                    className="cursor-pointer"
                  >
                    {pt.isRecommended && (
                      <circle cx={cx} cy={cy} r={10} fill="none" stroke="#166534" strokeWidth={1.3} strokeDasharray="3 2" />
                    )}
                    <circle
                      cx={cx}
                      cy={cy}
                      r={isSelected ? 6 : 4.2}
                      fill={pt.isRecommended ? '#166534' : isSelected ? '#1E3A5F' : '#FFFFFF'}
                      stroke={pt.isRecommended ? '#166534' : '#1E3A5F'}
                      strokeWidth={1.8}
                    />
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="xl:col-span-5 bg-white border border-[#E3E0D8] rounded p-4 flex flex-col justify-between gap-3">
            {activePoint && (
              <>
                <div className="space-y-3">
                  <div className="flex items-baseline justify-between border-b border-[#E3E0D8] pb-2">
                    <h3 className="font-serif text-[15px] font-medium text-[#111110]">
                      {activePoint.isRecommended ? 'Globally Optimal SL5 Portfolio' : 'Selected Pareto Point'}
                    </h3>
                    <span className="font-mono text-xs font-semibold text-[#166534]">
                      {activePoint.achievedSecurityLevel}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden">
                    <div className="p-2.5 bg-white">
                      <div className="text-[10px] text-[#78716C]">Breach probability</div>
                      <div className="font-serif text-xl font-medium text-[#166534] tabular-nums">
                        {(activePoint.monteCarloBreachProb * 100).toFixed(2)}%
                      </div>
                      <div className="font-mono text-[10px] text-[#57534E]">−{activePoint.riskReductionPct}% vs baseline</div>
                    </div>
                    <div className="p-2.5 bg-white">
                      <div className="text-[10px] text-[#78716C]">Annual cost · GPU tax</div>
                      <div className="font-serif text-xl font-medium text-[#111110] tabular-nums">
                        ${(activePoint.totalCostUsd / 1e6).toFixed(2)}M
                      </div>
                      <div className="font-mono text-[10px] text-[#57534E]">{activePoint.totalGpuOverheadPct}% overhead</div>
                    </div>
                  </div>

                  <div>
                    <div className="text-[11px] text-[#78716C] mb-1.5">
                      Selected controls ({activePoint.controlIds.length})
                    </div>
                    <ul className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded max-h-48 overflow-y-auto text-xs">
                      {activePoint.controlNames.length > 0 ? (
                        activePoint.controlNames.map((name, i) => (
                          <li key={activePoint.controlIds[i]} className="px-3 py-1.5 flex items-center gap-2 text-[#111110]">
                            <Check className="w-3.5 h-3.5 text-[#166534] shrink-0" />
                            <span>{name}</span>
                          </li>
                        ))
                      ) : (
                        <li className="px-3 py-2 text-[#78716C] font-mono">Zero controls at $0 cost point.</li>
                      )}
                    </ul>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => onApplyPortfolio(activePoint.controlIds)}
                  className="w-full py-2 px-4 rounded bg-[#166534] hover:bg-[#14532D] text-white text-xs font-medium flex items-center justify-center gap-2 transition"
                >
                  Apply Optimal Controls to Digital Twin <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
