import React, { useRef } from 'react';
import { Download } from 'lucide-react';
import type { BenchmarkReport } from '../../../shared/types';
import { exportMonographSvg } from './svgExport';

interface AblationChartsProps {
  report: BenchmarkReport;
}

const VIOLATION_LABELS: Record<string, string> = {
  FABRICATED_ID: 'Fabricated CVE / ATLAS ID',
  UNGROUNDED_NO_CITATION: 'Zero-Citation Claim',
  TAXONOMY_LAYER_MISMATCH: 'Cross-Layer Taxon Mismatch',
  IMPOSSIBLE_TOPOLOGY: 'Impossible Graph Hop / Node',
  EXFIL_PHYSICS_VIOLATION: 'Exfiltration Physics Violation',
  NON_MONOTONIC_PROBABILITY: 'Non-Monotonic Chain Prob',
  OC_OVERCONFIDENCE: 'RAND OC Overconfidence',
};

export const AblationCharts: React.FC<AblationChartsProps> = ({ report }) => {
  const ablationSvgRef = useRef<SVGSVGElement | null>(null);
  const brierSvgRef = useRef<SVGSVGElement | null>(null);
  const gateMatrixSvgRef = useRef<SVGSVGElement | null>(null);

  const pipelines = report.pipelines;
  const offlinePipelines = pipelines.slice(0, 3);
  const gateMatrix = report.gateRejectionMatrix ?? [];

  // Financial Times / RAND Monograph Editorial Colors
  const barColors = ['#C4BFB6', '#B45309', '#1E3A5F'];

  const ciChartGroups = [
    {
      label: 'Citation Prec.',
      getVal: (p: BenchmarkReport['pipelines'][number]) => ({
        val: p.citationPrecision,
        low: p.citationPrecisionCi95.ciLow,
        high: p.citationPrecisionCi95.ciHigh,
      }),
    },
    {
      label: 'Halluc. Catch',
      getVal: (p: BenchmarkReport['pipelines'][number]) => ({
        val: p.hallucinationRejectionRate,
        low: p.hallucinationRejectionCi95.ciLow,
        high: p.hallucinationRejectionCi95.ciHigh,
      }),
    },
    {
      label: 'Topo Valid',
      getVal: (p: BenchmarkReport['pipelines'][number]) => ({
        val: p.topologicalValidityRate,
        low: p.topologicalValidityRate,
        high: p.topologicalValidityRate,
      }),
    },
    {
      label: 'Physics Acc',
      getVal: (p: BenchmarkReport['pipelines'][number]) => ({
        val: p.physicsBoundAccuracy,
        low: p.physicsBoundAccuracy,
        high: p.physicsBoundAccuracy,
      }),
    },
    {
      label: '1−Brier Skill',
      getVal: (p: BenchmarkReport['pipelines'][number]) => ({
        val: Number(((1 - p.brierScore) * 100).toFixed(1)),
        low: Number(((1 - p.brierScoreCi95.ciHigh) * 100).toFixed(1)),
        high: Number(((1 - p.brierScoreCi95.ciLow) * 100).toFixed(1)),
      }),
    },
  ];

  const maxBrierScale = Math.max(0.38, ...pipelines.map((p) => p.brierScoreCi95.ciHigh + 0.03));

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      {/* FIGURE 1: Grouped Bar Chart with 95% Bootstrap CI Whiskers */}
      <div className="xl:col-span-6 bg-white border border-[#E3E0D8] rounded p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2.5 mb-2 border-b border-[#E3E0D8]">
          <div>
            <span className="font-mono text-[10px] uppercase tracking-wider text-[#78716C]">Figure 1</span>
            <h3 className="font-serif text-[15px] font-medium text-[#111110]">
              Structural Ablation with 95% Bootstrap CI Whiskers
            </h3>
          </div>
          <div className="flex items-center gap-1.5 font-mono text-[10px]">
            <button
              type="button"
              onClick={() => exportMonographSvg(ablationSvgRef.current, 'aegis-fig1-ablation-ci95', 'svg')}
              className="px-2 py-0.5 rounded border border-[#E3E0D8] bg-[#FAF9F6] hover:border-[#111110] text-[#44403C] flex items-center gap-1"
            >
              <Download className="w-2.5 h-2.5" /> SVG
            </button>
            <button
              type="button"
              onClick={() => exportMonographSvg(ablationSvgRef.current, 'aegis-fig1-ablation-ci95', 'png')}
              className="px-2 py-0.5 rounded border border-[#1E3A5F] text-[#1E3A5F] hover:bg-[#1E3A5F] hover:text-white flex items-center gap-1 transition"
            >
              <Download className="w-2.5 h-2.5" /> PNG 2×
            </button>
          </div>
        </div>

        <svg ref={ablationSvgRef} viewBox="0 0 620 286" className="w-full h-68">
          <g transform="translate(46, 16)" fontFamily="JetBrains Mono" fontSize="9.5">
            <rect x={0} y={-7} width={10} height={10} rx={1} fill="#C4BFB6" />
            <text x={15} y={1} fill="#57534E">L1: Lexical (No Gates)</text>
            <rect x={165} y={-7} width={10} height={10} rx={1} fill="#B45309" />
            <text x={180} y={1} fill="#92400E">L2: BM25 RAG + ID</text>
            <rect x={315} y={-7} width={10} height={10} rx={1} fill="#1E3A5F" />
            <text x={330} y={1} fill="#1E3A5F" fontWeight="600">L3: AEGIS-SL5 6-Gate</text>
            <line x1={485} y1={-2} x2={505} y2={-2} stroke="#111110" strokeWidth={1.5} />
            <text x={510} y={1} fill="#57534E">95% CI</text>
          </g>

          {[0, 25, 50, 75, 100].map((v) => {
            const y = 232 - (v / 100) * 168;
            return (
              <g key={v}>
                <line
                  x1={44}
                  y1={y}
                  x2={602}
                  y2={y}
                  stroke={v === 0 ? '#111110' : '#E3E0D8'}
                  strokeDasharray={v === 0 ? undefined : '2 3'}
                />
                <text x={37} y={y + 3} textAnchor="end" fontSize="9.5" fontFamily="JetBrains Mono" fill="#78716C">
                  {v}%
                </text>
              </g>
            );
          })}

          {ciChartGroups.map((grp, gIdx) => {
            const groupX = 62 + gIdx * 108;
            return (
              <g key={grp.label}>
                {offlinePipelines.map((pipe, pIdx) => {
                  const { val, low, high } = grp.getVal(pipe);
                  const h = (val / 100) * 168;
                  const x = groupX + pIdx * 26;
                  const y = 232 - h;
                  const yLow = 232 - (low / 100) * 168;
                  const yHigh = 232 - (high / 100) * 168;
                  const hasWhisker = high - low > 0.5;
                  const topAnchorY = hasWhisker ? Math.min(y, yHigh) : y;
                  const labelY = Math.max(42, topAnchorY - 8);
                  return (
                    <g key={pipe.pipelineId}>
                      <rect x={x} y={y} width={21} height={Math.max(1.5, h)} rx={1.5} fill={barColors[pIdx]} />
                      {hasWhisker && (
                        <g stroke="#111110" strokeWidth={1.3}>
                          <line x1={x + 10.5} y1={yHigh} x2={x + 10.5} y2={yLow} />
                          <line x1={x + 6} y1={yHigh} x2={x + 15} y2={yHigh} />
                          <line x1={x + 6} y1={yLow} x2={x + 15} y2={yLow} />
                        </g>
                      )}
                      <text
                        x={x + 10.5}
                        y={labelY}
                        textAnchor="middle"
                        fontSize="8.5"
                        fontFamily="JetBrains Mono"
                        fill="#111110"
                      >
                        {Math.round(val)}
                      </text>
                    </g>
                  );
                })}
                <text
                  x={groupX + 36}
                  y={252}
                  textAnchor="middle"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono"
                  fill="#57534E"
                >
                  {grp.label}
                </text>
              </g>
            );
          })}
          <text x={320} y={274} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono" fill="#78716C">
            N = 24 Frontier AI DC Scenarios · 1,000× Seeded Percentile Bootstrap 95% CI (Non-Circular Oracle)
          </text>
        </svg>
      </div>

      {/* FIGURE 2 + FIGURE 3 */}
      <div className="xl:col-span-6 bg-white border border-[#E3E0D8] rounded p-4 flex flex-col gap-4">
        <div>
          <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2 mb-1.5 border-b border-[#E3E0D8]">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-[#78716C]">Figure 2</span>
              <h3 className="font-serif text-[15px] font-medium text-[#111110]">
                Brier Calibration Error (Lower ↓ is Better) — 95% CI Forest Plot
              </h3>
            </div>
            <div className="flex items-center gap-1.5 font-mono text-[10px]">
              <button
                type="button"
                onClick={() => exportMonographSvg(brierSvgRef.current, 'aegis-fig2-brier-ci95', 'svg')}
                className="px-2 py-0.5 rounded border border-[#E3E0D8] bg-[#FAF9F6] hover:border-[#111110] text-[#44403C] flex items-center gap-1"
              >
                <Download className="w-2.5 h-2.5" /> SVG
              </button>
              <button
                type="button"
                onClick={() => exportMonographSvg(brierSvgRef.current, 'aegis-fig2-brier-ci95', 'png')}
                className="px-2 py-0.5 rounded border border-[#1E3A5F] text-[#1E3A5F] hover:bg-[#1E3A5F] hover:text-white flex items-center gap-1 transition"
              >
                <Download className="w-2.5 h-2.5" /> PNG 2×
              </button>
            </div>
          </div>

          <svg ref={brierSvgRef} viewBox="0 0 600 130" className="w-full h-32">
            {[0, 0.1, 0.2, 0.3, 0.38].map((tick) => {
              const x = 165 + (tick / maxBrierScale) * 400;
              return (
                <g key={tick}>
                  <line x1={x} y1={12} x2={x} y2={102} stroke="#E3E0D8" strokeDasharray="2 3" />
                  <text x={x} y={118} textAnchor="middle" fontSize="9" fontFamily="JetBrains Mono" fill="#78716C">
                    {tick.toFixed(2)}
                  </text>
                </g>
              );
            })}

            {pipelines.slice(0, 5).map((p, idx) => {
              const y = 26 + idx * 27;
              const xMean = 165 + (p.brierScore / maxBrierScale) * 400;
              const xLow = 165 + (p.brierScoreCi95.ciLow / maxBrierScale) * 400;
              const xHigh = 165 + (p.brierScoreCi95.ciHigh / maxBrierScale) * 400;
              const color = p.pipelineId.includes('aegis')
                ? '#166534'
                : p.pipelineId === 'bm25_rag_id_check'
                  ? '#B45309'
                  : '#57534E';
              const shortName =
                p.pipelineId === 'lexical_no_gates'
                  ? 'L1: Lexical (No Gates)'
                  : p.pipelineId === 'bm25_rag_id_check'
                    ? 'L2: BM25 RAG + ID'
                    : p.pipelineId === 'aegis_6gate_deterministic'
                      ? 'L3: AEGIS 6-Gate'
                      : p.pipelineName.slice(0, 22);

              return (
                <g key={p.pipelineId}>
                  <text x={156} y={y + 3.5} textAnchor="end" fontSize="9.5" fontFamily="JetBrains Mono" fill={color} fontWeight={p.pipelineId.includes('aegis') ? '600' : '400'}>
                    {shortName}
                  </text>
                  <line x1={xLow} y1={y} x2={xHigh} y2={y} stroke={color} strokeWidth={2} />
                  <line x1={xLow} y1={y - 5} x2={xLow} y2={y + 5} stroke={color} strokeWidth={1.5} />
                  <line x1={xHigh} y1={y - 5} x2={xHigh} y2={y + 5} stroke={color} strokeWidth={1.5} />
                  <circle cx={xMean} cy={y} r={4.2} fill={color} stroke="#FFFFFF" strokeWidth={1.2} />
                  <text x={xHigh + 8} y={y + 3} fontSize="8.8" fontFamily="JetBrains Mono" fill="#111110">
                    {p.brierScore.toFixed(4)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div className="border-t border-[#E3E0D8] pt-3">
          <div className="flex flex-wrap items-baseline justify-between gap-2 mb-1.5">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-[#78716C]">Figure 3</span>
              <h3 className="font-serif text-[15px] font-medium text-[#111110]">
                Adversarial Rejection Matrix by Gate (G1–G6 vs. RAG-Only)
              </h3>
            </div>
            <div className="flex items-center gap-1.5 font-mono text-[10px]">
              <button
                type="button"
                onClick={() => exportMonographSvg(gateMatrixSvgRef.current, 'aegis-fig3-gate-matrix', 'svg')}
                className="px-2 py-0.5 rounded border border-[#E3E0D8] bg-[#FAF9F6] hover:border-[#111110] text-[#44403C] flex items-center gap-1"
              >
                <Download className="w-2.5 h-2.5" /> SVG
              </button>
              <button
                type="button"
                onClick={() => exportMonographSvg(gateMatrixSvgRef.current, 'aegis-fig3-gate-matrix', 'png')}
                className="px-2 py-0.5 rounded border border-[#1E3A5F] text-[#1E3A5F] hover:bg-[#1E3A5F] hover:text-white flex items-center gap-1 transition"
              >
                <Download className="w-2.5 h-2.5" /> PNG 2×
              </button>
            </div>
          </div>

          <svg ref={gateMatrixSvgRef} viewBox="0 0 600 172" className="w-full h-40">
            <text x={8} y={14} fontSize="9" fontFamily="JetBrains Mono" fill="#78716C">VIOLATION CLASS</text>
            <text x={250} y={14} textAnchor="middle" fontSize="9" fontFamily="JetBrains Mono" fill="#92400E">L2 RAG-ONLY</text>
            <text x={365} y={14} textAnchor="middle" fontSize="9" fontFamily="JetBrains Mono" fill="#166534">L3 AEGIS 6-GATE</text>
            <text x={500} y={14} textAnchor="middle" fontSize="9" fontFamily="JetBrains Mono" fill="#1E3A5F">CATCHING GATE</text>
            <line x1={6} y1={21} x2={594} y2={21} stroke="#111110" strokeWidth={0.9} />

            {gateMatrix.map((row, idx) => {
              const y = 38 + idx * 19;
              const ragPct = Math.round((row.ragCaught / Math.max(1, row.totalCases)) * 100);
              const aegisPct = Math.round((row.aegisCaught / Math.max(1, row.totalCases)) * 100);
              return (
                <g key={row.violationType} fontFamily="JetBrains Mono" fontSize="9.2">
                  {idx > 0 && <line x1={6} y1={y - 13} x2={594} y2={y - 13} stroke="#EDEAE2" strokeWidth={0.7} />}
                  <text x={8} y={y} fill="#111110">
                    {VIOLATION_LABELS[row.violationType] ?? row.violationType}
                  </text>
                  <text x={250} y={y} textAnchor="middle" fill={ragPct === 100 ? '#166534' : '#B91C1C'} fontWeight={ragPct === 100 ? '500' : '600'}>
                    {row.ragCaught}/{row.totalCases} ({ragPct}%)
                  </text>
                  <text x={365} y={y} textAnchor="middle" fontWeight="600" fill="#166534">
                    {row.aegisCaught}/{row.totalCases} ({aegisPct}%)
                  </text>
                  <text x={500} y={y} textAnchor="middle" fill="#1E3A5F">
                    {row.primaryCatchingGate}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </div>
    </div>
  );
};
