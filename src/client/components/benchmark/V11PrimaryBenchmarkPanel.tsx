import React from 'react';
import type { GeneralizationSuiteViewData, V10BenchmarkViewData } from '../../api';

interface V11PrimaryBenchmarkPanelProps {
  v10: V10BenchmarkViewData;
  generalization?: GeneralizationSuiteViewData | null;
}

export const V11PrimaryBenchmarkPanel: React.FC<V11PrimaryBenchmarkPanelProps> = ({ v10, generalization }) => {
  const l1 = v10.ablationModes.find((m) => m.modeId === 'L1_REGEX_ONLY');
  const l2 = v10.ablationModes.find((m) => m.modeId === 'L2_COMPOSITIONAL_6GATE');
  const l3 = v10.ablationModes.find((m) => m.modeId === 'L3_LOCAL_DEBERTA_NLI_6GATE');
  const l4 = v10.ablationModes.find((m) => m.modeId === 'L4_HYBRID_NLI_6GATE');
  const best = l4 ?? l2;

  return (
    <section
      id="v11-primary-benchmark"
      aria-labelledby="v11-primary-heading"
      className="bg-white border border-[#E3E0D8] rounded p-4 space-y-4"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2.5 border-b border-[#E3E0D8]">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-wider text-[#1E3A5F]">
            Primary Evaluation · Sentence-Level DeBERTa-v3-base FEVER/ANLI NLI + NVD CVSS/CPE
          </div>
          <h3 id="v11-primary-heading" className="font-serif text-[17px] font-medium text-[#111110] mt-0.5">
            Table 1. Structured Stress &amp; Paraphrase Ablation Suite (n={v10.totalClaims}) &amp; Production Generalization Probes
          </h3>
        </div>
        <div className="font-mono text-[10px] text-[#78716C]">
          SHA-256 {v10.datasetSha256.slice(0, 12)}… · Model: <code className="text-[#1E3A5F]">{v10.localNliModelId}</code>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden">
        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">L4 Production Hybrid (n={v10.totalClaims})</div>
          <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
            {best ? `${best.recallPct}% Rec · F1 ${best.f1Score}%` : '—'}
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            {best
              ? `FPR ${best.falsePositiveRatePct}% [${best.falsePositiveRateCi95[0]}–${best.falsePositiveRateCi95[1]}%] · ${best.meanLatencyMs} ms`
              : ''}
          </div>
        </div>

        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">L2 Symbolic + CVSS/CPE Only</div>
          <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
            {l2 ? `${l2.recallPct}% Rec · F1 ${l2.f1Score}%` : '—'}
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            {l2 ? `FPR ${l2.falsePositiveRatePct}% · ${l2.meanLatencyMs} ms/claim` : ''}
          </div>
        </div>

        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">L3 Pure Local DeBERTa-FEVER-ANLI</div>
          <div className="font-serif text-xl font-medium text-[#0F766E] tabular-nums mt-0.5">
            {l3 ? `${l3.recallPct}% Rec · FPR ${l3.falsePositiveRatePct}%` : 'Click API /v10'}
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            {l3 ? `Prec ${l3.precisionPct}% · vs L1 Regex ${l1?.recallPct ?? 0}% Rec` : 'Local ONNX FEVER/ANLI'}
          </div>
        </div>

        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">Production Generalization Probes (36)</div>
          <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
            {generalization ? `${generalization.recallPct}% Rec · ${generalization.falsePositiveRatePct}% FPR` : 'Live Pipeline'}
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            {generalization
              ? `F1 ${generalization.f1Score}% · Double/Incidental Neg + CVSS/CPE`
              : 'GET /api/benchmark/generalization'}
          </div>
        </div>
      </div>

      {/* 5-Way Head-to-Head Ablation Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs font-mono">
          <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#111110]">
            <tr>
              <th className="py-2 pr-3 font-sans">Verifier Architecture (n={v10.totalClaims}: {v10.trueClaims} True, {v10.falseClaims} False)</th>
              <th className="py-2 px-2 text-right">Precision [95% CI]</th>
              <th className="py-2 px-2 text-right">Recall [95% CI]</th>
              <th className="py-2 px-2 text-right">F1</th>
              <th className="py-2 px-2 text-right">FPR ↓ [95% CI]</th>
              <th className="py-2 pl-2 text-right">Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#EDEAE2]">
            {v10.ablationModes.map((row) => {
              const isHybrid = row.modeId === 'L4_HYBRID_NLI_6GATE';
              return (
                <tr key={row.modeId} className={isHybrid ? 'bg-[#F0FDF4]/60 font-semibold' : 'hover:bg-[#FAF9F6]'}>
                  <td className={`py-2 pr-3 font-sans ${isHybrid ? 'text-[#166534]' : 'text-[#111110]'}`}>
                    {row.label}
                  </td>
                  <td className="py-2 px-2 text-right whitespace-nowrap">
                    {row.precisionPct}%{' '}
                    <span className="text-[10px] font-normal text-[#78716C]">
                      [{row.precisionCi95[0]}–{row.precisionCi95[1]}]
                    </span>
                  </td>
                  <td className={`py-2 px-2 text-right whitespace-nowrap ${isHybrid ? 'text-[#166534]' : 'text-[#1E3A5F]'}`}>
                    {row.recallPct}%{' '}
                    <span className="text-[10px] font-normal text-[#78716C]">
                      [{row.recallCi95[0]}–{row.recallCi95[1]}]
                    </span>
                  </td>
                  <td className="py-2 px-2 text-right text-[#1E3A5F]">{row.f1Score}%</td>
                  <td className="py-2 px-2 text-right whitespace-nowrap text-[#92400E]">
                    {row.falsePositiveRatePct}%{' '}
                    <span className="text-[10px] font-normal text-[#78716C]">
                      [{row.falsePositiveRateCi95[0]}–{row.falsePositiveRateCi95[1]}]
                    </span>
                  </td>
                  <td className="py-2 pl-2 text-right text-[#57534E]">{row.meanLatencyMs.toFixed(2)} ms</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <p className="text-[11px] text-[#57534E] leading-relaxed">
        <strong className="text-[#111110]">Provenance Disclosure:</strong> The n={v10.totalClaims} suite is a structured,
        hash-committed developer-constructed stress &amp; paraphrase ablation benchmark (not an external blind benchmark).
        Residual Hybrid errors: FN <code className="font-mono text-[#B91C1C]">{v10.hybridMissedFalseIds.join(', ') || 'none'}</code> ·
        FP <code className="font-mono text-[#92400E]">{v10.hybridFalsePositiveIds.join(', ') || 'none'}</code>. Independent
        held-out public-advisory metrics appear directly below in Table 2.
      </p>
    </section>
  );
};
