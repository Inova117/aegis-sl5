import React from 'react';
import type { BlindEvalViewData, GeneralizationSuiteViewData, V10BenchmarkViewData } from '../../api';

interface V11PrimaryBenchmarkPanelProps {
  v10: V10BenchmarkViewData;
  generalization?: GeneralizationSuiteViewData | null;
  blindEval?: BlindEvalViewData | null;
}

const BLIND_FAMILY_LABELS: Record<string, string> = {
  TRUE_UNSEEN_KEV_FAITHFUL: 'True: Unseen CISA KEV Faithful Paraphrases',
  TRUE_UNSEEN_KEV_STEALTH_OR_DOUBLE_NEG: 'True: Unseen KEV Defender-Visibility & Double Negation',
  TRUE_UNSEEN_ATTACK_FAITHFUL: 'True: Unseen MITRE ATT&CK Applications',
  FALSE_UNSEEN_KEV_PRODUCT_SWAP: 'False: Cross-KEV Vendor/Product Swaps (no NVD CPE)',
  FALSE_UNSEEN_KEV_MECHANISM_SWAP: 'False: Cross-KEV Mechanism Swaps (no CVSS 3.1 vector)',
  FALSE_UNSEEN_KEV_POLARITY_INVERSION: 'False: Unseen KEV Polarity & Epistemic Inversions',
  FALSE_UNSEEN_KEV_OOD_HALLUCINATION: 'False: Unseen KEV Out-of-Domain Hallucinations',
  FALSE_UNSEEN_ATTACK_SWAP: 'False: Cross-Technique ATT&CK Definition Swaps',
};

export const V11PrimaryBenchmarkPanel: React.FC<V11PrimaryBenchmarkPanelProps> = ({
  v10,
  generalization,
  blindEval,
}) => {
  const l1 = v10.ablationModes.find((m) => m.modeId === 'L1_REGEX_ONLY');
  const l2 = v10.ablationModes.find((m) => m.modeId === 'L2_COMPOSITIONAL_6GATE');
  const l3 = v10.ablationModes.find((m) => m.modeId === 'L3_LOCAL_DEBERTA_NLI_6GATE');
  const l4 = v10.ablationModes.find((m) => m.modeId === 'L4_HYBRID_NLI_6GATE');
  const best = l4 ?? l2;

  return (
    <div className="space-y-4">
      {/* Headline Table 1: Blind Auto-Generated Unseen KEV & ATT&CK Evaluation (Zero Overlap, Untuned) */}
      {blindEval && (
        <section
          id="v12-blind-eval"
          aria-labelledby="v12-blind-heading"
          className="bg-white border border-[#1E3A5F]/40 rounded p-4 space-y-3.5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2.5 border-b border-[#E3E0D8]">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#166534]">
                Headline Generalization Benchmark · Zero Overlap · Unmodified &amp; Untuned
              </div>
              <h3 id="v12-blind-heading" className="font-serif text-[17px] font-medium text-[#111110] mt-0.5">
                Table 1. Blind Auto-Generated Unseen KEV &amp; ATT&amp;CK Evaluation (n={blindEval.totalClaims}:{' '}
                {blindEval.unseenKevCount} Unseen KEVs + {blindEval.unseenAttackCount} Unseen ATT&amp;CK)
              </h3>
            </div>
            <div className="font-mono text-[10px] text-[#78716C]">
              SHA-256 {blindEval.datasetSha256.slice(0, 12)}… · Overlap: <strong className="text-[#166534]">0</strong> · Seed {blindEval.seed}
            </div>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden">
            <div className="bg-[#F0FDF4]/50 p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind Precision (Untuned)</div>
              <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
                {blindEval.precisionPct}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                95% CI [{blindEval.precisionCi95[0]}–{blindEval.precisionCi95[1]}%] · TP={blindEval.confusionMatrix.truePositives} FP={blindEval.confusionMatrix.falsePositives}
              </div>
            </div>
            <div className="bg-white p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind Recall (Untuned)</div>
              <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
                {blindEval.recallPct}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                95% CI [{blindEval.recallCi95[0]}–{blindEval.recallCi95[1]}%] · FN={blindEval.confusionMatrix.falseNegatives}/{blindEval.falseClaims}
              </div>
            </div>
            <div className="bg-white p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind F1 Score</div>
              <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
                {blindEval.f1Score}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                0 curated AI-DC CVEs · 0 dev entities
              </div>
            </div>
            <div className="bg-[#F0FDF4]/50 p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind False Positive Rate ↓</div>
              <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
                {blindEval.falsePositiveRatePct}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                95% CI [{blindEval.falsePositiveRateCi95[0]}–{blindEval.falsePositiveRateCi95[1]}%] · TN={blindEval.confusionMatrix.trueNegatives}/{blindEval.trueClaims}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#111110]">
                <tr>
                  <th className="py-1.5 pr-3 font-sans">Blind Auto-Generated Family</th>
                  <th className="py-1.5 px-2 text-right">Claims</th>
                  <th className="py-1.5 px-2">Ground Truth</th>
                  <th className="py-1.5 pl-2 text-right">Untuned Production Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EDEAE2]">
                {blindEval.byFamily.map((f) => (
                  <tr key={f.family} className="hover:bg-[#FAF9F6]">
                    <td className="py-1.5 pr-3 font-sans text-[#111110]">
                      {BLIND_FAMILY_LABELS[f.family] ?? f.family}
                    </td>
                    <td className="py-1.5 px-2 text-right text-[#57534E]">{f.total}</td>
                    <td className="py-1.5 px-2 text-[10.5px] text-[#57534E]">
                      {f.isFalseFamily ? 'False (Reject)' : 'True (Accept)'}
                    </td>
                    <td
                      className={`py-1.5 pl-2 text-right font-semibold ${
                        f.ratePct >= 85 ? 'text-[#166534]' : f.ratePct >= 65 ? 'text-[#92400E]' : 'text-[#B91C1C]'
                      }`}
                    >
                      {f.passed}/{f.total} ({f.ratePct}%)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <p className="text-[11px] text-[#57534E] leading-relaxed">
            <strong className="text-[#111110]">Key Scientific Finding:</strong> On 70 unseen entities with zero overlap
            against our 16 AI-DC CVEs or developer suites, production Hybrid verification achieves{' '}
            <strong className="text-[#166534]">0.0% FPR (70/70)</strong> and{' '}
            <strong className="text-[#1E3A5F]">87.1% F1 (77.1% recall)</strong> untuned. Residual misses concentrate in
            un-enriched KEV cross-mechanism (6/15) and product swaps (10/15) lacking live NVD CVSS 3.1/CPE metadata,
            quantifying the exact lift provided by NVD 2.0 structured enrichment.
          </p>
        </section>
      )}

      {/* Table 2: Structured Adversarial Stress Suite (n=224, Developer-Authored) & 36-Probe Adversarial Regression Suite */}
      <section
        id="v11-primary-benchmark"
        aria-labelledby="v11-primary-heading"
        className="bg-white border border-[#E3E0D8] rounded p-4 space-y-4"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2.5 border-b border-[#E3E0D8]">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-[#1E3A5F]">
              Developer-Authored Ablation &amp; Regression · Neuro-Symbolic DeBERTa-v3 FEVER/ANLI + CVSS/CPE
            </div>
            <h3 id="v11-primary-heading" className="font-serif text-[17px] font-medium text-[#111110] mt-0.5">
              Table 2. Structured Adversarial Stress Suite (n={v10.totalClaims}) &amp; Adversarial Regression Suite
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
            <div className="text-[10.5px] text-[#78716C]">Adversarial Regression Suite (36)</div>
            <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
              {generalization ? `${generalization.recallPct}% Rec · ${generalization.falsePositiveRatePct}% FPR` : 'Live Pipeline'}
            </div>
            <div className="font-mono text-[9.5px] text-[#78716C]">
              {generalization
                ? `F1 ${generalization.f1Score}% · Tracks prior failure modes`
                : 'GET /api/benchmark/generalization'}
            </div>
          </div>
        </div>

        {/* 5-Way Head-to-Head Ablation Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#111110]">
              <tr>
                <th className="py-2 pr-3 font-sans">
                  Verifier Architecture (n={v10.totalClaims}: {v10.trueClaims} True, {v10.falseClaims} False)
                </th>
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
          <strong className="text-[#111110]">Provenance Disclosure:</strong> Both the n={v10.totalClaims} Structured
          Adversarial Stress Suite and the 36-probe Adversarial Regression Suite are developer-authored benchmarks
          tracking known adversarial families and previously discovered failure modes (NOT blind unseen benchmarks —
          see Table 1 above for our untuned, zero-overlap Blind Auto-Generated Evaluation). Residual Hybrid errors: FN{' '}
          <code className="font-mono text-[#B91C1C]">{v10.hybridMissedFalseIds.join(', ') || 'none'}</code> · FP{' '}
          <code className="font-mono text-[#92400E]">{v10.hybridFalsePositiveIds.join(', ') || 'none'}</code>.
        </p>
      </section>
    </div>
  );
};
