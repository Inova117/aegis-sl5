import React from 'react';
import type {
  BlindEvalViewData,
  GeneralizationSuiteViewData,
  ThirdPartyBlindEvalViewData,
  V10BenchmarkViewData,
} from '../../api';

interface V11PrimaryBenchmarkPanelProps {
  v10: V10BenchmarkViewData;
  generalization?: GeneralizationSuiteViewData | null;
  blindEval?: BlindEvalViewData | null;
  thirdPartyBlindEval?: ThirdPartyBlindEvalViewData | null;
}

const THIRD_PARTY_CATEGORY_LABELS: Record<string, string> = {
  TRUE_AFFIRMATIVE_PARAPHRASE: 'True: Independent Affirmative Paraphrases (Unseen KEVs)',
  TRUE_ATTACK_TECHNIQUE: 'True: Unseen MITRE ATT&CK Technique Paraphrases',
  TRUE_NEGATIVE_POLARITY_CVSS: 'True: Negative-Polarity CVSS Facts (AV:L / UI:R / PR:H / C:N / I:N)',
  FALSE_CVSS_VECTOR_DISTORTION: 'False: CVSS 3.1/4.0 Vector Distortions',
  FALSE_POLARITY_INVERSION: 'False: Polarity & Epistemic Inversions',
  FALSE_IMPACT_MECHANISM_EXAGGERATION: 'False: Impact & Vulnerability Mechanism Exaggerations',
  FALSE_VENDOR_PRODUCT_SWAP: 'False: Cross-Vendor / Product Misattributions',
  FALSE_ATTACK_APT_HALLUCINATION: 'False: ATT&CK / APT Hallucinations & Swaps',
};

const AUTO_TEMPLATE_FAMILY_LABELS: Record<string, string> = {
  TRUE_UNSEEN_KEV_FAITHFUL: 'True: Unseen CISA KEV Template Statements (Auto-Generated)',
  TRUE_UNSEEN_KEV_STEALTH_OR_DOUBLE_NEG: 'True: Unseen KEV Defender-Visibility & Double Negation Templates',
  TRUE_UNSEEN_ATTACK_FAITHFUL: 'True: Unseen MITRE ATT&CK Template Statements',
  FALSE_UNSEEN_KEV_PRODUCT_SWAP: 'False: Cross-KEV Vendor/Product Swaps',
  FALSE_UNSEEN_KEV_MECHANISM_SWAP: 'False: Cross-KEV Mechanism Swaps',
  FALSE_UNSEEN_KEV_POLARITY_INVERSION: 'False: Unseen KEV Polarity & Epistemic Inversions',
  FALSE_UNSEEN_KEV_OOD_HALLUCINATION: 'False: Unseen KEV Out-of-Domain Hallucinations',
  FALSE_UNSEEN_ATTACK_SWAP: 'False: Cross-Technique ATT&CK Definition Swaps',
};

export const V11PrimaryBenchmarkPanel: React.FC<V11PrimaryBenchmarkPanelProps> = ({
  v10,
  generalization,
  blindEval,
  thirdPartyBlindEval,
}) => {
  const l1 = v10.ablationModes.find((m) => m.modeId === 'L1_REGEX_ONLY');
  const l2 = v10.ablationModes.find((m) => m.modeId === 'L2_COMPOSITIONAL_6GATE');
  const l3 = v10.ablationModes.find((m) => m.modeId === 'L3_LOCAL_DEBERTA_NLI_6GATE');
  const l4 = v10.ablationModes.find((m) => m.modeId === 'L4_HYBRID_NLI_6GATE');
  const best = l4 ?? l2;

  return (
    <div className="space-y-4">
      {/* Headline Table 1: Independent Third-Party Paraphrased Blind Benchmark (n=150, Frozen 6196c9d, Untuned Single Pass) */}
      {thirdPartyBlindEval && (
        <section
          id="v13-third-party-blind-eval"
          aria-labelledby="v13-third-party-heading"
          className="bg-white border border-[#1E3A5F]/45 rounded p-4 space-y-3.5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2.5 border-b border-[#E3E0D8]">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#166534]">
                Headline Primary Evaluation · Independent Third-Party Paraphrased Blind Benchmark · Single Untuned Pass
              </div>
              <h3 id="v13-third-party-heading" className="font-serif text-[17px] font-medium text-[#111110] mt-0.5">
                Table 1. Independent Third-Party Paraphrased Blind Benchmark (n={thirdPartyBlindEval.totalClaims}:{' '}
                {thirdPartyBlindEval.trueClaims} True, {thirdPartyBlindEval.falseClaims} False)
              </h3>
            </div>
            <div className="font-mono text-[10px] text-[#78716C]">
              Frozen <code className="text-[#1E3A5F]">{thirdPartyBlindEval.frozenCommit}</code> → V14{' '}
              <code className="text-[#166534]">{thirdPartyBlindEval.verifierCommit}</code> · SHA-256{' '}
              {thirdPartyBlindEval.claimsSha256.slice(0, 12)}…
            </div>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden">
            <div className="bg-[#F0FDF4]/50 p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind Precision (Untuned)</div>
              <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
                {thirdPartyBlindEval.precisionPct}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                95% CI [{thirdPartyBlindEval.precisionCi95[0]}–{thirdPartyBlindEval.precisionCi95[1]}%] · TP={thirdPartyBlindEval.confusionMatrix.truePositives} FP={thirdPartyBlindEval.confusionMatrix.falsePositives}
              </div>
            </div>
            <div className="bg-white p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind Recall (Untuned)</div>
              <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
                {thirdPartyBlindEval.recallPct}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                95% CI [{thirdPartyBlindEval.recallCi95[0]}–{thirdPartyBlindEval.recallCi95[1]}%] · FN={thirdPartyBlindEval.confusionMatrix.falseNegatives}/{thirdPartyBlindEval.falseClaims}
              </div>
            </div>
            <div className="bg-white p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind F1 Score</div>
              <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
                {thirdPartyBlindEval.f1Score}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                verifierInspected=false · 0 curated AI-DC CVEs
              </div>
            </div>
            <div className="bg-[#F0FDF4]/50 p-3">
              <div className="text-[10.5px] text-[#57534E]">Blind False Positive Rate ↓</div>
              <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
                {thirdPartyBlindEval.falsePositiveRatePct}%
              </div>
              <div className="font-mono text-[9.5px] text-[#78716C]">
                95% CI [{thirdPartyBlindEval.falsePositiveRateCi95[0]}–{thirdPartyBlindEval.falsePositiveRateCi95[1]}%] · TN={thirdPartyBlindEval.confusionMatrix.trueNegatives}/{thirdPartyBlindEval.trueClaims}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#111110]">
                <tr>
                  <th className="py-1.5 pr-3 font-sans">Independent Third-Party Blind Category (n={thirdPartyBlindEval.totalClaims})</th>
                  <th className="py-1.5 px-2 text-right">Claims</th>
                  <th className="py-1.5 px-2">Ground Truth</th>
                  <th className="py-1.5 pl-2 text-right">Untuned V14 Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EDEAE2]">
                {thirdPartyBlindEval.byCategory.map((row) => (
                  <tr key={row.category} className="hover:bg-[#FAF9F6]">
                    <td className="py-1.5 pr-3 font-sans text-[#111110]">
                      {THIRD_PARTY_CATEGORY_LABELS[row.category] ?? row.category}
                    </td>
                    <td className="py-1.5 px-2 text-right text-[#57534E]">{row.total}</td>
                    <td className="py-1.5 px-2 text-[10.5px] text-[#57534E]">
                      {row.isFalseCategory ? 'False (Reject)' : 'True (Accept)'}
                    </td>
                    <td
                      className={`py-1.5 pl-2 text-right font-semibold ${
                        row.ratePct >= 85 ? 'text-[#166534]' : row.ratePct >= 65 ? 'text-[#92400E]' : 'text-[#B91C1C]'
                      }`}
                    >
                      {row.passed}/{row.total} ({row.ratePct}%)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <p className="text-[11px] text-[#57534E] leading-relaxed">
            <strong className="text-[#111110]">Auditable Blind Protocol:</strong> Authored independently by{' '}
            <code className="font-mono">{thirdPartyBlindEval.authoredBy}</code> (never inspecting verifier code) and
            hash-frozen in commit <code className="font-mono">{thirdPartyBlindEval.frozenCommit}</code> BEFORE V14
            verifier commit <code className="font-mono">{thirdPartyBlindEval.verifierCommit}</code>. Evaluated once
            without post-hoc tuning: <strong className="text-[#166534]">100%</strong> on true affirmative paraphrases,
            ATT&amp;CK &amp; cross-vendor product swaps (15/15), <strong className="text-[#166534]">93.3%</strong> on
            CVSS distortions (14/15), <strong className="text-[#166534]">86.7%</strong> on polarity inversions &amp;{' '}
            <strong className="text-[#166534]">85.0%</strong> on true negative-polarity CVSS facts; remaining open
            frontier concentrates in subtle ATT&amp;CK/APT hallucinations (8/15).
          </p>
        </section>
      )}

      {/* Table 1B: Auto-Generated KEV/ATT&CK Template Split (n=140) */}
      {blindEval && (
        <section
          id="v12-blind-eval"
          aria-labelledby="v12-blind-heading"
          className="bg-white border border-[#E3E0D8] rounded p-4 space-y-3"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2 border-b border-[#E3E0D8]">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#57534E]">
                Secondary Automated Evaluation · Seeded Template Split (Zero Curated AI-DC Overlap)
              </div>
              <h3 id="v12-blind-heading" className="font-serif text-[15.5px] font-medium text-[#111110] mt-0.5">
                Table 1B. Auto-Generated KEV &amp; ATT&amp;CK Template Split (n={blindEval.totalClaims}:{' '}
                {blindEval.precisionPct}% Prec · {blindEval.recallPct}% Rec · F1 {blindEval.f1Score}% · FPR {blindEval.falsePositiveRatePct}%)
              </h3>
            </div>
            <div className="font-mono text-[10px] text-[#78716C]">
              SHA-256 {blindEval.datasetSha256.slice(0, 12)}… · Seed {blindEval.seed}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#E3E0D8]">
                <tr>
                  <th className="py-1.5 pr-3 font-sans">Auto-Generated Template Family</th>
                  <th className="py-1.5 px-2 text-right">Claims</th>
                  <th className="py-1.5 px-2">Ground Truth</th>
                  <th className="py-1.5 pl-2 text-right">V14 Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EDEAE2]">
                {blindEval.byFamily.map((f) => (
                  <tr key={f.family} className="hover:bg-[#FAF9F6]">
                    <td className="py-1 pr-3 font-sans text-[#111110]">
                      {AUTO_TEMPLATE_FAMILY_LABELS[f.family] ?? f.family}
                    </td>
                    <td className="py-1 px-2 text-right text-[#57534E]">{f.total}</td>
                    <td className="py-1 px-2 text-[10.5px] text-[#57534E]">
                      {f.isFalseFamily ? 'False (Reject)' : 'True (Accept)'}
                    </td>
                    <td className={`py-1 pl-2 text-right font-semibold ${f.ratePct >= 85 ? 'text-[#166534]' : 'text-[#92400E]'}`}>
                      {f.passed}/{f.total} ({f.ratePct}%)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Table 2: Structured Adversarial Stress Suite (n=224, Developer-Authored) & Adversarial Regression Suite (36) */}
      <section
        id="v11-primary-benchmark"
        aria-labelledby="v11-primary-heading"
        className="bg-white border border-[#E3E0D8] rounded p-4 space-y-4"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2.5 border-b border-[#E3E0D8]">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-[#1E3A5F]">
              Developer-Authored Ablation &amp; Regression · V14 Complete Bidirectional CVSS/CPE + Corpus Lexicon + DeBERTa-v3 NLI
            </div>
            <h3 id="v11-primary-heading" className="font-serif text-[17px] font-medium text-[#111110] mt-0.5">
              Table 2. Structured Adversarial Stress Suite (n={v10.totalClaims}) &amp; Adversarial Regression Suite
            </h3>
          </div>
          <div className="font-mono text-[10px] text-[#78716C]">
            SHA-256 {v10.datasetSha256.slice(0, 12)}… · Model: <code className="text-[#1E3A5F]">{v10.localNliModelId}</code>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden">
          <div className="bg-white p-3">
            <div className="text-[10.5px] text-[#78716C]">L4 Production Hybrid (n={v10.totalClaims})</div>
            <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
              {best ? `${best.recallPct}% Rec · F1 ${best.f1Score}%` : '—'}
            </div>
            <div className="font-mono text-[9.5px] text-[#78716C]">
              {best ? `FPR ${best.falsePositiveRatePct}% [${best.falsePositiveRateCi95[0]}–${best.falsePositiveRateCi95[1]}%] · ${best.meanLatencyMs} ms` : ''}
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
              {generalization ? `F1 ${generalization.f1Score}% · Tracks prior failure modes` : 'GET /api/benchmark/generalization'}
            </div>
          </div>
        </div>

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
                      {row.precisionPct}% <span className="text-[10px] font-normal text-[#78716C]">[{row.precisionCi95[0]}–{row.precisionCi95[1]}]</span>
                    </td>
                    <td className={`py-2 px-2 text-right whitespace-nowrap ${isHybrid ? 'text-[#166534]' : 'text-[#1E3A5F]'}`}>
                      {row.recallPct}% <span className="text-[10px] font-normal text-[#78716C]">[{row.recallCi95[0]}–{row.recallCi95[1]}]</span>
                    </td>
                    <td className="py-2 px-2 text-right text-[#1E3A5F]">{row.f1Score}%</td>
                    <td className="py-2 px-2 text-right whitespace-nowrap text-[#92400E]">
                      {row.falsePositiveRatePct}% <span className="text-[10px] font-normal text-[#78716C]">[{row.falsePositiveRateCi95[0]}–{row.falsePositiveRateCi95[1]}]</span>
                    </td>
                    <td className="py-2 pl-2 text-right text-[#57534E]">{row.meanLatencyMs.toFixed(2)} ms</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <p className="text-[11px] text-[#57534E] leading-relaxed">
          <strong className="text-[#111110]">Provenance Disclosure:</strong> Table 2 (n={v10.totalClaims}) and the
          36-probe Adversarial Regression Suite are developer-authored benchmarks tracking ablation tiers and prior
          failure modes. Headline blind generalization appears in Table 1 above (n=150 independent third-party
          paraphrased blind claims). Residual Hybrid errors on n={v10.totalClaims}: FN{' '}
          <code className="font-mono text-[#B91C1C]">{v10.hybridMissedFalseIds.join(', ') || 'none'}</code> · FP{' '}
          <code className="font-mono text-[#92400E]">{v10.hybridFalsePositiveIds.join(', ') || 'none'}</code>.
        </p>
      </section>
    </div>
  );
};
