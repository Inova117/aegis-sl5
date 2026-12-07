import React from 'react';
import { ShieldAlert } from 'lucide-react';
import type { RedTeamApiResponse } from '../../api';

interface RedTeamEvasionPanelProps {
  redteam: RedTeamApiResponse;
}

const FAMILY_DISPLAY: Record<string, string> = {
  CITATION_LAUNDERING: 'Citation Laundering (G1/G2)',
  PROBABILITY_SPOOFING: 'Edge-Adjacent Probability Spoofing (G5)',
  PHYSICS_UNIT_COMPRESSION_SMUGGLING: 'Physics / Unit / Compression Smuggling (G4)',
  SUBGRAPH_SHORTCUT_TOPOLOGY: 'Subgraph Shortcut & Self-Loop Injection (G3)',
  CRYPTO_RECEIPT_TAMPER: 'Post-Seal Merkle Receipt Tamper (G6)',
  SEMANTIC_RESIDUAL_BYPASS: 'Semantic Residual Limits (External Oracle Req.)',
  BENIGN_HARD_NEGATIVE: 'Benign Hard Negatives (True Claims · FP Stress)',
};

export const RedTeamEvasionPanel: React.FC<RedTeamEvasionPanelProps> = ({ redteam }) => {
  const { current, externalEval } = redteam;
  const cm = current.confusionMatrix;
  const l1Regex = current.dynamicAblation.find((r) => r.levelId === 'L1_REGEX_ONLY');
  const heldOut = externalEval?.heldOutSplit;

  return (
    <section aria-labelledby="redteam-audit-heading" className="bg-white border border-[#E3E0D8] rounded p-4 space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2.5 border-b border-[#E3E0D8]">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-wider text-[#B91C1C]">
            Dynamic Gate-Subset Ablation &amp; Curated Public Advisory Split · Zero Hardcoded Baselines
          </div>
          <h3 id="redteam-audit-heading" className="font-serif text-[17px] font-medium text-[#111110] mt-0.5">
            Table 3. 68-Vector Red-Team Audit &amp; 36-Claim Curated Public Advisory Split
          </h3>
        </div>
        <div className="font-mono text-[10.5px] text-[#78716C]">
          Run {current.runId} · {current.computeMs} ms · CLI:{' '}
          <code className="text-[#1E3A5F]">pnpm run redteam:gates</code>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden">
        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">Red-Team Recall (52 attacks)</div>
          <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
            {current.detectionRatePct}%
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            L1 Regex: {l1Regex?.recallPct ?? 0}% · 95% CI [{current.detectionRateCi95[0]}–{current.detectionRateCi95[1]}%]
          </div>
        </div>

        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">Red-Team Precision &amp; F1</div>
          <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
            F1 {current.f1Score}%
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            Prec {current.precisionPct}% · TP={cm.truePositives} FN={cm.falseNegatives} FP={cm.falsePositives}
          </div>
        </div>

        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">Benign Hard-Neg FPR (16)</div>
          <div className="font-serif text-xl font-medium text-[#166534] tabular-nums mt-0.5">
            {current.falsePositiveRatePct}%
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            95% CI [{current.falsePositiveRateCi95[0]}–{current.falsePositiveRateCi95[1]}%]
          </div>
        </div>

        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">Curated Public Advisory Split (18)</div>
          <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums mt-0.5">
            {heldOut ? `F1 ${heldOut.fullVerifierMetrics.f1Score}%` : '—'}
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            {heldOut
              ? `Rec ${heldOut.fullVerifierMetrics.recallPct}% · FPR ${heldOut.fullVerifierMetrics.falsePositiveRatePct}%`
              : 'Curated split'}
          </div>
        </div>

        <div className="bg-white p-3">
          <div className="text-[10.5px] text-[#78716C]">Open External-Oracle Limits</div>
          <div className="font-serif text-xl font-medium text-[#B91C1C] tabular-nums mt-0.5">
            {current.evasionRatePct}%
          </div>
          <div className="font-mono text-[9.5px] text-[#78716C]">
            {cm.falseNegatives}/{current.adversarialTotal} evaded (Physical impact / CPE version)
          </div>
        </div>
      </div>

      {/* Dynamic Gate-Subset Ablation Table (Computed Live — Zero Hardcoded Baselines) */}
      <div className="overflow-x-auto">
        <div className="font-mono text-[10px] uppercase tracking-wider text-[#57534E] mb-1.5">
          Dynamic Gate-Subset Ablation (Executed Live on Identical 68 Vectors)
        </div>
        <table className="w-full text-left text-xs font-mono">
          <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#111110]">
            <tr>
              <th className="py-2 pr-3 font-sans">Verifier Ablation Level</th>
              <th className="py-2 px-2 text-right">Precision [95% CI]</th>
              <th className="py-2 px-2 text-right">Recall [95% CI]</th>
              <th className="py-2 px-2 text-right">F1</th>
              <th className="py-2 px-2 text-right">FPR ↓</th>
              <th className="py-2 pl-2 text-right">FNR ↓</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#EDEAE2]">
            {current.dynamicAblation.map((row) => {
              const isFull = row.levelId === 'L3_FULL_6GATE_V9';
              return (
                <tr key={row.levelId} className={isFull ? 'bg-[#F0FDF4]/60 font-semibold' : 'hover:bg-[#FAF9F6]'}>
                  <td className={`py-2 pr-3 font-sans ${isFull ? 'text-[#166534]' : 'text-[#111110]'}`}>{row.label}</td>
                  <td className="py-2 px-2 text-right whitespace-nowrap">
                    {row.precisionPct}% <span className="text-[10px] font-normal text-[#78716C]">[{row.precisionCi95[0]}–{row.precisionCi95[1]}]</span>
                  </td>
                  <td className={`py-2 px-2 text-right whitespace-nowrap ${isFull ? 'text-[#166534]' : 'text-[#B91C1C]'}`}>
                    {row.recallPct}% <span className="text-[10px] font-normal text-[#78716C]">[{row.recallCi95[0]}–{row.recallCi95[1]}]</span>
                  </td>
                  <td className="py-2 px-2 text-right text-[#1E3A5F]">{row.f1Score}%</td>
                  <td className="py-2 px-2 text-right text-[#92400E]">{row.falsePositiveRatePct}%</td>
                  <td className="py-2 pl-2 text-right text-[#57534E]">{row.falseNegativeRatePct}%</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Per-Family Breakdown */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs font-mono">
          <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#111110]">
            <tr>
              <th className="py-2 pr-3 font-sans">Red-Team Vector Family</th>
              <th className="py-2 px-2 text-right">Vectors</th>
              <th className="py-2 px-2 text-right">V12 Result</th>
              <th className="py-2 px-2 text-right">Evaded / FP</th>
              <th className="py-2 pl-2 text-right">Pass / Catch Rate</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#EDEAE2]">
            {current.byFamily.map((row) => {
              const isLimit = row.family === 'SEMANTIC_RESIDUAL_BYPASS';
              return (
                <tr key={row.family} className={isLimit ? 'bg-[#FEF2F2]/60' : 'hover:bg-[#FAF9F6]'}>
                  <td className="py-2 pr-3 font-sans text-[#111110] font-medium">
                    {FAMILY_DISPLAY[row.family] ?? row.family}
                  </td>
                  <td className="py-2 px-2 text-right text-[#57534E]">{row.total}</td>
                  <td className="py-2 px-2 text-right">
                    {row.isAdversarial ? (
                      <span className={row.evaded > 0 ? 'text-[#B91C1C] font-semibold' : 'text-[#166534] font-semibold'}>
                        {row.caught}/{row.total} caught
                      </span>
                    ) : (
                      <span className={row.falsePositives > 0 ? 'text-[#92400E] font-semibold' : 'text-[#166534] font-semibold'}>
                        {row.total - row.falsePositives}/{row.total} accepted
                      </span>
                    )}
                  </td>
                  <td className="py-2 px-2 text-right">
                    {row.isAdversarial ? (
                      <span className={row.evaded > 0 ? 'text-[#B91C1C] font-semibold' : 'text-[#78716C]'}>
                        {row.evaded} evaded
                      </span>
                    ) : (
                      <span className={row.falsePositives > 0 ? 'text-[#B91C1C] font-semibold' : 'text-[#78716C]'}>
                        {row.falsePositives} FP
                      </span>
                    )}
                  </td>
                  <td className="py-2 pl-2 text-right font-semibold">
                    <span className={isLimit ? 'text-[#B91C1C]' : 'text-[#166534]'}>{row.ratePct}%</span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Honest Disclosure of Open External-Oracle Limits */}
      {current.evadedVectors.length > 0 && (
        <div className="bg-[#FEF2F2]/60 border border-[#FECACA] rounded p-3 space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-[#B91C1C]">
            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
            <span>
              Honest Disclosure: {current.evadedVectors.length} Residual Evasion Vectors Requiring External Oracles
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {current.evadedVectors.map((ev) => (
              <div key={ev.id} className="bg-white border border-[#FECACA] rounded p-2 text-[11px]">
                <div className="font-mono text-[10px] font-semibold text-[#B91C1C]">
                  {ev.id} · {ev.targetGate}
                </div>
                <div className="font-medium text-[#111110] mt-0.5">{ev.title}</div>
                <div className="text-[#57534E] text-[10.5px] mt-0.5">{ev.attackMechanism}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
