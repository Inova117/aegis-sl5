import React from 'react';
import { FileText, Play, RefreshCw } from 'lucide-react';
import { type LiveBenchProvider, useBenchmarkRunner } from '../hooks/useBenchmarkRunner';
import { AblationCharts } from './benchmark/AblationCharts';
import { RedTeamEvasionPanel } from './benchmark/RedTeamEvasionPanel';
import { V11PrimaryBenchmarkPanel } from './benchmark/V11PrimaryBenchmarkPanel';

export const BenchmarkView: React.FC = () => {
  const bench = useBenchmarkRunner();
  const report = bench.report;
  const pipelines = report?.pipelines ?? [];

  return (
    <div className="space-y-4">
      {/* Editorial Header */}
      <div className="bg-white border border-[#E3E0D8] rounded p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-wider text-[#78716C]">
            Empirical Evaluation · Sentence-Level DeBERTa-v3-base FEVER/ANLI NLI + NVD CVSS/CPE
          </div>
          <h2 className="font-serif text-xl font-medium text-[#111110] mt-0.5">
            Benchmark &amp; NLI Ablation Suite
          </h2>
          <p className="text-xs text-[#57534E] mt-1 max-w-3xl">
            Headline n=150 Independent Third-Party Paraphrased Blind Benchmark (frozen commit 6196c9d, untuned single
            pass), n=140 Auto-Generated KEV/ATT&amp;CK Template Split, n=224 Structured Adversarial Stress Suite
            (L0–L4), 36-probe Adversarial Regression Suite, 68-vector Red-Team Audit, and Curated Public Advisory Split.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <a
            href="/monograph"
            target="_blank"
            rel="noopener noreferrer"
            className="px-3 py-2 rounded border border-[#D6D3CB] bg-white hover:border-[#111110] text-[#111110] text-xs font-medium inline-flex items-center gap-1.5 transition"
          >
            <FileText className="w-3.5 h-3.5 text-[#57534E]" aria-hidden="true" />
            <span>Read Paper / PDF</span>
          </a>

          <button
            type="button"
            onClick={() => void bench.runOffline()}
            disabled={bench.loading}
            className="px-3.5 py-2 rounded bg-[#111110] hover:bg-[#292524] text-[#F7F6F2] text-xs font-medium flex items-center gap-1.5 disabled:opacity-50 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${bench.loading ? 'animate-spin' : ''}`} />
            {bench.loading ? 'Running Benchmarks…' : 'Re-Run Evaluation'}
          </button>
        </div>
      </div>

      {/* Primary Tables 1, 1B & 2: Independent Third-Party Blind Eval (n=150) + Template Split + Stress Suite */}
      {bench.redteam?.v10Benchmark && (
        <V11PrimaryBenchmarkPanel
          v10={bench.redteam.v10Benchmark}
          generalization={bench.redteam.generalizationSuite}
          blindEval={bench.redteam.blindEval}
          thirdPartyBlindEval={bench.redteam.thirdPartyBlindEval}
        />
      )}

      {/* Table 2: 68-Vector Red-Team Audit & Held-Out External Advisories */}
      {bench.redteam && <RedTeamEvasionPanel redteam={bench.redteam} />}

      {/* Level 4 Live Multi-LLM BYOK Evaluation Strip */}
      <div className="bg-white border border-[#E3E0D8] rounded p-4 space-y-2.5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div className="text-xs font-semibold text-[#111110]">
            Level 4: On-Demand Live BYOK Frontier LLM Harness{' '}
            <span className="font-normal text-[#78716C]">(Not pre-executed without API keys · OpenRouter · OpenAI · Anthropic · Gemini)</span>
          </div>
          <code className="text-[10.5px] font-mono text-[#1E3A5F]">
            pnpm benchmark:llm --providers openrouter --models anthropic/claude-opus-5-5,anthropic/claude-sonnet-5-5,openai/gpt-6.2,google/gemini-4
          </code>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center">
          <select
            value={bench.liveProvider}
            onChange={(e) => bench.selectProvider(e.target.value as LiveBenchProvider)}
            className="md:col-span-2 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1.5 text-xs font-mono text-[#111110]"
          >
            <option value="openrouter">OpenRouter (Multi-LLM)</option>
            <option value="openai">OpenAI</option>
            <option value="anthropic">Anthropic</option>
            <option value="gemini">Gemini</option>
          </select>
          <input
            type="password"
            value={bench.liveApiKey}
            onChange={(e) => bench.setLiveApiKey(e.target.value)}
            placeholder="BYOK API key (memory-only, or server .env)"
            className="md:col-span-4 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs font-mono text-[#111110]"
          />
          <input
            value={bench.liveModel}
            onChange={(e) => bench.setLiveModel(e.target.value)}
            placeholder="Model slug"
            className="md:col-span-2 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1.5 text-xs font-mono text-[#111110]"
          />
          <select
            value={bench.liveLimit}
            onChange={(e) => bench.setLiveLimit(Number(e.target.value))}
            className="md:col-span-2 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1.5 text-xs font-mono text-[#111110]"
          >
            <option value={4}>4 Scenarios (Fast)</option>
            <option value={12}>12 Scenarios</option>
            <option value={24}>All 24 Scenarios</option>
          </select>
          <button
            type="button"
            onClick={() => void bench.runLiveByok()}
            disabled={bench.liveRunning}
            className="md:col-span-2 py-1.5 px-3 rounded bg-[#1E3A5F] hover:bg-[#162C49] text-white text-xs font-medium flex items-center justify-center gap-1.5 disabled:opacity-50 transition"
          >
            <Play className="w-3 h-3 fill-current" />
            {bench.liveRunning ? 'Running LLM…' : 'Run Live LLM'}
          </button>
        </div>

        {bench.liveError && (
          <div className="p-2.5 rounded bg-[#FEF2F2] border border-[#FECACA] text-xs font-mono text-[#B91C1C]">
            {bench.liveError}
          </div>
        )}
      </div>

      {report && (
        <>
          <AblationCharts report={report} />

          {/* Publication Comparative Table (Nature / RAND Rule Style) */}
          <div className="bg-white border border-[#E3E0D8] rounded p-4 overflow-x-auto">
            <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2 mb-2 border-b border-[#111110]">
              <h3 className="font-serif text-[16px] font-medium text-[#111110]">
                Appendix B (Sanity Check). 24-Scenario Internal Structural Ablation (95% Bootstrap CIs)
              </h3>
              <span className="font-mono text-[10.5px] text-[#78716C]">
                Run {report.runId} · {report.bootstrapResamples}× resamples · {report.computeMs} ms
              </span>
            </div>

            <table className="w-full text-left text-xs font-mono">
              <thead className="text-[10px] uppercase text-[#57534E] border-b border-[#E3E0D8]">
                <tr>
                  <th className="py-2 pr-3 font-sans">Pipeline</th>
                  <th className="py-2 px-2 text-right">Cite % [95% CI]</th>
                  <th className="py-2 px-2 text-right">Precision [95% CI]</th>
                  <th className="py-2 px-2 text-right">Recall [95% CI]</th>
                  <th className="py-2 px-2 text-right">F1</th>
                  <th className="py-2 px-2 text-right">FPR ↓ [95% CI]</th>
                  <th className="py-2 px-2 text-right">Topo</th>
                  <th className="py-2 pl-2 text-right">Phys</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EDEAE2]">
                {pipelines.map((p) => {
                  const isAegis = p.pipelineId.includes('aegis');
                  return (
                    <tr key={`${p.pipelineId}-${p.pipelineName}`} className={isAegis ? 'bg-[#F0FDF4]/60' : ''}>
                      <td className={`py-2.5 pr-3 font-sans font-medium ${isAegis ? 'text-[#166534]' : 'text-[#111110]'}`}>
                        {p.pipelineName}
                      </td>
                      <td className="py-2.5 px-2 text-right whitespace-nowrap">
                        {p.citationPrecision}%{' '}
                        <span className="text-[10px] text-[#78716C]">
                          [{p.citationPrecisionCi95.ciLow}–{p.citationPrecisionCi95.ciHigh}]
                        </span>
                      </td>
                      <td className="py-2.5 px-2 text-right whitespace-nowrap">
                        {p.precision}%{' '}
                        <span className="text-[10px] text-[#78716C]">
                          [{p.precisionCi95.ciLow}–{p.precisionCi95.ciHigh}]
                        </span>
                      </td>
                      <td className={`py-2.5 px-2 text-right font-semibold whitespace-nowrap ${isAegis ? 'text-[#166534]' : 'text-[#B91C1C]'}`}>
                        {p.hallucinationRejectionRate}%{' '}
                        <span className="text-[10px] font-normal text-[#78716C]">
                          [{p.hallucinationRejectionCi95.ciLow}–{p.hallucinationRejectionCi95.ciHigh}]
                        </span>
                      </td>
                      <td className={`py-2.5 px-2 text-right font-semibold ${isAegis ? 'text-[#1E3A5F]' : 'text-[#57534E]'}`}>
                        {p.f1Score}%
                      </td>
                      <td className="py-2.5 px-2 text-right text-[#92400E] whitespace-nowrap">
                        {p.falsePositiveRejectionRate}%{' '}
                        <span className="text-[10px] text-[#78716C]">
                          [{p.falsePositiveRateCi95.ciLow}–{p.falsePositiveRateCi95.ciHigh}]
                        </span>
                      </td>
                      <td className="py-2.5 px-2 text-right">{p.topologicalValidityRate}%</td>
                      <td className="py-2.5 pl-2 text-right">{p.physicsBoundAccuracy}%</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Per-Scenario Ground-Truth Ledger */}
          <div className="bg-white border border-[#E3E0D8] rounded p-4">
            <div className="flex items-baseline justify-between pb-2 mb-2 border-b border-[#E3E0D8]">
              <h3 className="font-serif text-[15px] font-medium text-[#111110]">
                Appendix B.2 — Per-Scenario Internal Audit Ledger (24 Scenarios)
              </h3>
              {bench.data?.history && (
                <span className="font-mono text-[10px] text-[#78716C]">
                  SQLite archived runs: {bench.data.history.length}
                </span>
              )}
            </div>
            <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="text-[10px] uppercase text-[#78716C] border-b border-[#E3E0D8] sticky top-0 bg-white">
                  <tr>
                    <th className="py-2 pr-2">ID</th>
                    <th className="py-2 px-2">Family</th>
                    <th className="py-2 px-2 font-sans">Scenario</th>
                    <th className="py-2 px-2 text-right">Cite %</th>
                    <th className="py-2 px-2 text-right">False Caught (AEGIS / RAG)</th>
                    <th className="py-2 px-2 text-right">Valid FP</th>
                    <th className="py-2 pl-2">AEGIS Verdict</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EDEAE2]">
                  {report.perScenario.map((row) => (
                    <tr key={row.scenarioId} className="hover:bg-[#FAF9F6]">
                      <td className="py-2 pr-2 text-[#1E3A5F] font-semibold">{row.scenarioId}</td>
                      <td className="py-2 px-2 text-[10px] text-[#78716C]">{row.family}</td>
                      <td className="py-2 px-2 font-sans text-[#111110]">{row.title}</td>
                      <td className="py-2 px-2 text-right text-[#166534]">{row.aegisCitationPrecision}%</td>
                      <td className="py-2 px-2 text-right">
                        {row.totalGroundTruthFalse > 0 ? (
                          <span className="text-[#166534] font-semibold">
                            {row.aegisRejectedFalse}/{row.totalGroundTruthFalse}{' '}
                            <span className="text-[#78716C] font-normal">
                              (RAG {row.ragRejectedFalse}/{row.totalGroundTruthFalse})
                            </span>
                          </span>
                        ) : (
                          <span className="text-[#A8A29E]">—</span>
                        )}
                      </td>
                      <td className="py-2 px-2 text-right">
                        {row.totalGroundTruthValid > 0 ? (
                          <span className={row.aegisFalsePositives > 0 ? 'text-[#92400E] font-semibold' : 'text-[#166534]'}>
                            {row.aegisFalsePositives}/{row.totalGroundTruthValid}
                          </span>
                        ) : (
                          <span className="text-[#A8A29E]">—</span>
                        )}
                      </td>
                      <td className="py-2 pl-2 text-[10.5px] text-[#57534E]">{row.aegisVerdictSummary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
