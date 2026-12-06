import React from 'react';
import { ArrowUpRight, Download } from 'lucide-react';
import type { OperationalCapacity, SimulationResult, ThreatDossier } from '../../shared/types';
import { useDossierAudit } from '../hooks/useDossierAudit';
import { AdvisoryInputPanel } from './auditor/AdvisoryInputPanel';
import { ClaimCard } from './auditor/ClaimCard';

interface ClaimAuditorViewProps {
  architectureId: string;
  ocTier: OperationalCapacity;
  simulation: SimulationResult | null;
  initialDraft?: { title: string; rawText: string } | null;
  initialDossier?: ThreatDossier | null;
  envByokConfigured: { openai: boolean; anthropic: boolean; gemini: boolean; openrouter?: boolean };
  onOpenInMerkleConsole: (dossier: ThreatDossier) => void;
}

export const ClaimAuditorView: React.FC<ClaimAuditorViewProps> = ({
  architectureId,
  ocTier,
  simulation,
  initialDraft,
  initialDossier,
  envByokConfigured,
  onOpenInMerkleConsole,
}) => {
  const audit = useDossierAudit({ architectureId, ocTier, simulation, initialDraft, initialDossier });

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      <div className="xl:col-span-5">
        <AdvisoryInputPanel
          ocTier={ocTier}
          title={audit.title}
          onChangeTitle={audit.setTitle}
          rawText={audit.rawText}
          onChangeRawText={(v) => {
            audit.setRawText(v);
            audit.setCustomClaims(undefined);
          }}
          provider={audit.provider}
          onChangeProvider={audit.setProvider}
          apiKey={audit.apiKey}
          onChangeApiKey={audit.setApiKey}
          model={audit.model}
          onChangeModel={audit.setModel}
          envByokConfigured={envByokConfigured}
          loading={audit.loading}
          error={audit.error}
          onRun={(ov) => void audit.runAnalysis(ov)}
          savedDossiers={audit.savedDossiers}
          ftsQuery={audit.ftsQuery}
          ftsElapsedMs={audit.ftsElapsedMs}
          onSearchLedger={(q) => void audit.searchLedgerFts(q)}
          activeDossierId={audit.dossier?.dossierId ?? null}
          onSelectSaved={(id) => void audit.loadSavedDossier(id)}
        />
      </div>

      {/* Right Proof-Carrying Ledger */}
      <div className="xl:col-span-7 bg-white border border-[#E3E0D8] rounded p-4 flex flex-col gap-3.5">
        {audit.dossier ? (
          <>
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#E3E0D8] pb-3">
              <div>
                <div className="flex flex-wrap items-baseline gap-2.5">
                  <h2 className="font-serif text-[17px] font-medium text-[#111110]">
                    Proof-Carrying Verification Ledger
                  </h2>
                  <span className="font-mono text-xs text-[#1E3A5F] font-medium">{audit.dossier.dossierId}</span>
                  <span
                    className={`font-mono text-[10.5px] font-semibold ${
                      audit.dossier.signoffStatus === 'SIGNED_OFF'
                        ? 'text-[#166534]'
                        : audit.dossier.signoffStatus === 'IN_REVIEW'
                          ? 'text-[#92400E]'
                          : 'text-[#78716C]'
                    }`}
                  >
                    · {audit.dossier.signoffStatus ?? 'DRAFT'}
                  </span>
                </div>
                <div className="font-mono text-[10.5px] text-[#78716C] mt-1">
                  Merkle root <span className="text-[#111110]">{audit.dossier.dossierMerkleRoot.slice(0, 24)}…</span>
                  {audit.dossier.signedBundleHash && (
                    <span> · Signed {audit.dossier.signedBundleHash.slice(0, 14)}…</span>
                  )}
                  <span> · {audit.dossier.computeMs} ms</span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                <button
                  type="button"
                  onClick={() => onOpenInMerkleConsole(audit.dossier!)}
                  className="px-2.5 py-1 rounded border border-[#1E3A5F] text-[#1E3A5F] hover:bg-[#1E3A5F] hover:text-white transition flex items-center gap-1"
                >
                  Verify / Tamper <ArrowUpRight className="w-3 h-3" />
                </button>
                {(['json', 'markdown', 'sarif', 'stix21'] as const).map((fmt) => (
                  <button
                    type="button"
                    key={fmt}
                    onClick={() => void audit.downloadExport(fmt)}
                    className="px-2 py-1 rounded border border-[#E3E0D8] bg-[#FAF9F6] hover:border-[#111110] text-[#44403C] flex items-center gap-1 uppercase transition"
                  >
                    <Download className="w-3 h-3" /> {fmt === 'markdown' ? 'MD' : fmt === 'stix21' ? 'STIX 2.1' : fmt}
                  </button>
                ))}
              </div>
            </div>

            {/* Analyst Sign-Off Bar */}
            <div className="p-2.5 rounded bg-[#FAF9F6] border border-[#E3E0D8] grid grid-cols-1 md:grid-cols-[auto_minmax(180px,1fr)_minmax(220px,1.3fr)_auto] items-center gap-2">
              <span className="text-[11px] text-[#78716C] whitespace-nowrap">Signing analyst:</span>
              <input
                aria-label="Signing analyst name"
                value={audit.analystName}
                onChange={(e) => audit.setAnalystName(e.target.value)}
                className="bg-white border border-[#D6D3CB] rounded px-2.5 py-1 text-[11px] font-mono text-[#111110] w-full min-w-0"
              />
              <input
                aria-label="Signing analyst role"
                value={audit.analystRole}
                onChange={(e) => audit.setAnalystRole(e.target.value)}
                className="bg-white border border-[#D6D3CB] rounded px-2.5 py-1 text-[11px] font-mono text-[#57534E] w-full min-w-0"
              />
              <button
                type="button"
                onClick={() => void audit.finalizeSignoff()}
                disabled={audit.signingOff}
                className="px-3 py-1 rounded bg-[#166534] hover:bg-[#14532D] text-white text-xs font-medium disabled:opacity-50 whitespace-nowrap transition"
              >
                {audit.signingOff
                  ? 'Signing…'
                  : audit.dossier.signoffStatus === 'SIGNED_OFF'
                    ? 'Re-Sign Final Dossier'
                    : 'Finalize Signed Dossier'}
              </button>
            </div>

            {/* Editorial KPI Strip */}
            <div
              aria-live="polite"
              className="grid grid-cols-2 sm:grid-cols-4 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden"
            >
              <div className="p-2.5 bg-white">
                <div className="text-[10.5px] text-[#78716C]">Verified Claims</div>
                <div className="font-serif text-xl font-medium text-[#166534] tabular-nums">
                  {audit.dossier.summary.verifiedCount}/{audit.dossier.summary.totalClaims}
                </div>
                <div className="font-mono text-[9.5px] text-[#78716C] mt-0.5 leading-tight">
                  {audit.dossier.summary.verifiedCount} verified · {audit.dossier.summary.partialCount} partial ·{' '}
                  {audit.dossier.summary.rejectedCount} hallucinated
                </div>
              </div>
              <div className="p-2.5 bg-white">
                <div className="text-[10.5px] text-[#78716C]">Hallucinations Blocked</div>
                <div className="font-serif text-xl font-medium text-[#B91C1C] tabular-nums">
                  {audit.dossier.summary.hallucinationsBlocked}
                </div>
                <div className="font-mono text-[9.5px] text-[#78716C] mt-0.5 leading-tight">
                  Rejected by G1–G5 gates
                </div>
              </div>
              <div className="p-2.5 bg-white">
                <div className="text-[10.5px] text-[#78716C]">Valid Citations</div>
                <div className="font-serif text-xl font-medium text-[#1E3A5F] tabular-nums">
                  {audit.dossier.summary.citationsValid}/{audit.dossier.summary.citationsChecked}
                </div>
                <div className="font-mono text-[9.5px] text-[#78716C] mt-0.5 leading-tight">
                  SHA-256 corpus grounded
                </div>
              </div>
              <div className="p-2.5 bg-white">
                <div className="text-[10.5px] text-[#78716C]">Analyst Sign-Offs</div>
                <div className="font-serif text-xl font-medium text-[#111110] tabular-nums">
                  {audit.dossier.analystReviews?.length ?? 0}
                </div>
                <div className="font-mono text-[9.5px] text-[#78716C] mt-0.5 leading-tight">
                  Chained review receipts
                </div>
              </div>
            </div>

            {/* Claims List */}
            <div className="space-y-2 max-h-[560px] overflow-y-auto pr-0.5">
              {audit.dossier.claims.map((vc) => (
                <ClaimCard
                  key={vc.claim.id}
                  vc={vc}
                  expanded={Boolean(audit.expandedClaims[vc.claim.id])}
                  onToggle={() => audit.toggleClaimExpanded(vc.claim.id)}
                  reviews={(audit.dossier?.analystReviews ?? []).filter((r) => r.claimId === vc.claim.id)}
                  savingReview={audit.reviewSavingId === vc.claim.id}
                  onSubmitReview={(dec, rat) => void audit.recordReview(vc.claim.id, dec, rat)}
                />
              ))}
            </div>
          </>
        ) : (
          <div className="text-xs font-mono text-[#78716C] py-16 text-center">
            Running 6-Gate proof-carrying verification…
          </div>
        )}
      </div>
    </div>
  );
};
