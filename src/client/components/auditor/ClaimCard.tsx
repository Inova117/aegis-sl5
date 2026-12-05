import React, { useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import type { AnalystClaimReview, AnalystDecision, VerifiedClaim } from '../../../shared/types';

interface ClaimCardProps {
  vc: VerifiedClaim;
  expanded: boolean;
  onToggle: () => void;
  reviews: AnalystClaimReview[];
  savingReview: boolean;
  onSubmitReview: (decision: AnalystDecision, rationale: string) => void;
}

const GATE_SHORT: Record<string, string> = {
  G1_SOURCE_INTEGRITY: 'G1 Source',
  G2_TAXONOMY_ALIGNMENT: 'G2 Taxon',
  G3_TOPOLOGY_REACHABILITY: 'G3 Topo',
  G4_EXFIL_PHYSICS: 'G4 Physics',
  G5_PROBABILITY_CALIBRATION: 'G5 Calib',
  G6_CRYPTOGRAPHIC_RECEIPT: 'G6 Merkle',
};

export const ClaimCard: React.FC<ClaimCardProps> = ({
  vc,
  expanded,
  onToggle,
  reviews,
  savingReview,
  onSubmitReview,
}) => {
  const [decision, setDecision] = useState<AnalystDecision>('CONFIRMED');
  const [rationale, setRationale] = useState('');

  const dotColor =
    vc.verdict === 'VERIFIED' ? 'bg-[#166534]' : vc.verdict === 'REJECTED' ? 'bg-[#B91C1C]' : 'bg-[#92400E]';
  const verdictText =
    vc.verdict === 'VERIFIED' ? 'text-[#166534]' : vc.verdict === 'REJECTED' ? 'text-[#B91C1C]' : 'text-[#92400E]';
  const borderAccent =
    vc.verdict === 'REJECTED' ? 'border-l-2 border-l-[#B91C1C] bg-[#FEF2F2]/30' : 'bg-white';

  return (
    <div className={`border border-[#E3E0D8] rounded overflow-hidden ${borderAccent}`}>
      <button type="button" onClick={onToggle} className="w-full text-left px-3.5 py-3 flex items-start gap-2.5 hover:bg-[#FAF9F6] transition">
        <div className="mt-0.5 text-[#78716C]">
          {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className={`inline-flex items-center gap-1.5 font-semibold ${verdictText}`}>
                <span className={`w-1.5 h-1.5 rounded-full ${dotColor}`} />
                {vc.verdict}
              </span>
              <span className="text-[#111110] font-medium">{vc.claim.id}</span>
              <span className="text-[#78716C]">{vc.claim.category}</span>
              <span className="text-[#78716C]">{vc.claim.targetLayer}</span>
              {reviews.length > 0 && (
                <span className="text-[#1E3A5F] font-medium">
                  · Signed {reviews[reviews.length - 1].decision} ({reviews[reviews.length - 1].analystName})
                </span>
              )}
            </div>
            <span className="text-[#57534E]">Trust {(vc.confidenceScore * 100).toFixed(0)}%</span>
          </div>

          <p className="text-[12.5px] text-[#111110] mt-1.5 leading-relaxed">{vc.claim.statement}</p>

          {/* Clean Hairline Gate Status Row (Pill Detox) */}
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px]">
            {vc.gates.map((g) => {
              const cls =
                g.status === 'PASS'
                  ? 'text-[#166534]'
                  : g.status === 'FAIL'
                    ? 'text-[#B91C1C] font-semibold'
                    : g.status === 'WARN'
                      ? 'text-[#92400E]'
                      : 'text-[#A8A29E]';
              return (
                <span key={g.gateId} title={g.detail} className={cls}>
                  {GATE_SHORT[g.gateId] ?? g.gateId}: {g.status === 'NOT_APPLICABLE' ? '—' : g.status}
                </span>
              );
            })}
          </div>
        </div>
      </button>

      {expanded && (
        <div className="px-4 py-3.5 border-t border-[#E3E0D8] bg-[#FAF9F6] space-y-3.5">
          {/* 6-Gate Trace Table */}
          <div>
            <div className="text-[10.5px] font-mono uppercase tracking-wider text-[#78716C] mb-1.5">
              6-Gate Deterministic Audit Trace
            </div>
            <div className="bg-white border border-[#E3E0D8] rounded divide-y divide-[#EDEAE2] font-mono text-[11px]">
              {vc.gates.map((g) => (
                <div key={g.gateId} className="px-3 py-1.5 flex items-start gap-3">
                  <span
                    className={`w-12 shrink-0 font-semibold ${
                      g.status === 'PASS'
                        ? 'text-[#166534]'
                        : g.status === 'FAIL'
                          ? 'text-[#B91C1C]'
                          : g.status === 'WARN'
                            ? 'text-[#92400E]'
                            : 'text-[#A8A29E]'
                    }`}
                  >
                    {g.status === 'NOT_APPLICABLE' ? 'N/A' : g.status}
                  </span>
                  <span className="text-[#1E3A5F] shrink-0 w-48">{g.gateId}</span>
                  <span className="text-[#44403C] flex-1 font-sans text-[11.5px]">{g.detail}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Verbatim Upstream Evidence */}
          <div>
            <div className="text-[10.5px] font-mono uppercase tracking-wider text-[#78716C] mb-1.5">
              Verbatim Authoritative Evidence ({vc.resolvedEvidence.length})
            </div>
            {vc.resolvedEvidence.length > 0 ? (
              <div className="space-y-1.5">
                {vc.resolvedEvidence.map((ev) => (
                  <div key={ev.id} className="p-2.5 rounded bg-white border border-[#E3E0D8] text-[11.5px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-[#1E3A5F]">{ev.title}</span>
                      <a
                        href={ev.url}
                        target="_blank"
                        rel="noreferrer"
                        className="font-mono text-[10.5px] text-[#166534] hover:underline shrink-0"
                      >
                        Official source ↗
                      </a>
                    </div>
                    <p className="text-[#57534E] mt-1 leading-relaxed">{ev.excerpt}</p>
                    <div className="text-[10px] font-mono text-[#78716C] mt-1">
                      Feed: {ev.source} · SHA-256: {ev.corpusSha256.slice(0, 24)}…
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-xs font-mono text-[#B91C1C]">
                No authoritative evidence resolved — claim blocked by Gate 1.
              </div>
            )}
          </div>

          {/* Human Analyst Sign-Off */}
          <div className="p-3 rounded bg-white border border-[#E3E0D8] space-y-2">
            <div className="text-[11px] font-medium text-[#111110]">
              Human analyst sign-off <span className="font-mono text-[10px] text-[#78716C]">(SQLite SHA-256 chained)</span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-12 gap-2">
              <select
                value={decision}
                onChange={(e) => setDecision(e.target.value as AnalystDecision)}
                className="md:col-span-3 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1.5 text-[11px] font-mono text-[#111110]"
              >
                <option value="CONFIRMED">Analyst Confirmed</option>
                <option value="DISPUTED">Disputed / Refuted</option>
                <option value="NEEDS_ESCALATION">Needs SL5 Escalation</option>
              </select>
              <input
                value={rationale}
                onChange={(e) => setRationale(e.target.value)}
                placeholder="Analyst verification note or cross-check rationale..."
                className="md:col-span-6 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs text-[#111110]"
              />
              <button
                type="button"
                onClick={() => {
                  onSubmitReview(decision, rationale);
                  setRationale('');
                }}
                disabled={savingReview}
                className="md:col-span-3 py-1.5 px-2.5 rounded bg-[#1E3A5F] hover:bg-[#162C49] text-white font-medium text-xs disabled:opacity-50"
              >
                {savingReview ? 'Signing…' : 'Sign Review'}
              </button>
            </div>

            {reviews.length > 0 && (
              <div className="divide-y divide-[#EDEAE2] border-t border-[#EDEAE2] pt-1.5">
                {reviews.map((rev) => (
                  <div key={rev.reviewId} className="py-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <div>
                      <span
                        className={`font-mono font-semibold mr-2 ${
                          rev.decision === 'CONFIRMED'
                            ? 'text-[#166534]'
                            : rev.decision === 'DISPUTED'
                              ? 'text-[#B91C1C]'
                              : 'text-[#92400E]'
                        }`}
                      >
                        {rev.decision}
                      </span>
                      <span className="font-medium text-[#111110]">{rev.analystName}</span>
                      <span className="text-[#78716C]"> ({rev.analystRole}) — {rev.rationale}</span>
                    </div>
                    <span className="font-mono text-[10px] text-[#78716C]">
                      {rev.reviewSha256.slice(0, 16)}…
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="text-[10px] font-mono text-[#78716C] break-all">
            Leaf receipt: <span className="text-[#44403C]">{vc.leafHash}</span>
          </div>
        </div>
      )}
    </div>
  );
};
