import React, { useCallback, useEffect, useState } from 'react';
import type { DossierIntegrityReport, ThreatDossier } from '../../shared/types';
import { api } from '../api';

interface MerkleConsoleViewProps {
  initialDossier?: ThreatDossier | null;
}

export const MerkleConsoleView: React.FC<MerkleConsoleViewProps> = ({ initialDossier }) => {
  const [rawJson, setRawJson] = useState('');
  const [report, setReport] = useState<DossierIntegrityReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [tamperNote, setTamperNote] = useState<string | null>(null);

  const loadLatestDossier = useCallback(async () => {
    setLoading(true);
    setError(null);
    setTamperNote(null);
    try {
      const list = await api.listDossiers(1);
      if (list.dossiers.length === 0) {
        setError('No persisted dossiers found in SQLite yet. Run an analysis in 6-Gate Auditor first.');
        return;
      }
      const full = await api.getDossier(list.dossiers[0].dossierId);
      setRawJson(JSON.stringify(full, null, 2));
      setReport(await api.verifyDossier(full));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load persisted dossier');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialDossier) {
      setRawJson(JSON.stringify(initialDossier, null, 2));
      void api.verifyDossier(initialDossier).then(setReport);
    } else {
      void loadLatestDossier();
    }
  }, [initialDossier, loadLatestDossier]);

  const handleVerify = async (jsonOverride?: string) => {
    setLoading(true);
    setError(null);
    try {
      const parsed = JSON.parse(jsonOverride ?? rawJson) as ThreatDossier | { dossier?: ThreatDossier };
      setReport(await api.verifyDossier(parsed));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid JSON payload');
      setReport(null);
    } finally {
      setLoading(false);
    }
  };

  const handleSimulateOneByteTamper = async () => {
    setError(null);
    try {
      const parsed = JSON.parse(rawJson) as ThreatDossier;
      if (!parsed.claims?.length) {
        setError('Dossier contains no claims to tamper.');
        return;
      }
      const target = parsed.claims[0];
      if (target.claim.claimedProbability !== undefined) {
        const before = target.claim.claimedProbability;
        target.claim.claimedProbability = Number((before === 0.99 ? 0.98 : before + 0.01).toFixed(3));
        setTamperNote(
          `Mutated 1 field on ${target.claim.id}: claimedProbability ${before} → ${target.claim.claimedProbability}.`,
        );
      } else if (target.claim.citedIds.length > 0) {
        const before = target.claim.citedIds[0];
        target.claim.citedIds[0] = `${before}-X`;
        setTamperNote(`Mutated 1 byte on ${target.claim.id}: citation "${before}" → "${before}-X".`);
      } else {
        target.claim.statement = `${target.claim.statement} [TAMPERED]`;
        setTamperNote(`Mutated 1 byte on ${target.claim.id} statement text.`);
      }
      const mutatedText = JSON.stringify(parsed, null, 2);
      setRawJson(mutatedText);
      await handleVerify(mutatedText);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to parse JSON for tamper simulation');
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      <div className="xl:col-span-6 bg-white border border-[#E3E0D8] rounded p-4 flex flex-col gap-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[#E3E0D8] pb-2.5">
          <h2 className="font-serif text-[16px] font-medium text-[#111110]">
            Independent Merkle Receipt &amp; Tamper Console
          </h2>
          <button
            type="button"
            onClick={() => void loadLatestDossier()}
            className="text-[11px] font-mono text-[#1E3A5F] hover:underline"
          >
            Load latest SQLite dossier
          </button>
        </div>

        <div className="px-3 py-2 rounded bg-[#FAF9F6] border border-[#E3E0D8] text-[11px] font-mono text-[#57534E]">
          Offline CLI: <code className="text-[#111110]">pnpm verify:receipt ./exported-dossier.json</code>
        </div>

        <textarea
          rows={19}
          value={rawJson}
          onChange={(e) => {
            setRawJson(e.target.value);
            setTamperNote(null);
          }}
          placeholder="Paste any exported AEGIS-SL5 ThreatDossier JSON bundle..."
          className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded p-3 text-[11px] font-mono text-[#111110] leading-relaxed focus:outline-none focus:border-[#1E3A5F]"
        />

        {tamperNote && (
          <div className="p-2.5 rounded bg-[#FFFBEB] border border-[#FDE68A] text-xs font-mono text-[#92400E]">
            {tamperNote}
          </div>
        )}

        {error && (
          <div className="p-2.5 rounded bg-[#FEF2F2] border border-[#FECACA] text-xs font-mono text-[#B91C1C]">
            {error}
          </div>
        )}

        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => void handleVerify()}
            disabled={loading || !rawJson.trim()}
            className="py-2 px-3 rounded bg-[#111110] hover:bg-[#292524] text-[#F7F6F2] text-xs font-medium disabled:opacity-50"
          >
            Verify SHA-256 Merkle Tree
          </button>
          <button
            type="button"
            onClick={() => void handleSimulateOneByteTamper()}
            disabled={loading || !rawJson.trim()}
            className="py-2 px-3 rounded border border-[#B91C1C] bg-[#FEF2F2] hover:bg-[#FEE2E2] text-[#B91C1C] text-xs font-medium disabled:opacity-50"
          >
            Simulate 1-Byte Tamper
          </button>
        </div>
      </div>

      <div className="xl:col-span-6 bg-white border border-[#E3E0D8] rounded p-4 space-y-3.5">
        <div className="border-b border-[#E3E0D8] pb-2.5">
          <h2 className="font-serif text-[16px] font-medium text-[#111110]">Cryptographic Verification Report</h2>
        </div>

        {report ? (
          <>
            <div
              className={`p-3 rounded border ${
                report.valid
                  ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#166534]'
                  : 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
              }`}
            >
              <div className="font-serif text-[15px] font-semibold">
                {report.valid
                  ? 'Cryptographically Intact — Zero Tampering Detected'
                  : `Tampering Detected — ${report.tamperedClaimIds.length} Compromised Leaf(s)`}
              </div>
              <div className="font-mono text-[11px] mt-1">
                Dossier {report.dossierId} · Root Match: {report.merkleRootMatches ? 'PASS' : 'MISMATCH'}
                {report.signedBundleValid !== null
                  ? ` · Signed Bundle: ${report.signedBundleValid ? 'PASS' : 'INVALID'}`
                  : ''}
              </div>
            </div>

            <div className="p-3 rounded bg-[#FAF9F6] border border-[#E3E0D8] font-mono text-[10.5px] space-y-1 break-all">
              <div>
                <span className="text-[#78716C]">Claimed Root:    </span>
                <span className="text-[#111110]">{report.claimedMerkleRoot}</span>
              </div>
              <div>
                <span className="text-[#78716C]">Recomputed Root: </span>
                <span className={report.merkleRootMatches ? 'text-[#166534] font-semibold' : 'text-[#B91C1C] font-semibold'}>
                  {report.recomputedMerkleRoot}
                </span>
              </div>
            </div>

            <div>
              <div className="text-[11px] text-[#78716C] mb-1.5">
                Leaf-by-leaf SHA-256 &amp; inclusion proof checks ({report.leafChecks.length})
              </div>
              <div className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded max-h-[340px] overflow-y-auto font-mono text-[10.5px]">
                {report.leafChecks.map((lc) => (
                  <div
                    key={lc.claimId}
                    className={`p-2.5 ${lc.intact ? 'bg-white' : 'bg-[#FEF2F2]'}`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[#111110]">{lc.claimId}</span>
                      <span className={lc.intact ? 'text-[#166534] font-semibold' : 'text-[#B91C1C] font-semibold'}>
                        {lc.intact ? 'INTACT' : 'TAMPERED LEAF'}
                      </span>
                    </div>
                    <div className="text-[#57534E] mt-1">Claimed:    {lc.claimedLeafHash.slice(0, 34)}…</div>
                    <div className={lc.leafHashMatches ? 'text-[#166534]' : 'text-[#B91C1C] font-semibold'}>
                      Recomputed: {lc.recomputedLeafHash.slice(0, 34)}…
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {report.reviewChecks.length > 0 && (
              <div>
                <div className="text-[11px] text-[#78716C] mb-1.5">
                  Human analyst review chain ({report.reviewChecks.length})
                </div>
                <div className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded font-mono text-[10.5px]">
                  {report.reviewChecks.map((rc) => (
                    <div
                      key={rc.reviewId}
                      className={`px-3 py-2 flex items-center justify-between ${
                        rc.intact ? 'bg-white text-[#1E3A5F]' : 'bg-[#FEF2F2] text-[#B91C1C]'
                      }`}
                    >
                      <span>
                        {rc.reviewId} · {rc.claimId} · {rc.analystName} [{rc.decision}]
                      </span>
                      <span className="font-semibold">{rc.intact ? 'CHAIN VALID' : 'BROKEN'}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        ) : (
          <div className="text-xs font-mono text-[#78716C] py-16 text-center">
            Load a persisted dossier or paste exported JSON to run independent SHA-256 verification.
          </div>
        )}
      </div>
    </div>
  );
};
