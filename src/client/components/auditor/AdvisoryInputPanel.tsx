import React from 'react';
import { Search, X } from 'lucide-react';
import type { AtomicClaimInput, DossierListItem, OperationalCapacity } from '../../../shared/types';
import { AUDITOR_PRESETS, type ByokProvider } from '../../hooks/useDossierAudit';

interface AdvisoryInputPanelProps {
  ocTier: OperationalCapacity;
  title: string;
  onChangeTitle: (v: string) => void;
  rawText: string;
  onChangeRawText: (v: string) => void;
  provider: ByokProvider;
  onChangeProvider: (p: ByokProvider) => void;
  apiKey: string;
  onChangeApiKey: (v: string) => void;
  model: string;
  onChangeModel: (v: string) => void;
  envByokConfigured: { openai: boolean; anthropic: boolean; gemini: boolean; openrouter?: boolean };
  loading: boolean;
  error: string | null;
  onRun: (override?: { title?: string; rawText?: string; customClaims?: AtomicClaimInput[] }) => void;
  savedDossiers: DossierListItem[];
  ftsQuery: string;
  ftsElapsedMs: number | null;
  onSearchLedger: (q: string) => void;
  activeDossierId: string | null;
  onSelectSaved: (id: string) => void;
}

export const AdvisoryInputPanel: React.FC<AdvisoryInputPanelProps> = ({
  ocTier,
  title,
  onChangeTitle,
  rawText,
  onChangeRawText,
  provider,
  onChangeProvider,
  apiKey,
  onChangeApiKey,
  model,
  onChangeModel,
  envByokConfigured,
  loading,
  error,
  onRun,
  savedDossiers,
  ftsQuery,
  ftsElapsedMs,
  onSearchLedger,
  activeDossierId,
  onSelectSaved,
}) => {
  return (
    <div className="bg-white border border-[#E3E0D8] rounded p-4 flex flex-col gap-3.5">
      <div className="flex items-baseline justify-between border-b border-[#E3E0D8] pb-2.5">
        <h2 className="font-serif text-[16px] font-medium text-[#111110]">Threat Advisory Ingestion</h2>
        <span className="font-mono text-[10.5px] text-[#78716C]">{ocTier} Profile</span>
      </div>

      {/* Presets */}
      <div>
        <div className="text-[11px] text-[#78716C] mb-1.5">Reference scenarios</div>
        <div className="grid grid-cols-2 gap-1.5">
          {AUDITOR_PRESETS.map((p) => {
            const isTrap = p.id === 'hallucination-trap';
            return (
              <button
                type="button"
                key={p.id}
                onClick={() => {
                  onChangeTitle(p.title);
                  onChangeRawText(p.rawText);
                  onRun({ title: p.title, rawText: p.rawText, customClaims: p.customClaims });
                }}
                className={`text-left px-2.5 py-2 rounded border transition ${
                  isTrap
                    ? 'bg-[#FEF2F2] border-[#FECACA] hover:border-[#B91C1C]'
                    : 'bg-[#FAF9F6] border-[#E3E0D8] hover:border-[#1E3A5F]'
                }`}
              >
                <div className="text-[11.5px] font-medium text-[#111110] truncate">{p.label}</div>
                <div className={`font-mono text-[9.5px] mt-0.5 ${isTrap ? 'text-[#B91C1C]' : 'text-[#78716C]'}`}>
                  {p.tag}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      <div>
        <label htmlFor="audit-title" className="block text-[11px] text-[#57534E] mb-1">Assessment title</label>
        <input
          id="audit-title"
          value={title}
          onChange={(e) => onChangeTitle(e.target.value)}
          className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs text-[#111110]"
        />
      </div>

      <div>
        <label htmlFor="audit-raw-text" className="block text-[11px] text-[#57534E] mb-1">
          Raw threat advisory, CVE bulletin, or LLM hypothesis draft
        </label>
        <textarea
          id="audit-raw-text"
          rows={5}
          value={rawText}
          onChange={(e) => onChangeRawText(e.target.value)}
          placeholder="Paste any CVE advisory, APT report, or threat modeling hypothesis..."
          className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded p-2.5 text-xs font-mono text-[#111110] leading-relaxed"
        />
      </div>

      {/* Synthesis Provider Selector */}
      <div className="p-3 rounded bg-[#FAF9F6] border border-[#E3E0D8] space-y-2">
        <div className="text-[11px] text-[#57534E] font-medium">
          Synthesis engine <span className="text-[#78716C] font-normal">(all claims pass 6-Gate kernel)</span>
        </div>
        <div className="grid grid-cols-5 gap-1">
          {(
            [
              { id: 'deterministic', label: 'Local' },
              { id: 'openrouter', label: 'OpenRouter' },
              { id: 'openai', label: 'OpenAI' },
              { id: 'anthropic', label: 'Anthropic' },
              { id: 'gemini', label: 'Gemini' },
            ] as const
          ).map((opt) => (
            <button
              type="button"
              key={opt.id}
              onClick={() => onChangeProvider(opt.id)}
              className={`py-1.5 px-1 rounded text-[10.5px] font-mono border transition ${
                provider === opt.id
                  ? 'bg-[#111110] border-[#111110] text-white font-medium'
                  : 'bg-white border-[#E3E0D8] text-[#57534E] hover:border-[#111110]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        {provider !== 'deterministic' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
            <div>
              <label htmlFor="audit-api-key" className="text-[10px] font-mono text-[#78716C] block mb-1">
                API Key {envByokConfigured[provider] ? '(env configured)' : '(memory-only)'}
              </label>
              <input
                id="audit-api-key"
                type="password"
                value={apiKey}
                onChange={(e) => onChangeApiKey(e.target.value)}
                placeholder={envByokConfigured[provider] ? 'Using server .env' : `Enter ${provider} key`}
                className="w-full bg-white border border-[#D6D3CB] rounded px-2 py-1 text-xs font-mono text-[#111110]"
              />
            </div>
            <div>
              <label htmlFor="audit-model-override" className="text-[10px] font-mono text-[#78716C] block mb-1">
                Model override
              </label>
              <input
                id="audit-model-override"
                value={model}
                onChange={(e) => onChangeModel(e.target.value)}
                placeholder={
                  provider === 'openrouter'
                    ? 'anthropic/claude-3.5-sonnet'
                    : provider === 'openai'
                      ? 'gpt-4o-mini'
                      : provider === 'anthropic'
                        ? 'claude-3-5-sonnet-latest'
                        : 'gemini-2.0-flash'
                }
                className="w-full bg-white border border-[#D6D3CB] rounded px-2 py-1 text-xs font-mono text-[#111110]"
              />
            </div>
          </div>
        )}
      </div>

      {error && (
        <div className="p-2.5 rounded bg-[#FEF2F2] border border-[#FECACA] text-xs font-mono text-[#B91C1C]">
          {error}
        </div>
      )}

      <button
        type="button"
        onClick={() => onRun()}
        disabled={loading}
        className="w-full py-2 px-4 rounded bg-[#111110] hover:bg-[#292524] disabled:opacity-50 text-[#F7F6F2] text-xs font-medium transition"
      >
        {loading ? 'Running 6-Gate Verification…' : 'Synthesize, Verify & Persist Dossier'}
      </button>

      {/* Live FTS5 Forensic Ledger Search + Persisted SQLite Ledger */}
      <div className="border-t border-[#E3E0D8] pt-3 space-y-2">
        <div className="relative flex items-center">
          <Search className="w-3.5 h-3.5 text-[#78716C] absolute left-2.5 pointer-events-none" aria-hidden="true" />
          <input
            type="search"
            aria-label="Forensic full-text search across persisted SQLite dossiers and claims"
            value={ftsQuery}
            onChange={(e) => onSearchLedger(e.target.value)}
            placeholder="FTS5 forensic search (CVE-2025-23266, NVIDIAScape, AML.T0044)…"
            className="w-full bg-[#FCFBF8] border border-[#D6D3CB] focus:border-[#1E3A5F] focus:outline-none rounded pl-8 pr-16 py-1.5 text-[11px] font-mono text-[#111110]"
          />
          {ftsQuery.trim().length > 0 && (
            <button
              type="button"
              onClick={() => onSearchLedger('')}
              aria-label="Clear FTS5 forensic search"
              className="absolute right-1.5 px-1.5 py-0.5 rounded text-[10px] font-mono text-[#57534E] hover:text-[#111110] hover:bg-[#EDEAE2] inline-flex items-center gap-0.5 transition"
            >
              <X className="w-3 h-3" aria-hidden="true" />
              <span>Clear</span>
            </button>
          )}
        </div>
        <div className="flex items-center justify-between text-[11px] text-[#78716C]" aria-live="polite">
          <span>
            Persisted SQLite ledger{' '}
            <strong className="font-mono text-[#111110]">
              ({savedDossiers.length} {ftsQuery.trim() ? (savedDossiers.length === 1 ? 'match' : 'matches') : 'saved'})
            </strong>
          </span>
          <span className="font-mono text-[10px] text-[#1E3A5F]">
            {ftsElapsedMs !== null ? `FTS5 ${ftsElapsedMs} ms` : 'SQLite WAL · FTS5'}
          </span>
        </div>
        <div className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded max-h-40 overflow-y-auto">
          {savedDossiers.length === 0 ? (
            <div className="px-2.5 py-3 text-[11px] font-mono text-[#78716C] text-center bg-[#FAF9F6]">
              No signed dossiers matched &ldquo;{ftsQuery}&rdquo;
            </div>
          ) : (
            savedDossiers.map((item) => {
              const active = activeDossierId === item.dossierId;
              return (
                <button
                  type="button"
                  key={item.dossierId}
                  onClick={() => onSelectSaved(item.dossierId)}
                  className={`w-full text-left px-2.5 py-2 text-[11px] flex items-center justify-between gap-2 transition ${
                    active ? 'bg-[#F2F0EA] font-medium text-[#111110]' : 'bg-white hover:bg-[#FAF9F6] text-[#44403C]'
                  }`}
                >
                  <div className="min-w-0 truncate">
                    <span className="font-mono text-[#1E3A5F] mr-1.5">{item.dossierId}</span>
                    <span>{item.inputTitle}</span>
                  </div>
                  <span
                    className={`font-mono text-[9.5px] shrink-0 ${
                      item.signoffStatus === 'SIGNED_OFF'
                        ? 'text-[#166534] font-semibold'
                        : item.signoffStatus === 'IN_REVIEW'
                          ? 'text-[#92400E]'
                          : 'text-[#78716C]'
                    }`}
                  >
                    {item.signoffStatus} · {item.reviewCount}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
