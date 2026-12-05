import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { api, type CorpusResponse } from '../api';

interface CorpusViewProps {
  onSendToAuditor: (title: string, rawText: string) => void;
  onCorpusSynced?: () => void;
}

type CorpusTab = 'ai-dc-cves' | 'mitre-atlas' | 'mitre-attack' | 'apt-groups' | 'cisa-kev';

export const CorpusView: React.FC<CorpusViewProps> = ({ onSendToAuditor, onCorpusSynced }) => {
  const [data, setData] = useState<CorpusResponse | null>(null);
  const [query, setQuery] = useState('');
  const [tab, setTab] = useState<CorpusTab>('ai-dc-cves');
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);

  const loadCorpus = useCallback(async (q: string) => {
    setLoading(true);
    try {
      setData(await api.corpus(q, 'all'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCorpus('');
  }, [loadCorpus]);

  const handleLiveSync = async () => {
    setSyncing(true);
    setSyncNotice(null);
    try {
      const res = await api.syncIntel();
      setSyncNotice(
        res.changed
          ? `Live sync updated corpus — New Merkle Root: ${res.newRoot.slice(0, 22)}…`
          : `Live sync verified — Upstream feeds match pinned Merkle Root ${res.newRoot.slice(0, 22)}…`,
      );
      await loadCorpus(query);
      onCorpusSynced?.();
    } catch (err) {
      setSyncNotice(`Sync warning: ${err instanceof Error ? err.message : 'Unable to reach upstream'}`);
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-white border border-[#E3E0D8] rounded p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2 pb-3 mb-3 border-b border-[#E3E0D8]">
          <div>
            <h2 className="font-serif text-[17px] font-medium text-[#111110]">
              SHA-256 Verified Threat Intelligence Corpus
            </h2>
            {data && (
              <div className="font-mono text-[10.5px] text-[#78716C] mt-0.5">
                Corpus Merkle Root: <span className="text-[#166534] font-medium">{data.corpusMerkleRoot}</span>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => void handleLiveSync()}
            disabled={syncing}
            className="px-3 py-1.5 rounded bg-[#111110] hover:bg-[#292524] text-[#F7F6F2] text-xs font-medium flex items-center gap-1.5 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
            {syncing ? 'Syncing Upstream…' : 'Live Sync Upstream Feeds'}
          </button>
        </div>

        {syncNotice && (
          <div className="mb-3 p-2.5 rounded bg-[#F0FDF4] border border-[#BBF7D0] text-xs font-mono text-[#166534]">
            {syncNotice}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {(data?.manifests ?? []).map((m) => (
            <div key={m.id} className="p-3 rounded bg-[#FAF9F6] border border-[#E3E0D8] text-xs">
              <div className="flex items-center justify-between font-mono">
                <span className="font-semibold text-[#1E3A5F] uppercase">{m.id}</span>
                <span className="text-[#166534] font-semibold">{m.recordCount} recs</span>
              </div>
              <div className="text-[#44403C] text-[11.5px] mt-1 line-clamp-1">{m.name}</div>
              <div className="font-mono text-[10px] text-[#78716C] mt-1.5">SHA-256: {m.sha256.slice(0, 20)}…</div>
              <div className="flex items-center justify-between text-[10px] font-mono text-[#78716C] mt-1">
                <span>{new Date(m.fetchedAt).toISOString().slice(0, 16)}Z</span>
                <a href={m.upstreamUrl} target="_blank" rel="noreferrer" className="text-[#1E3A5F] hover:underline">
                  Upstream ↗
                </a>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="bg-white border border-[#E3E0D8] rounded p-4 space-y-3">
        <div className="flex flex-col md:flex-row gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#78716C] absolute left-3 top-2.5" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void loadCorpus(query);
              }}
              placeholder="Okapi BM25 search across MITRE ATLAS, ATT&CK, CISA KEV, APTs & AI-DC CVEs…"
              className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded pl-9 pr-3 py-2 text-xs font-mono text-[#111110] focus:outline-none focus:border-[#1E3A5F]"
            />
          </div>
          <div className="flex gap-1.5">
            <button
              type="button"
              onClick={() => void loadCorpus(query)}
              className="px-3.5 py-2 rounded bg-[#1E3A5F] hover:bg-[#162C49] text-white text-xs font-medium"
            >
              BM25 Search
            </button>
            {query && (
              <button
                type="button"
                onClick={() => {
                  setQuery('');
                  void loadCorpus('');
                }}
                className="px-3 py-2 rounded border border-[#D6D3CB] bg-white text-[#57534E] text-xs"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {data?.searchMode ? (
          <div className="space-y-2">
            <div className="text-xs font-mono text-[#1E3A5F]">
              BM25 ranked matches for &ldquo;{data.query}&rdquo; ({data.hits?.length ?? 0} verified records)
            </div>
            <div className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded max-h-[500px] overflow-y-auto">
              {(data.hits ?? []).map((hit) => (
                <div key={`${hit.evidence.source}-${hit.evidence.id}`} className="p-3 hover:bg-[#FAF9F6]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs">
                      <span className="font-mono text-[10px] text-[#78716C] uppercase mr-2">{hit.evidence.source}</span>
                      <span className="font-mono font-semibold text-[#111110]">{hit.evidence.title}</span>
                    </div>
                    <div className="flex items-center gap-3 font-mono text-[10.5px]">
                      <span className="text-[#166534]">BM25 {hit.score.toFixed(2)}</span>
                      <button
                        type="button"
                        onClick={() => onSendToAuditor(`Audit ${hit.evidence.id}`, `${hit.evidence.title}. ${hit.evidence.excerpt}`)}
                        className="text-[#1E3A5F] hover:underline"
                      >
                        Audit in 6-Gate →
                      </button>
                    </div>
                  </div>
                  <p className="text-xs text-[#57534E] mt-1 leading-relaxed">{hit.evidence.excerpt}</p>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <>
            <div className="flex flex-wrap gap-5 border-b border-[#E3E0D8]">
              {(
                [
                  { id: 'ai-dc-cves', label: `AI-DC CVEs (${data?.aiDcCves?.length ?? 0})` },
                  { id: 'mitre-atlas', label: `MITRE ATLAS (${data?.atlasTechniques?.length ?? 0})` },
                  { id: 'mitre-attack', label: `MITRE ATT&CK (${data?.attackTechniques?.length ?? 0})` },
                  { id: 'apt-groups', label: `Nation-State APTs (${data?.aptGroups?.length ?? 0})` },
                  { id: 'cisa-kev', label: `CISA KEV Infra (${data?.cisaKevs?.length ?? 0})` },
                ] as const
              ).map((t) => (
                <button
                  type="button"
                  key={t.id}
                  onClick={() => setTab(t.id)}
                  className={`pb-2 text-xs font-medium border-b-2 transition ${
                    tab === t.id
                      ? 'border-[#111110] text-[#111110]'
                      : 'border-transparent text-[#78716C] hover:text-[#111110]'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {loading ? (
              <div className="text-xs font-mono text-[#78716C] py-8 text-center">Loading verified corpus…</div>
            ) : (
              <div className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded max-h-[500px] overflow-y-auto">
                {tab === 'ai-dc-cves' &&
                  (data?.aiDcCves ?? []).map((cve) => (
                    <div key={cve.cveID} className="p-3 hover:bg-[#FAF9F6]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-[#B91C1C]">{cve.cveID}</span>
                          <span className="text-xs font-medium text-[#111110]">{cve.title}</span>
                          {cve.inKev && <span className="font-mono text-[10px] font-semibold text-[#B91C1C]">· CISA KEV</span>}
                        </div>
                        <div className="flex items-center gap-3 font-mono text-[10.5px]">
                          <span className="text-[#57534E]">CVSS {cve.cvssScore} · EPSS {(cve.epssScore * 100).toFixed(0)}%</span>
                          <button
                            type="button"
                            onClick={() => onSendToAuditor(
                                `${cve.cveID} Impact Assessment`,
                                `${cve.cveID} (${cve.component}): ${cve.summary} Mapped techniques: ${cve.mitreTechniqueIds.join(', ')}.`,
                              )
                            }
                            className="text-[#1E3A5F] hover:underline"
                          >
                            Audit →
                          </button>
                        </div>
                      </div>
                      <p className="text-xs text-[#57534E] mt-1 leading-relaxed">{cve.summary}</p>
                      <div className="mt-1.5 font-mono text-[10px] text-[#78716C]">
                        {cve.mitreTechniqueIds.join(' · ')} — {cve.mappedLayers.join(', ')}
                      </div>
                    </div>
                  ))}

                {tab === 'mitre-atlas' &&
                  (data?.atlasTechniques ?? []).slice(0, 80).map((t) => (
                    <div key={t.id} className="p-3 hover:bg-[#FAF9F6]">
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <span className="font-mono text-xs font-semibold text-[#1E3A5F] mr-2">{t.id}</span>
                          <span className="text-xs font-medium text-[#111110]">{t.name}</span>
                        </div>
                        <a href={t.url} target="_blank" rel="noreferrer" className="font-mono text-[10px] text-[#166534] hover:underline">
                          ATLAS ↗
                        </a>
                      </div>
                      <p className="text-xs text-[#57534E] mt-1 line-clamp-2">{t.description}</p>
                    </div>
                  ))}

                {tab === 'mitre-attack' &&
                  (data?.attackTechniques ?? []).map((t) => (
                    <div key={t.id} className="p-3 hover:bg-[#FAF9F6]">
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <span className="font-mono text-xs font-semibold text-[#1E3A5F] mr-2">{t.id}</span>
                          <span className="text-xs font-medium text-[#111110]">{t.name}</span>
                        </div>
                        <div className="flex items-center gap-2 font-mono text-[10px]">
                          <span className="text-[#78716C]">{t.tactics.join(', ')}</span>
                          <a href={t.url} target="_blank" rel="noreferrer" className="text-[#166534] hover:underline">
                            ATT&amp;CK ↗
                          </a>
                        </div>
                      </div>
                      <p className="text-xs text-[#57534E] mt-1 line-clamp-2">{t.description}</p>
                    </div>
                  ))}

                {tab === 'apt-groups' &&
                  (data?.aptGroups ?? []).map((g) => (
                    <div key={g.id} className="p-3 hover:bg-[#FAF9F6]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-[#B91C1C]">{g.id}</span>
                          <span className="text-xs font-semibold text-[#111110]">{g.name}</span>
                          <span className="font-mono text-[10px] text-[#B91C1C]">({g.estimatedOC})</span>
                        </div>
                        <button
                          type="button"
                          onClick={() => onSendToAuditor(
                              `${g.name} (${g.id}) Frontier DC Threat Profile`,
                              `Nation-state threat actor ${g.name} (${g.id}, estimated ${g.estimatedOC}) targeting frontier AI datacenter infrastructure. Observed STIX techniques include ${g.techniqueIds.slice(0, 6).join(', ')}. ${g.description}`,
                            )
                          }
                          className="font-mono text-[10.5px] text-[#1E3A5F] hover:underline"
                        >
                          Model {g.name} →
                        </button>
                      </div>
                      <p className="text-xs text-[#57534E] mt-1 leading-relaxed">{g.description}</p>
                      <div className="font-mono text-[10px] text-[#78716C] mt-1">
                        {g.techniqueIds.length} STIX-linked techniques ({g.techniqueIds.slice(0, 8).join(', ')}…)
                      </div>
                    </div>
                  ))}

                {tab === 'cisa-kev' &&
                  (data?.cisaKevs ?? []).slice(0, 100).map((k) => (
                    <div key={k.cveID} className="p-3 hover:bg-[#FAF9F6]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span className="font-mono text-xs font-semibold text-[#B91C1C] mr-2">{k.cveID}</span>
                          <span className="text-xs font-medium text-[#111110]">
                            {k.vendorProject} {k.product} — {k.vulnerabilityName}
                          </span>
                        </div>
                        <span className="font-mono text-[10px] text-[#78716C]">Added {k.dateAdded}</span>
                      </div>
                      <p className="text-xs text-[#57534E] mt-1">{k.shortDescription}</p>
                    </div>
                  ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
