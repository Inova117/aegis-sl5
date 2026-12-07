import yaml from 'js-yaml';
import type {
  AptGroupRecord,
  AtlasTechniqueRecord,
  AttackTechniqueRecord,
  CisaKevRecord,
} from '../../shared/types.js';
import { sha256Hex } from '../../verifier/crypto.js';
import { APT_OC_ESTIMATE, UPSTREAM_URLS } from './aiDcCves.js';
import { classifyKevForAiDc, inferAtlasLayers, inferAttackLayers } from './classifiers.js';

interface RawAtlasYaml {
  matrices?: Array<{
    techniques?: Array<{
      id: string;
      name: string;
      description?: string;
      tactics?: string[];
    }>;
  }>;
}

interface StixBundle {
  objects: Array<{
    type: string;
    id: string;
    name?: string;
    description?: string;
    aliases?: string[];
    revoked?: boolean;
    x_mitre_deprecated?: boolean;
    x_mitre_platforms?: string[];
    kill_chain_phases?: Array<{ phase_name: string }>;
    external_references?: Array<{ source_name: string; external_id?: string; url?: string }>;
    relationship_type?: string;
    source_ref?: string;
    target_ref?: string;
  }>;
}

interface RawKevFeed {
  catalogVersion?: string;
  dateReleased?: string;
  count?: number;
  vulnerabilities: Array<{
    cveID: string;
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    shortDescription: string;
    requiredAction: string;
    knownRansomwareCampaignUse?: string;
  }>;
}

async function fetchWithTimeout(url: string, timeoutMs = 25000): Promise<{ text: string; etag: string | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'AEGIS-SL5-ThreatIntelEngine/1.0 (+https://apartresearch.com)',
        Accept: 'application/json, text/plain, */*',
      },
    });
    if (!res.ok) {
      throw new Error(`Upstream HTTP ${res.status} for ${url}`);
    }
    const text = await res.text();
    return { text, etag: res.headers.get('etag') };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchMitreAtlasFeed(): Promise<{
  sha256: string;
  etag: string | null;
  techniques: AtlasTechniqueRecord[];
}> {
  const resp = await fetchWithTimeout(UPSTREAM_URLS.atlas, 25000);
  const parsed = yaml.load(resp.text) as RawAtlasYaml;
  const rawTechs = parsed?.matrices?.[0]?.techniques ?? [];
  const techniques: AtlasTechniqueRecord[] = rawTechs
    .filter((t) => Boolean(t.id && t.name))
    .map((t) => {
      const tactics = Array.isArray(t.tactics) ? t.tactics : [];
      const cleanDesc = (t.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 600);
      return {
        id: t.id,
        name: t.name,
        tactics,
        description: cleanDesc,
        applicableLayers: inferAtlasLayers(t.name, cleanDesc, tactics),
        url: `https://atlas.mitre.org/techniques/${t.id}`,
        source: 'mitre-atlas' as const,
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));

  return { sha256: sha256Hex(resp.text), etag: resp.etag, techniques };
}

export async function fetchCisaKevFeed(): Promise<{
  sha256: string;
  etag: string | null;
  kevIdSet: Set<string>;
  kevDescById: Map<string, string>;
  records: CisaKevRecord[];
}> {
  const resp = await fetchWithTimeout(UPSTREAM_URLS.cisaKev, 25000);
  const raw = JSON.parse(resp.text) as RawKevFeed;
  const allKevs = raw.vulnerabilities ?? [];
  const kevIdSet = new Set(allKevs.map((k) => k.cveID));
  const kevDescById = new Map<string, string>();
  for (const k of allKevs) {
    if (k.cveID && k.shortDescription) {
      kevDescById.set(k.cveID, k.shortDescription.replace(/\s+/g, ' ').trim());
    }
  }

  const records: CisaKevRecord[] = allKevs
    .map((v) => {
      const cls = classifyKevForAiDc(v);
      return {
        cveID: v.cveID,
        vendorProject: v.vendorProject,
        product: v.product,
        vulnerabilityName: v.vulnerabilityName,
        dateAdded: v.dateAdded,
        shortDescription: v.shortDescription,
        requiredAction: v.requiredAction,
        knownRansomwareCampaignUse: v.knownRansomwareCampaignUse ?? 'Unknown',
        dcRelevant: cls.relevant,
        mappedLayers: cls.layers,
        mappedComponents: cls.components,
        url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
        source: 'cisa-kev' as const,
      };
    })
    .filter((k) => k.dcRelevant)
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, 260);

  return { sha256: sha256Hex(resp.text), etag: resp.etag, kevIdSet, kevDescById, records };
}

export async function fetchMitreAttackFeed(): Promise<{
  sha256: string;
  etag: string | null;
  techniques: AttackTechniqueRecord[];
  aptGroups: AptGroupRecord[];
}> {
  const resp = await fetchWithTimeout(UPSTREAM_URLS.attack, 45000);
  const stix = JSON.parse(resp.text) as StixBundle;

  const stixIdToTechId = new Map<string, string>();
  const techniques: AttackTechniqueRecord[] = [];
  const aptCandidates: Array<{
    stixId: string;
    id: string;
    name: string;
    aliases: string[];
    description: string;
    url: string;
  }> = [];

  // Ingest the FULL live MITRE ATT&CK Enterprise STIX 2.1 taxonomy (all non-revoked techniques,
  // sub-techniques, and intrusion sets — zero artificial ID whitelist).
  for (const obj of stix.objects ?? []) {
    if (obj.revoked || obj.x_mitre_deprecated) continue;
    const mitreRef = obj.external_references?.find((r) => r.source_name === 'mitre-attack');
    const extId = mitreRef?.external_id;
    if (!extId) continue;

    if (obj.type === 'attack-pattern' && /^T\d{4}(?:\.\d{3})?$/i.test(extId)) {
      stixIdToTechId.set(obj.id, extId);
      const tactics = (obj.kill_chain_phases ?? []).map((p) => p.phase_name);
      const cleanDesc = (obj.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 520);
      techniques.push({
        id: extId,
        name: obj.name ?? extId,
        tactics,
        description: cleanDesc,
        platforms: obj.x_mitre_platforms ?? [],
        applicableLayers: inferAttackLayers(obj.name ?? '', cleanDesc, tactics),
        url: mitreRef?.url ?? `https://attack.mitre.org/techniques/${extId.replace('.', '/')}/`,
        source: 'mitre-attack',
      });
    } else if (obj.type === 'intrusion-set' && obj.name && /^G\d{4}$/i.test(extId)) {
      aptCandidates.push({
        stixId: obj.id,
        id: extId,
        name: obj.name,
        aliases: (obj.aliases ?? []).slice(0, 6),
        description: (obj.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 520),
        url: mitreRef?.url ?? `https://attack.mitre.org/groups/${extId}/`,
      });
    }
  }

  const aptTechMap = new Map<string, Set<string>>();
  for (const obj of stix.objects ?? []) {
    if (obj.type === 'relationship' && obj.relationship_type === 'uses' && obj.source_ref && obj.target_ref) {
      const techId = stixIdToTechId.get(obj.target_ref);
      if (techId) {
        if (!aptTechMap.has(obj.source_ref)) aptTechMap.set(obj.source_ref, new Set());
        aptTechMap.get(obj.source_ref)!.add(techId);
      }
    }
  }

  const aptGroups: AptGroupRecord[] = aptCandidates
    .map((g) => ({
      id: g.id,
      name: g.name,
      aliases: g.aliases,
      description: g.description,
      estimatedOC: APT_OC_ESTIMATE[g.name] ?? 'OC4',
      techniqueIds: Array.from(aptTechMap.get(g.stixId) ?? []).sort(),
      url: g.url,
      source: 'mitre-attack' as const,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  techniques.sort((a, b) => a.id.localeCompare(b.id));
  return { sha256: sha256Hex(resp.text), etag: resp.etag, techniques, aptGroups };
}

interface RawNvdResponse {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      published?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      metrics?: {
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; vectorString?: string } }>;
      };
      configurations?: Array<{
        nodes?: Array<{
          cpeMatch?: Array<{ criteria?: string; vulnerable?: boolean }>;
        }>;
      }>;
    };
  }>;
}

export interface NvdLiveVerification {
  cveID: string;
  published?: string;
  nvdCvssScore?: number;
  nvdCvssVector?: string;
  nvdDescription?: string;
  nvdCpeProducts?: string[];
  liveVerified: boolean;
}

export {
  type CvelistV5Enrichment,
  buildCvelistV5Url,
  fetchCvelistV5Enrichment,
} from './cvelistV5Fetcher.js';

export interface EpssRecord {
  cve: string;
  epss: number;
  date: string;
}

/**
 * Fetches live real EPSS (Exploit Prediction Scoring System) scores from FIRST.org API.
 * Batches up to 80 CVE IDs per HTTPS call.
 */
export async function fetchFirstOrgEpssScores(cveIds: string[]): Promise<Map<string, EpssRecord>> {
  const unique = Array.from(new Set(cveIds.map((c) => c.toUpperCase())));
  const out = new Map<string, EpssRecord>();
  const batchSize = 80;

  for (let i = 0; i < unique.length; i += batchSize) {
    const batch = unique.slice(i, i + batchSize);
    try {
      const url = `${UPSTREAM_URLS.firstEpss}?cve=${encodeURIComponent(batch.join(','))}`;
      const resp = await fetchWithTimeout(url, 20000);
      const parsed = JSON.parse(resp.text) as {
        data?: Array<{ cve?: string; epss?: string; date?: string }>;
      };
      for (const row of parsed.data ?? []) {
        if (row.cve && row.epss !== undefined) {
          const val = Number(row.epss);
          if (Number.isFinite(val)) {
            out.set(row.cve.toUpperCase(), {
              cve: row.cve.toUpperCase(),
              epss: Number(val.toFixed(5)),
              date: row.date ?? new Date().toISOString().slice(0, 10),
            });
          }
        }
      }
    } catch {
      // Fallback handled explicitly as 'assumed' in sync.ts
    }
  }
  return out;
}

/**
 * Live-verifies curated AI Datacenter & GPU CVEs against NIST NVD API v2.0,
 * fetching authoritative NVD English descriptions, CPE product strings, and CVSS v3.1 scores.
 * Honors NVD public rate limit (5 requests / 30s without API key -> 6.2s spacing) so all 16/16 verify.
 */
export async function verifyAiDcCvesAgainstNvd(cveIds: string[]): Promise<Map<string, NvdLiveVerification>> {
  const results = new Map<string, NvdLiveVerification>();
  const apiKey = process.env.NVD_API_KEY?.trim();
  const spacingMs = apiKey ? 200 : 6200;

  for (let idx = 0; idx < cveIds.length; idx++) {
    const cveID = cveIds[idx];
    let fetched = false;
    for (let attempt = 0; attempt < 3 && !fetched; attempt++) {
      try {
        const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveID)}`;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 16000);
        try {
          const headers: Record<string, string> = {
            'User-Agent': 'AEGIS-SL5-ThreatIntelEngine/1.0 (+https://apartresearch.com)',
            Accept: 'application/json',
          };
          if (apiKey) headers.apiKey = apiKey;
          const res = await fetch(url, { signal: controller.signal, headers });
          if (res.status === 429 || res.status === 503) {
            await new Promise((r) => setTimeout(r, 6500));
            continue;
          }
          if (!res.ok) throw new Error(`NVD HTTP ${res.status}`);
          const parsed = (await res.json()) as RawNvdResponse;
          const cve = parsed.vulnerabilities?.[0]?.cve;
          const cvssData = cve?.metrics?.cvssMetricV31?.[0]?.cvssData;
          const nvdCvssScore = cvssData?.baseScore;
          const nvdCvssVector = cvssData?.vectorString;
          const rawEn = cve?.descriptions?.find((d) => d.lang === 'en')?.value;
          const nvdDescription = rawEn ? rawEn.replace(/\s+/g, ' ').trim().slice(0, 800) : undefined;
          const vulnerableCpes = new Set<string>();
          const allCpes = new Set<string>();
          for (const cfg of cve?.configurations ?? []) {
            for (const node of cfg.nodes ?? []) {
              for (const m of node.cpeMatch ?? []) {
                const parts = (m.criteria ?? '').split(':');
                if (parts.length >= 5 && parts[3] && parts[4]) {
                  const vp = `${parts[3]}:${parts[4]}`;
                  allCpes.add(vp);
                  if (m.vulnerable !== false) {
                    vulnerableCpes.add(vp);
                  }
                }
              }
            }
          }
          const cpeList = vulnerableCpes.size > 0 ? Array.from(vulnerableCpes) : Array.from(allCpes);
          results.set(cveID, {
            cveID,
            published: cve?.published,
            nvdCvssScore,
            nvdCvssVector,
            nvdDescription,
            nvdCpeProducts: cpeList.slice(0, 16),
            liveVerified: Boolean(cve?.id && nvdDescription),
          });
          fetched = true;
        } finally {
          clearTimeout(timer);
        }
      } catch {
        if (attempt === 2) {
          results.set(cveID, { cveID, liveVerified: false });
        } else {
          await new Promise((r) => setTimeout(r, 2500));
        }
      }
    }
    if (idx < cveIds.length - 1) {
      await new Promise((r) => setTimeout(r, spacingMs));
    }
  }
  return results;
}
