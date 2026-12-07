import fs from 'node:fs/promises';
import path from 'node:path';
import type {
  AiDcCveRecord,
  IntelSourceManifest,
  VerifiedIntelCorpus,
} from '../shared/types.js';
import { buildMerkleTree, hashCanonical } from '../verifier/crypto.js';
import { CURATED_AI_DC_CVES, UPSTREAM_URLS } from './sync/aiDcCves.js';
import {
  fetchCisaKevFeed,
  fetchCvelistV5Enrichment,
  fetchFirstOrgEpssScores,
  fetchMitreAtlasFeed,
  fetchMitreAttackFeed,
  verifyAiDcCvesAgainstNvd,
} from './sync/feedFetchers.js';

export { CURATED_AI_DC_CVES, UPSTREAM_URLS };

export async function syncLiveIntelCorpus(outputFilePath?: string): Promise<VerifiedIntelCorpus> {
  const fetchedAt = new Date().toISOString();

  const [atlas, kev, attack, nvdMap] = await Promise.all([
    fetchMitreAtlasFeed(),
    fetchCisaKevFeed(),
    fetchMitreAttackFeed(),
    verifyAiDcCvesAgainstNvd(CURATED_AI_DC_CVES.map((c) => c.cveID)),
  ]);

  // Fetch live real EPSS scores from FIRST.org API + official CVEProject/cvelistV5 CVSS/CPE/descriptions
  const allCveIds = [
    ...CURATED_AI_DC_CVES.map((c) => c.cveID),
    ...kev.records.map((k) => k.cveID),
  ];
  const [epssMap, cveV5Map] = await Promise.all([
    fetchFirstOrgEpssScores(allCveIds),
    fetchCvelistV5Enrichment(kev.records.map((k) => k.cveID), 12),
  ]);

  let kevCvssCount = 0;
  let kevProductsCount = 0;
  const enrichedKevRecords = kev.records.map((rec) => {
    const upperId = rec.cveID.toUpperCase();
    const liveEpss = epssMap.get(upperId);
    const v5 = cveV5Map.get(upperId);
    const fallbackCpe =
      rec.vendorProject && rec.product
        ? [
            `${rec.vendorProject.toLowerCase().replace(/[^a-z0-9._-]+/g, '_')}:${rec.product.toLowerCase().replace(/[^a-z0-9._-]+/g, '_')}`,
          ]
        : [];
    const nvdCpeProducts = v5 && v5.nvdCpeProducts.length > 0 ? v5.nvdCpeProducts : fallbackCpe;
    const affectedProducts =
      v5 && v5.affectedProducts.length > 0
        ? v5.affectedProducts
        : [`${rec.vendorProject} ${rec.product}`.trim()];
    if (v5?.cvssVector) kevCvssCount++;
    if (affectedProducts.length > 0) kevProductsCount++;
    return {
      ...rec,
      epssScore: liveEpss?.epss,
      epssDate: liveEpss?.date,
      epssSource: liveEpss ? ('FIRST.org API' as const) : ('assumed' as const),
      cvssScore: v5?.cvssScore,
      cvssVector: v5?.cvssVector,
      nvdCpeProducts,
      affectedProducts,
      cveDescription: v5?.cveDescription,
      nvdVerified: Boolean(v5?.verified),
      cveSource: v5?.verified ? 'CVEProject/cvelistV5 + CISA KEV' : 'CISA KEV',
    };
  });

  const kevEnrichedSha = hashCanonical({ rawKevSha: kev.sha256, enrichedKevRecords });

  let nvdVerifiedCount = 0;
  let epssLiveCount = 0;
  const aiDcCves: AiDcCveRecord[] = CURATED_AI_DC_CVES.map((cve) => {
    const nvd = nvdMap.get(cve.cveID);
    const liveEpss = epssMap.get(cve.cveID.toUpperCase());
    const nvdVerified = Boolean(nvd?.liveVerified && nvd?.nvdDescription);
    if (nvdVerified) nvdVerifiedCount++;
    if (liveEpss) epssLiveCount++;
    const publishedYear =
      nvd?.published && /^\d{4}/.test(nvd.published) ? Number(nvd.published.slice(0, 4)) : cve.publishedYear;
    const upstreamSummary = nvd?.nvdDescription ?? kev.kevDescById.get(cve.cveID) ?? '';
    return {
      ...cve,
      summary: upstreamSummary,
      cvssScore: nvd?.nvdCvssScore ?? cve.cvssScore,
      cvssVector: nvd?.nvdCvssVector,
      epssScore: liveEpss ? liveEpss.epss : 0,
      epssDate: liveEpss?.date,
      epssSource: liveEpss ? 'FIRST.org API' : 'assumed',
      nvdVerified,
      nvdCpeProducts: nvd?.nvdCpeProducts,
      publishedYear,
      inKev: cve.inKev || kev.kevIdSet.has(cve.cveID),
    };
  });

  const aiDcSha = hashCanonical({ aiDcCves, nvdVerifiedCount, epssLiveCount, fetchedAt });

  const manifests: IntelSourceManifest[] = [
    {
      id: 'mitre-atlas',
      name: 'MITRE ATLAS (Adversarial Threat Landscape for AI Systems)',
      upstreamUrl: UPSTREAM_URLS.atlas,
      fetchedAt,
      etag: atlas.etag,
      sha256: atlas.sha256,
      recordCount: atlas.techniques.length,
      liveFetched: true,
    },
    {
      id: 'mitre-attack',
      name: 'MITRE ATT&CK Enterprise STIX 2.1 (Nation-State TTPs & APTs)',
      upstreamUrl: UPSTREAM_URLS.attack,
      fetchedAt,
      etag: attack.etag,
      sha256: attack.sha256,
      recordCount: attack.techniques.length + attack.aptGroups.length,
      liveFetched: true,
    },
    {
      id: 'cisa-kev',
      name: `CISA KEV + CVEProject/cvelistV5 (${kevCvssCount}/${kev.records.length} CVSS · ${kevProductsCount}/${kev.records.length} Products)`,
      upstreamUrl: UPSTREAM_URLS.cisaKev,
      fetchedAt,
      etag: kev.etag,
      sha256: kevEnrichedSha,
      recordCount: kev.records.length,
      liveFetched: true,
    },
    {
      id: 'ai-dc-cves',
      name: `AI Datacenter & GPU Infrastructure CVE Index (${nvdVerifiedCount}/${aiDcCves.length} Live NVD 2.0 · ${epssLiveCount}/${aiDcCves.length} FIRST.org EPSS)`,
      upstreamUrl: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
      fetchedAt,
      etag: null,
      sha256: aiDcSha,
      recordCount: aiDcCves.length,
      liveFetched: nvdVerifiedCount > 0,
    },
  ];

  const merkle = buildMerkleTree(manifests.map((m) => m.sha256));

  const corpus: VerifiedIntelCorpus = {
    generatedAt: fetchedAt,
    corpusMerkleRoot: merkle.root,
    manifests,
    atlasTechniques: atlas.techniques,
    attackTechniques: attack.techniques,
    aptGroups: attack.aptGroups,
    cisaKevs: enrichedKevRecords,
    aiDcCves,
  };

  if (outputFilePath) {
    await fs.mkdir(path.dirname(outputFilePath), { recursive: true });
    await fs.writeFile(outputFilePath, JSON.stringify(corpus, null, 2), 'utf-8');
  }

  return corpus;
}
