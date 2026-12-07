export interface CvelistV5Enrichment {
  cveID: string;
  cvssScore?: number;
  cvssVector?: string;
  nvdCpeProducts: string[];
  affectedProducts: string[];
  cveDescription?: string;
  verified: boolean;
  sourceUrl: string;
}

interface RawCveV5Metric {
  cvssV3_1?: { vectorString?: string; baseScore?: number };
  cvssV3_0?: { vectorString?: string; baseScore?: number };
  cvssV4_0?: { vectorString?: string; baseScore?: number };
}

interface RawCveV5Affected {
  vendor?: string;
  product?: string;
  cpes?: string[];
}

interface RawCveV5Container {
  descriptions?: Array<{ lang?: string; value?: string }>;
  metrics?: RawCveV5Metric[];
  affected?: RawCveV5Affected[];
}

interface RawCveV5Record {
  cveMetadata?: { cveId?: string; state?: string };
  containers?: {
    cna?: RawCveV5Container;
    adp?: RawCveV5Container[];
  };
}

const PLACEHOLDER_TOKENS = new Set(['n/a', 'na', 'unknown', 'unspecified', 'none', '-', '']);

export function buildCvelistV5Url(cveID: string): string | null {
  const m = cveID.trim().toUpperCase().match(/^CVE-(\d{4})-(\d+)$/);
  if (!m) return null;
  const year = m[1];
  const num = m[2];
  const bucket = num.length <= 3 ? '0xxx' : `${num.slice(0, -3)}xxx`;
  return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${year}/${bucket}/CVE-${year}-${num}.json`;
}

function isMeaningfulLabel(val?: string): val is string {
  if (!val) return false;
  return !PLACEHOLDER_TOKENS.has(val.trim().toLowerCase());
}

function normalizeCpeToken(val: string): string {
  return val
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function extractCvssFromContainers(containers: RawCveV5Container[]): {
  cvssVector?: string;
  cvssScore?: number;
} {
  let v31: { vectorString?: string; baseScore?: number } | undefined;
  let v30: { vectorString?: string; baseScore?: number } | undefined;
  let v40: { vectorString?: string; baseScore?: number } | undefined;

  for (const container of containers) {
    for (const metric of container.metrics ?? []) {
      if (!v31 && metric.cvssV3_1?.vectorString) v31 = metric.cvssV3_1;
      if (!v30 && metric.cvssV3_0?.vectorString) v30 = metric.cvssV3_0;
      if (!v40 && metric.cvssV4_0?.vectorString) v40 = metric.cvssV4_0;
    }
  }

  const chosen = v31 ?? v30 ?? v40;
  if (!chosen) return {};
  return {
    cvssVector: chosen.vectorString?.trim(),
    cvssScore: typeof chosen.baseScore === 'number' && Number.isFinite(chosen.baseScore) ? chosen.baseScore : undefined,
  };
}

function extractProductsFromContainers(containers: RawCveV5Container[]): {
  nvdCpeProducts: string[];
  affectedProducts: string[];
} {
  const cpeSet = new Set<string>();
  const readableSet = new Set<string>();

  for (const container of containers) {
    for (const aff of container.affected ?? []) {
      for (const cpe of aff.cpes ?? []) {
        const parts = cpe.split(':');
        if (parts.length >= 5 && parts[3] && parts[4] && parts[3] !== '*' && parts[4] !== '*') {
          cpeSet.add(`${parts[3].toLowerCase()}:${parts[4].toLowerCase()}`);
        }
      }
      const vendor = isMeaningfulLabel(aff.vendor) ? aff.vendor.trim() : undefined;
      const product = isMeaningfulLabel(aff.product) ? aff.product.trim() : undefined;
      if (vendor && product) {
        const normV = normalizeCpeToken(vendor);
        const normP = normalizeCpeToken(product);
        if (normV && normP) cpeSet.add(`${normV}:${normP}`);
        readableSet.add(
          product.toLowerCase().startsWith(vendor.toLowerCase()) ? product : `${vendor} ${product}`,
        );
      } else if (product) {
        readableSet.add(product);
      }
    }
  }

  return {
    nvdCpeProducts: Array.from(cpeSet).slice(0, 16),
    affectedProducts: Array.from(readableSet).slice(0, 16),
  };
}

function extractEnglishDescription(containers: RawCveV5Container[]): string | undefined {
  for (const container of containers) {
    const en = container.descriptions?.find((d) => d.lang?.toLowerCase().startsWith('en') && d.value?.trim());
    if (en?.value) {
      return en.value.replace(/\s+/g, ' ').trim().slice(0, 1200);
    }
  }
  return undefined;
}

async function fetchSingleCveV5(cveID: string): Promise<CvelistV5Enrichment> {
  const upperId = cveID.trim().toUpperCase();
  const url = buildCvelistV5Url(upperId);
  if (!url) {
    return { cveID: upperId, nvdCpeProducts: [], affectedProducts: [], verified: false, sourceUrl: '' };
  }

  for (let attempt = 0; attempt < 2; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: {
          'User-Agent': 'AEGIS-SL5-ThreatIntelEngine/1.0 (+https://apartresearch.com)',
          Accept: 'application/json',
        },
      });
      if (res.status === 404) {
        return { cveID: upperId, nvdCpeProducts: [], affectedProducts: [], verified: false, sourceUrl: url };
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const parsed = (await res.json()) as RawCveV5Record;
      const cna = parsed.containers?.cna;
      const adps = parsed.containers?.adp ?? [];
      const containers = [cna, ...adps].filter((c): c is RawCveV5Container => Boolean(c));

      const { cvssVector, cvssScore } = extractCvssFromContainers(containers);
      const { nvdCpeProducts, affectedProducts } = extractProductsFromContainers(containers);
      const cveDescription = extractEnglishDescription(containers);

      return {
        cveID: upperId,
        cvssScore,
        cvssVector,
        nvdCpeProducts,
        affectedProducts,
        cveDescription,
        verified: Boolean(cna || adps.length > 0),
        sourceUrl: url,
      };
    } catch {
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, 400));
      }
    } finally {
      clearTimeout(timer);
    }
  }

  return { cveID: upperId, nvdCpeProducts: [], affectedProducts: [], verified: false, sourceUrl: url };
}

/**
 * Enriches CVE IDs in parallel (polite bounded concurrency, default 12 workers)
 * using official CVEProject/cvelistV5 JSON records hosted on GitHub Raw.
 */
export async function fetchCvelistV5Enrichment(
  cveIds: string[],
  concurrency = 12,
): Promise<Map<string, CvelistV5Enrichment>> {
  const unique = Array.from(new Set(cveIds.map((c) => c.trim().toUpperCase()).filter(Boolean)));
  const results = new Map<string, CvelistV5Enrichment>();
  let cursor = 0;

  const worker = async (): Promise<void> => {
    while (cursor < unique.length) {
      const idx = cursor++;
      const id = unique[idx];
      const rec = await fetchSingleCveV5(id);
      results.set(id, rec);
    }
  };

  const workerCount = Math.min(Math.max(1, concurrency), unique.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}
