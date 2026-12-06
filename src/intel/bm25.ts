import type { DatacenterLayer, ResolvedEvidenceItem } from '../shared/types.js';
import { BoundedLruCache } from '../shared/lruCache.js';

export interface RandReferenceRecord {
  id: string;
  title: string;
  excerpt: string;
  url: string;
  applicableLayers: DatacenterLayer[];
}

export const RAND_SL_REFERENCES: RandReferenceRecord[] = [
  {
    id: 'RAND-SL3',
    title: 'RAND Security Level 3 (SL3) — Cybercriminal & Insider Threat Resistance',
    excerpt:
      'SL3 defends frontier model weights against opportunistic cybercrime syndicates and standard insider threats via hardened identity, network segmentation, egress monitoring, and encrypted checkpoint storage, but remains vulnerable to top cyber-capable nation-states (OC4/OC5).',
    url: 'https://www.rand.org/pubs/research_reports/RRA2849-1.html',
    applicableLayers: ['L2_ORCHESTRATION', 'L3_ML_WEIGHTS', 'L4_SUPPLY_HUMAN'],
  },
  {
    id: 'RAND-SL4',
    title: 'RAND Security Level 4 (SL4) — Standard Nation-State Operations Resistance',
    excerpt:
      'SL4 resists standard nation-state cyber operations (OC4) using Confidential Computing on GPUs, hardware-rooted attestation, multi-party authorization for weight decryption, strict deterministic egress whitelisting, and hardened build pipelines.',
    url: 'https://www.rand.org/pubs/research_reports/RRA2849-1.html',
    applicableLayers: ['L1_SILICON_FABRIC', 'L2_ORCHESTRATION', 'L3_ML_WEIGHTS', 'L4_SUPPLY_HUMAN'],
  },
  {
    id: 'RAND-SL5',
    title: 'RAND Security Level 5 (SL5) — Top Cyber-Capable Nation-State (OC5) Defense',
    excerpt:
      'SL5 is engineered to prevent weight exfiltration by the most capable nation-state intelligence agencies (OC5, $100M+ operation budgets, hardware implants, zero-day chains, coerced insiders) via air-gapped training enclaves, confidential GPUs, supply-chain silicon verification, Shamir HSM sharding, and side-channel bandwidth caps.',
    url: 'https://www.rand.org/pubs/research_reports/RRA2849-1.html',
    applicableLayers: ['L0_PHYSICAL', 'L1_SILICON_FABRIC', 'L2_ORCHESTRATION', 'L3_ML_WEIGHTS', 'L4_SUPPLY_HUMAN'],
  },
  {
    id: 'RAND-OC5',
    title: 'RAND Operational Capacity 5 (OC5) — Top Nation-State Threat Actor Profile',
    excerpt:
      'OC5 represents top-tier sovereign intelligence services capable of deploying chained zero-days, compromising hardware/firmware supply chains (BMC, SmartNIC, GPU), operating multi-year insider recruitment campaigns, and exploiting covert physical/network exfiltration channels.',
    url: 'https://www.rand.org/pubs/research_reports/RRA2849-1.html',
    applicableLayers: ['L0_PHYSICAL', 'L1_SILICON_FABRIC', 'L2_ORCHESTRATION', 'L3_ML_WEIGHTS', 'L4_SUPPLY_HUMAN'],
  },
];

interface IndexedDoc {
  id: string;
  source: ResolvedEvidenceItem['source'];
  title: string;
  body: string;
  url: string;
  layers: DatacenterLayer[];
  corpusSha256: string;
  tokens: Map<string, number>;
  length: number;
}

const STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'into', 'onto', 'over', 'under',
  'have', 'has', 'had', 'are', 'was', 'were', 'can', 'could', 'may', 'might', 'will',
  'their', 'they', 'them', 'such', 'also', 'used', 'using', 'via', 'through', 'between',
]);

export function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, ' ')
    .split(/\s+/)
    .filter((tok) => tok.length >= 2 && !STOPWORDS.has(tok));
}

export class BM25Index {
  private docs: IndexedDoc[] = [];
  private dfMap = new Map<string, number>();
  private avgDocLen = 1;
  private queryCache = new BoundedLruCache<
    string,
    Array<{ score: number; evidence: ResolvedEvidenceItem; applicableLayers: DatacenterLayer[] }>
  >(256, 5 * 60_000);

  public clear(): void {
    this.docs = [];
    this.dfMap.clear();
    this.avgDocLen = 1;
    this.queryCache.clear();
  }

  public addDocument(
    id: string,
    source: ResolvedEvidenceItem['source'],
    title: string,
    body: string,
    url: string,
    layers: DatacenterLayer[],
    corpusSha256: string,
  ): void {
    const toks = tokenize(`${id} ${title} ${body}`);
    const tf = new Map<string, number>();
    for (const t of toks) {
      tf.set(t, (tf.get(t) ?? 0) + 1);
    }
    for (const uniqueTok of tf.keys()) {
      this.dfMap.set(uniqueTok, (this.dfMap.get(uniqueTok) ?? 0) + 1);
    }
    this.docs.push({
      id,
      source,
      title,
      body,
      url,
      layers,
      corpusSha256,
      tokens: tf,
      length: toks.length || 1,
    });
  }

  public finalize(): void {
    const totalLen = this.docs.reduce((acc, d) => acc + d.length, 0);
    this.avgDocLen = this.docs.length > 0 ? totalLen / this.docs.length : 1;
  }

  public search(
    query: string,
    options?: {
      limit?: number;
      sources?: Array<ResolvedEvidenceItem['source']>;
      layer?: DatacenterLayer;
    },
  ): Array<{
    score: number;
    evidence: ResolvedEvidenceItem;
    applicableLayers: DatacenterLayer[];
  }> {
    const qTokens = tokenize(query);
    if (qTokens.length === 0) return [];

    const cacheKey = `${query.trim().toLowerCase()}|${options?.limit ?? 12}|${options?.layer ?? ''}|${(options?.sources ?? []).join(',')}`;
    const cached = this.queryCache.get(cacheKey);
    if (cached) return cached;

    const k1 = 1.5;
    const b = 0.75;
    const N = this.docs.length;
    const allowedSources = options?.sources ? new Set(options.sources) : null;
    const results: Array<{
      score: number;
      evidence: ResolvedEvidenceItem;
      applicableLayers: DatacenterLayer[];
    }> = [];

    for (const doc of this.docs) {
      if (allowedSources && !allowedSources.has(doc.source)) continue;
      if (options?.layer && !doc.layers.includes(options.layer)) continue;

      let score = 0;
      for (const qt of qTokens) {
        const tf = doc.tokens.get(qt) ?? 0;
        if (tf === 0) continue;
        const df = this.dfMap.get(qt) ?? 0;
        const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
        const num = tf * (k1 + 1);
        const den = tf + k1 * (1 - b + (b * doc.length) / this.avgDocLen);
        score += idf * (num / den);
      }

      if (query.toUpperCase().includes(doc.id.toUpperCase())) {
        score += 18;
      }

      if (score > 0.4) {
        results.push({
          score: Number(score.toFixed(4)),
          evidence: {
            id: doc.id,
            source: doc.source,
            title: doc.title,
            excerpt: doc.body.slice(0, 360),
            url: doc.url,
            corpusSha256: doc.corpusSha256,
          },
          applicableLayers: doc.layers,
        });
      }
    }

    results.sort((a, b) => b.score - a.score);
    const sliced = results.slice(0, options?.limit ?? 12);
    this.queryCache.set(cacheKey, sliced);
    return sliced;
  }
}
