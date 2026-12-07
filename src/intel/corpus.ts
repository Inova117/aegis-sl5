import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  AiDcCveRecord,
  AptGroupRecord,
  AtlasTechniqueRecord,
  AttackTechniqueRecord,
  CisaKevRecord,
  DatacenterLayer,
  ResolvedEvidenceItem,
  VerifiedIntelCorpus,
} from '../shared/types.js';
import { buildMerkleTree, sha256Hex } from '../verifier/crypto.js';
import { BM25Index, RAND_SL_REFERENCES, type RandReferenceRecord, tokenize } from './bm25.js';
import { syncLiveIntelCorpus } from './sync.js';

export { RAND_SL_REFERENCES, tokenize, type RandReferenceRecord };

export class IntelCorpusStore {
  private corpus: VerifiedIntelCorpus;
  private atlasMap = new Map<string, AtlasTechniqueRecord>();
  private attackMap = new Map<string, AttackTechniqueRecord>();
  private aptMap = new Map<string, AptGroupRecord>();
  private kevMap = new Map<string, CisaKevRecord>();
  private cveMap = new Map<string, AiDcCveRecord>();
  private randMap = new Map<string, RandReferenceRecord>();
  private bm25 = new BM25Index();
  private corpusPath: string;

  constructor(corpusPath?: string) {
    const __dirname = path.dirname(fileURLToPath(import.meta.url));
    this.corpusPath = corpusPath ?? path.resolve(__dirname, '../../data/verified-intel/corpus.json');
    this.corpus = this.loadFromDisk();
    this.rebuildIndexes();
  }

  private loadFromDisk(): VerifiedIntelCorpus {
    const raw = fs.readFileSync(this.corpusPath, 'utf-8');
    const parsed = JSON.parse(raw) as VerifiedIntelCorpus;
    const recomputed = buildMerkleTree(parsed.manifests.map((m) => m.sha256)).root;
    if (recomputed !== parsed.corpusMerkleRoot) {
      throw new Error(
        `Intel corpus integrity check failed: expected Merkle root ${parsed.corpusMerkleRoot}, computed ${recomputed}`,
      );
    }
    return parsed;
  }

  private rebuildIndexes(): void {
    this.atlasMap.clear();
    this.attackMap.clear();
    this.aptMap.clear();
    this.kevMap.clear();
    this.cveMap.clear();
    this.randMap.clear();
    this.bm25.clear();

    const manifestSha = new Map(this.corpus.manifests.map((m) => [m.id, m.sha256]));
    const randSha = sha256Hex('RAND-RRA2849-1-SECURING-AI-MODEL-WEIGHTS-2024');

    for (const r of RAND_SL_REFERENCES) {
      this.randMap.set(r.id.toUpperCase(), r);
      this.bm25.addDocument(r.id, 'rand-sl5', r.title, r.excerpt, r.url, r.applicableLayers, randSha);
    }

    for (const t of this.corpus.atlasTechniques) {
      this.atlasMap.set(t.id.toUpperCase(), t);
      this.bm25.addDocument(
        t.id,
        'mitre-atlas',
        `${t.id}: ${t.name}`,
        t.description,
        t.url,
        t.applicableLayers,
        manifestSha.get('mitre-atlas') ?? '',
      );
    }

    for (const t of this.corpus.attackTechniques) {
      this.attackMap.set(t.id.toUpperCase(), t);
      this.bm25.addDocument(
        t.id,
        'mitre-attack',
        `${t.id}: ${t.name}`,
        `${t.tactics.join(' ')} ${t.description}`,
        t.url,
        t.applicableLayers,
        manifestSha.get('mitre-attack') ?? '',
      );
    }

    for (const g of this.corpus.aptGroups) {
      this.aptMap.set(g.id.toUpperCase(), g);
      this.bm25.addDocument(
        g.id,
        'mitre-attack',
        `${g.id}: ${g.name} (${g.estimatedOC})`,
        `${g.aliases.join(' ')} ${g.description}`,
        g.url,
        ['L1_SILICON_FABRIC', 'L2_ORCHESTRATION', 'L3_ML_WEIGHTS', 'L4_SUPPLY_HUMAN'],
        manifestSha.get('mitre-attack') ?? '',
      );
    }

    for (const k of this.corpus.cisaKevs) {
      this.kevMap.set(k.cveID.toUpperCase(), k);
      this.bm25.addDocument(
        k.cveID,
        'cisa-kev',
        `${k.cveID}: ${k.vendorProject} ${k.product} — ${k.vulnerabilityName}`,
        `${k.shortDescription} ${k.requiredAction}`,
        k.url,
        k.mappedLayers,
        manifestSha.get('cisa-kev') ?? '',
      );
    }

    for (const c of this.corpus.aiDcCves) {
      this.cveMap.set(c.cveID.toUpperCase(), c);
      this.bm25.addDocument(
        c.cveID,
        'ai-dc-cves',
        `${c.cveID}: ${c.component} — ${c.title}`,
        `${c.summary} ${c.mitreTechniqueIds.join(' ')}`,
        c.url,
        c.mappedLayers,
        manifestSha.get('ai-dc-cves') ?? '',
      );
    }

    this.bm25.finalize();
  }

  public getCorpus(): VerifiedIntelCorpus {
    return this.corpus;
  }

  public getCorpusMerkleRoot(): string {
    return this.corpus.corpusMerkleRoot;
  }

  public async refreshLive(): Promise<{
    previousRoot: string;
    newRoot: string;
    changed: boolean;
    corpus: VerifiedIntelCorpus;
  }> {
    const previousRoot = this.corpus.corpusMerkleRoot;
    const updated = await syncLiveIntelCorpus(this.corpusPath);
    this.corpus = updated;
    this.rebuildIndexes();
    return {
      previousRoot,
      newRoot: updated.corpusMerkleRoot,
      changed: previousRoot !== updated.corpusMerkleRoot,
      corpus: updated,
    };
  }

  public resolveById(rawId: string): {
    evidence: ResolvedEvidenceItem;
    applicableLayers: DatacenterLayer[];
    inKev?: boolean;
    cvssScore?: number;
    epssScore?: number;
    epssSource?: 'FIRST.org API' | 'assumed';
    nvdVerified?: boolean;
    component?: string;
  } | null {
    const id = rawId.trim().toUpperCase();
    const manifestSha = new Map(this.corpus.manifests.map((m) => [m.id, m.sha256]));

    const atlas = this.atlasMap.get(id);
    if (atlas) {
      return {
        evidence: {
          id: atlas.id,
          source: 'mitre-atlas',
          title: `${atlas.id} — ${atlas.name}`,
          excerpt: atlas.description,
          url: atlas.url,
          corpusSha256: manifestSha.get('mitre-atlas') ?? '',
          tactics: atlas.tactics,
        },
        applicableLayers: atlas.applicableLayers,
      };
    }

    const attack = this.attackMap.get(id);
    if (attack) {
      return {
        evidence: {
          id: attack.id,
          source: 'mitre-attack',
          title: `${attack.id} — ${attack.name}`,
          excerpt: attack.description,
          url: attack.url,
          corpusSha256: manifestSha.get('mitre-attack') ?? '',
          tactics: attack.tactics,
        },
        applicableLayers: attack.applicableLayers,
      };
    }

    const apt = this.aptMap.get(id);
    if (apt) {
      return {
        evidence: {
          id: apt.id,
          source: 'mitre-attack',
          title: `${apt.id} — ${apt.name} (${apt.estimatedOC})`,
          excerpt: apt.description,
          url: apt.url,
          corpusSha256: manifestSha.get('mitre-attack') ?? '',
        },
        applicableLayers: ['L0_PHYSICAL', 'L1_SILICON_FABRIC', 'L2_ORCHESTRATION', 'L3_ML_WEIGHTS', 'L4_SUPPLY_HUMAN'],
      };
    }

    const aiCve = this.cveMap.get(id);
    if (aiCve) {
      return {
        evidence: {
          id: aiCve.cveID,
          source: 'ai-dc-cves',
          title: `${aiCve.cveID} (${aiCve.component}, CVSS ${aiCve.cvssScore})`,
          excerpt: aiCve.summary,
          url: aiCve.url,
          corpusSha256: manifestSha.get('ai-dc-cves') ?? '',
          cvssVector: aiCve.cvssVector,
          nvdCpeProducts: aiCve.nvdCpeProducts,
          vendor: aiCve.vendor,
          component: aiCve.component,
        },
        applicableLayers: aiCve.mappedLayers,
        inKev: aiCve.inKev,
        cvssScore: aiCve.cvssScore,
        epssScore: aiCve.epssScore,
        epssSource: aiCve.epssSource ?? 'assumed',
        nvdVerified: aiCve.nvdVerified ?? false,
        component: aiCve.component,
      };
    }

    const kev = this.kevMap.get(id);
    if (kev) {
      const fullExcerpt =
        kev.cveDescription && !kev.cveDescription.toLowerCase().includes(kev.shortDescription.toLowerCase().slice(0, 48))
          ? `${kev.shortDescription} ${kev.cveDescription}`
          : kev.cveDescription ?? kev.shortDescription;
      return {
        evidence: {
          id: kev.cveID,
          source: 'cisa-kev',
          title: `${kev.cveID} — ${kev.vendorProject} ${kev.product} (CISA KEV Added ${kev.dateAdded})`,
          excerpt: fullExcerpt,
          url: kev.url,
          corpusSha256: manifestSha.get('cisa-kev') ?? '',
          cvssVector: kev.cvssVector,
          nvdCpeProducts: kev.nvdCpeProducts ?? kev.affectedProducts,
          vendor: kev.vendorProject,
          component: `${kev.vendorProject} ${kev.product}`,
        },
        applicableLayers: kev.mappedLayers,
        inKev: true,
        cvssScore: kev.cvssScore ?? 9.0,
        epssScore: kev.epssScore,
        epssSource: kev.epssSource ?? 'assumed',
        nvdVerified: kev.nvdVerified ?? true,
        component: `${kev.vendorProject} ${kev.product}`,
      };
    }

    const rand = this.randMap.get(id);
    if (rand) {
      return {
        evidence: {
          id: rand.id,
          source: 'rand-sl5',
          title: rand.title,
          excerpt: rand.excerpt,
          url: rand.url,
          corpusSha256: sha256Hex('RAND-RRA2849-1-SECURING-AI-MODEL-WEIGHTS-2024'),
        },
        applicableLayers: rand.applicableLayers,
      };
    }

    return null;
  }

  public getCveRiskSignal(cveId: string): {
    known: boolean;
    inKev: boolean;
    cvssScore: number;
    epssScore: number;
    epssSource: 'FIRST.org API' | 'assumed';
  } {
    const id = cveId.toUpperCase();
    const ai = this.cveMap.get(id);
    if (ai) {
      return {
        known: true,
        inKev: ai.inKev || this.kevMap.has(id),
        cvssScore: ai.cvssScore,
        epssScore: ai.epssScore,
        epssSource: ai.epssSource ?? 'assumed',
      };
    }
    const kev = this.kevMap.get(id);
    if (kev) {
      return {
        known: true,
        inKev: true,
        cvssScore: kev.cvssScore ?? 8.8,
        epssScore: kev.epssScore ?? 0.5,
        epssSource: kev.epssSource ?? 'assumed',
      };
    }
    return { known: false, inKev: false, cvssScore: 0, epssScore: 0, epssSource: 'assumed' };
  }

  public searchBM25(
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
    return this.bm25.search(query, options);
  }
}

let singletonStore: IntelCorpusStore | null = null;

export function getIntelCorpusStore(): IntelCorpusStore {
  if (!singletonStore) {
    singletonStore = new IntelCorpusStore();
  }
  return singletonStore;
}
