import crypto from 'node:crypto';
import type { SimulationResult, ThreatDossier } from '../shared/types.js';
import { getArchitectureById } from '../engine/topology.js';

function deterministicUuidV4FromSeed(seed: string): string {
  const hash = crypto.createHash('sha256').update(seed).digest('hex');
  return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

export function exportAuditMarkdown(params: {
  simulation?: SimulationResult;
  dossier?: ThreatDossier;
}): string {
  const lines: string[] = [];
  lines.push('# AEGIS-SL5 — Cryptographically Verified AI Data Center Threat Assessment');
  lines.push('');
  lines.push(`- **Generated At:** ${new Date().toISOString()}`);

  if (params.simulation) {
    const sim = params.simulation;
    const arch = getArchitectureById(sim.architectureId);
    lines.push(`- **Architecture:** ${arch.name} (${arch.gpuCount.toLocaleString()} GPUs — ${arch.gpuModel})`);
    lines.push(`- **Threat Actor Profile:** RAND ${sim.ocTier}`);
    lines.push(`- **Monte Carlo Trials / Seed:** ${sim.trials.toLocaleString()} trials (seed \`${sim.seed}\`)`);
    lines.push('');
    lines.push('## 1. Executive Risk Posture Summary');
    lines.push('');
    lines.push('| Metric | Measured Value |');
    lines.push('|---|---|');
    lines.push(`| Achieved Security Level | **${sim.achievedSecurityLevel}** (Posture Score: ${sim.slPostureScore}/100) |`);
    lines.push(
      `| P(Weight Exfiltration Before Detection) | **${(sim.breachProbability * 100).toFixed(2)}%** (95% Wilson CI: ${(sim.breachProbCi95[0] * 100).toFixed(2)}%–${(sim.breachProbCi95[1] * 100).toFixed(2)}%) |`,
    );
    lines.push(`| Campaign Detection Probability | **${(sim.detectionProbability * 100).toFixed(2)}%** |`);
    lines.push(
      `| Median Time-to-Weight-Exfiltration (TTWE) | **${sim.medianTtweHours !== null ? `${sim.medianTtweHours.toFixed(1)} hours` : 'No breaches observed'}** |`,
    );
    lines.push(
      `| Exfiltration Physics (${sim.exfilPhysics.channelId}) | ${sim.exfilPhysics.payloadTiB} TiB — Raw ≥${sim.exfilPhysics.minPhysicalHours}h / Stealth ~${sim.exfilPhysics.stealthHours}h |`,
    );
    lines.push('');

    lines.push('## 2. Top Highest-Likelihood Stealth Attack Paths');
    lines.push('');
    for (const p of sim.topPaths.slice(0, 5)) {
      lines.push(
        `${p.rank}. **${p.nodeIds.join(' → ')}** — Stealth Prob: \`${(p.cumulativeStealthProb * 100).toFixed(2)}%\` | Expected Dwell: \`${p.expectedDwellHours}h\` | Techniques: ${p.techniquesUsed.map((t) => `\`${t}\``).join(', ')}`,
      );
    }
    lines.push('');

    lines.push('## 3. Critical Defensive Chokepoints');
    lines.push('');
    lines.push('| Edge | Marginal Risk Reduction if Cut |');
    lines.push('|---|---|');
    for (const cp of sim.chokepoints.slice(0, 5)) {
      lines.push(`| ${cp.label} (\`${cp.source} → ${cp.target}\`) | -${(cp.marginalRiskReduction * 100).toFixed(2)} pp |`);
    }
    lines.push('');
  }

  if (params.dossier) {
    const d = params.dossier;
    lines.push('## 4. Proof-Carrying Threat Intelligence Ledger (6-Gate Verified)');
    lines.push('');
    lines.push(`- **Dossier ID:** \`${d.dossierId}\``);
    lines.push(`- **Synthesis Mode:** \`${d.mode}\` (\`${d.modelUsed}\`)`);
    lines.push(`- **Sign-Off Status:** \`${d.signoffStatus ?? 'DRAFT'}\`${d.signedBy ? ` — Signed by **${d.signedBy}** at ${d.signedAt}` : ''}`);
    lines.push(`- **Intel Corpus Merkle Root (SHA-256):** \`${d.corpusMerkleRoot}\``);
    lines.push(`- **Dossier Merkle Root (SHA-256):** \`${d.dossierMerkleRoot}\``);
    if (d.signedBundleHash) {
      lines.push(`- **Final Signed Bundle Hash (SHA-256):** \`${d.signedBundleHash}\``);
    }
    lines.push(
      `- **Verification Summary:** ${d.summary.verifiedCount} VERIFIED / ${d.summary.partialCount} PARTIAL / ${d.summary.rejectedCount} REJECTED (${d.summary.hallucinationsBlocked} hallucinations blocked)`,
    );
    lines.push('');

    for (const vc of d.claims) {
      lines.push(`### [${vc.verdict}] ${vc.claim.id} — ${vc.claim.category} (${vc.claim.targetLayer})`);
      lines.push(`> ${vc.claim.statement}`);
      lines.push('');
      lines.push(`- **Citations:** ${vc.claim.citedIds.length > 0 ? vc.claim.citedIds.map((c) => `\`${c}\``).join(', ') : 'None'}`);
      lines.push(`- **SHA-256 Leaf Receipt:** \`${vc.leafHash}\``);
      lines.push('- **6-Gate Audit:**');
      for (const g of vc.gates) {
        lines.push(`  - **${g.gateId}** [${g.status}]: ${g.detail}`);
      }
      lines.push('');
    }

    if (d.analystReviews && d.analystReviews.length > 0) {
      lines.push('## 5. Human Analyst Sign-Off Audit Trail');
      lines.push('');
      lines.push('| Review ID | Claim | Analyst | Decision | Rationale | Chained SHA-256 |');
      lines.push('|---|---|---|---|---|---|');
      for (const rev of d.analystReviews) {
        lines.push(
          `| \`${rev.reviewId}\` | \`${rev.claimId}\` | ${rev.analystName} (${rev.analystRole}) | **${rev.decision}** | ${rev.rationale.replace(/\|/g, '/')} | \`${rev.reviewSha256.slice(0, 16)}…\` |`,
        );
      }
      lines.push('');
    }
  }

  return lines.join('\n');
}

/**
 * Generates a valid SARIF 2.1.0 security report for enterprise SIEM / CI / GRC ingestion.
 */
export function exportAuditSarif(dossier: ThreatDossier): Record<string, unknown> {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AEGIS-SL5 Proof-Carrying Threat Verifier',
            version: '2.0.0',
            informationUri: 'https://apartresearch.com/',
            rules: [
              { id: 'G1_SOURCE_INTEGRITY', shortDescription: { text: 'Authoritative Threat Intel Source Integrity' } },
              { id: 'G2_TAXONOMY_ALIGNMENT', shortDescription: { text: 'MITRE ATT&CK / ATLAS Layer Alignment' } },
              { id: 'G3_TOPOLOGY_REACHABILITY', shortDescription: { text: 'AI Datacenter Graph Reachability' } },
              { id: 'G4_EXFIL_PHYSICS', shortDescription: { text: 'Exfiltration Bandwidth Physics Lower Bound' } },
              { id: 'G5_PROBABILITY_CALIBRATION', shortDescription: { text: 'Kolmogorov & RAND OC Calibration' } },
              { id: 'G6_CRYPTOGRAPHIC_RECEIPT', shortDescription: { text: 'SHA-256 Merkle Provenance Receipt' } },
            ],
          },
        },
        properties: {
          dossierId: dossier.dossierId,
          architectureId: dossier.architectureId,
          ocTier: dossier.ocTier,
          corpusMerkleRoot: dossier.corpusMerkleRoot,
          dossierMerkleRoot: dossier.dossierMerkleRoot,
          signoffStatus: dossier.signoffStatus ?? 'DRAFT',
          signedBundleHash: dossier.signedBundleHash ?? null,
          analystReviewsCount: dossier.analystReviews?.length ?? 0,
        },
        results: dossier.claims.map((vc) => {
          const failedGate = vc.gates.find((g) => g.status === 'FAIL');
          return {
            ruleId: failedGate ? failedGate.gateId : 'G6_CRYPTOGRAPHIC_RECEIPT',
            level: vc.verdict === 'REJECTED' ? 'error' : vc.verdict === 'PARTIAL' ? 'warning' : 'note',
            message: {
              text: `[${vc.verdict}] ${vc.claim.statement}${failedGate ? ` | Failure: ${failedGate.detail}` : ''}`,
            },
            fingerprints: {
              'aegis/leafSha256': vc.leafHash,
            },
            properties: {
              claimId: vc.claim.id,
              verdict: vc.verdict,
              confidenceScore: vc.confidenceScore,
              citedIds: vc.claim.citedIds,
              targetLayer: vc.claim.targetLayer,
              merkleProof: vc.merkleProof,
            },
          };
        }),
      },
    ],
  };
}

/**
 * Generates a standards-compliant STIX 2.1 Bundle representing the verified ThreatDossier,
 * resolved MITRE attack-patterns, NVD/KEV vulnerabilities, cryptographic Merkle extensions,
 * and human analyst sign-off STIX opinion objects.
 */
export function exportAuditStix21(dossier: ThreatDossier): Record<string, unknown> {
  const created = dossier.createdAt;
  const identityId = `identity--${deterministicUuidV4FromSeed('aegis-sl5-platform-identity')}`;
  const reportId = `report--${deterministicUuidV4FromSeed(`report-${dossier.dossierId}`)}`;

  const objects: Array<Record<string, unknown>> = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created,
      modified: created,
      name: 'AEGIS-SL5 Defensive Threat Intelligence Engine',
      identity_class: 'system',
      sectors: ['technology', 'defense'],
    },
  ];

  const objectRefs: string[] = [identityId];
  const seenObjects = new Set<string>();

  for (const vc of dossier.claims) {
    if (vc.verdict === 'REJECTED') continue;

    for (const ev of vc.resolvedEvidence) {
      const isCve = ev.id.startsWith('CVE-');
      const stixType = isCve ? 'vulnerability' : 'attack-pattern';
      const stixId = `${stixType}--${deterministicUuidV4FromSeed(`${stixType}-${ev.id}`)}`;
      if (!seenObjects.has(stixId)) {
        seenObjects.add(stixId);
        objectRefs.push(stixId);
        objects.push({
          type: stixType,
          spec_version: '2.1',
          id: stixId,
          created,
          modified: created,
          created_by_ref: identityId,
          name: ev.title,
          description: ev.excerpt,
          external_references: [
            {
              source_name: ev.source,
              external_id: ev.id,
              url: ev.url,
            },
          ],
          x_aegis_corpus_sha256: ev.corpusSha256,
        });
      }
    }

    const noteId = `note--${deterministicUuidV4FromSeed(`claim-${dossier.dossierId}-${vc.claim.id}`)}`;
    objectRefs.push(noteId);
    objects.push({
      type: 'note',
      spec_version: '2.1',
      id: noteId,
      created,
      modified: created,
      created_by_ref: identityId,
      abstract: `[${vc.verdict}] ${vc.claim.id} (${vc.claim.category} / ${vc.claim.targetLayer})`,
      content: vc.claim.statement,
      object_refs: [reportId],
      x_aegis_leaf_sha256: vc.leafHash,
      x_aegis_confidence_score: vc.confidenceScore,
      x_aegis_merkle_proof: vc.merkleProof,
    });
  }

  // Encode human analyst sign-offs as official STIX 2.1 Opinion objects
  for (const rev of dossier.analystReviews ?? []) {
    const opinionId = `opinion--${deterministicUuidV4FromSeed(`review-${rev.reviewId}`)}`;
    objectRefs.push(opinionId);
    const stixOpinion =
      rev.decision === 'CONFIRMED'
        ? 'strongly-agree'
        : rev.decision === 'DISPUTED'
          ? 'strongly-disagree'
          : 'neutral';
    objects.push({
      type: 'opinion',
      spec_version: '2.1',
      id: opinionId,
      created: rev.createdAt,
      modified: rev.createdAt,
      created_by_ref: identityId,
      authors: [`${rev.analystName} (${rev.analystRole})`],
      opinion: stixOpinion,
      explanation: `[${rev.decision} on ${rev.claimId}] ${rev.rationale}`,
      object_refs: [reportId],
      x_aegis_review_sha256: rev.reviewSha256,
      x_aegis_claim_leaf_sha256: rev.claimLeafHash,
    });
  }

  objects.push({
    type: 'report',
    spec_version: '2.1',
    id: reportId,
    created,
    modified: dossier.signedAt ?? created,
    created_by_ref: identityId,
    name: `${dossier.dossierId}: ${dossier.inputTitle}`,
    description: dossier.inputExcerpt,
    report_types: ['threat-report', 'attack-pattern'],
    published: dossier.signedAt ?? created,
    object_refs: objectRefs,
    labels: ['aegis-sl5', dossier.ocTier.toLowerCase(), dossier.architectureId, dossier.signoffStatus ?? 'DRAFT'],
    x_aegis_corpus_merkle_root: dossier.corpusMerkleRoot,
    x_aegis_dossier_merkle_root: dossier.dossierMerkleRoot,
    x_aegis_signed_bundle_hash: dossier.signedBundleHash ?? null,
  });

  return {
    type: 'bundle',
    id: `bundle--${deterministicUuidV4FromSeed(`bundle-${dossier.dossierId}-${dossier.dossierMerkleRoot}`)}`,
    objects,
  };
}
