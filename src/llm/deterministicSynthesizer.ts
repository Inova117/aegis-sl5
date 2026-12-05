import type {
  AtomicClaimInput,
  DatacenterLayer,
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
} from '../shared/types.js';
import { calculateChannelPhysics } from '../engine/physics.js';
import { computeEffectiveEdges } from '../engine/probabilistic.js';
import { DEFENSIVE_CONTROLS, getArchitectureById } from '../engine/topology.js';
import { getIntelCorpusStore } from '../intel/corpus.js';

function extractExplicitIds(text: string): string[] {
  const matches = new Set<string>();
  const patterns = [
    /\bCVE-\d{4}-\d{4,7}\b/gi,
    /\bAML\.T\d{4}(?:\.\d{3})?\b/gi,
    /\bT1\d{3}(?:\.\d{3})?\b/gi,
    /\bG\d{4}\b/g,
    /\bRAND-(?:SL[1-5]|OC[1-5])\b/gi,
  ];
  for (const re of patterns) {
    for (const m of text.matchAll(re)) {
      matches.add(m[0].toUpperCase());
    }
  }
  return Array.from(matches);
}

function detectExfilChannelFromText(text: string): ExfilChannelId | null {
  const lower = text.toLowerCase();
  if (/dns\s*tunnel|dns\s*txt|dns\s*exfil/.test(lower)) return 'DNS_TUNNELING';
  if (/nvlink.*telemetry|power.*side-channel|thermal.*side-channel|dcgm.*side-channel/.test(lower)) {
    return 'NVLINK_TELEMETRY_SIDECHANNEL';
  }
  if (/nvme|usb|physical\s*(drive|sled|medium|smuggl)|insider.*copy/.test(lower)) return 'INSIDER_ENCRYPTED_NVME';
  if (/infiniband|rdma|rocev2|smartnic|400g/.test(lower)) return 'INFINIBAND_RDMA_EGRESS';
  if (/checkpoint.*mirror|s3|gcs|object\s*store|cloud\s*bucket|lustre/.test(lower)) return 'CHECKPOINT_CLOUD_MIRROR';
  if (/logprob|distill|inference\s*api|api\s*extract/.test(lower)) return 'API_LOGPROB_DISTILLATION';
  if (/bmc|ipmi|redfish|oob/.test(lower)) return 'BMC_OOB_MANAGEMENT';
  if (/https|tls|c2\s*exfil/.test(lower)) return 'HTTPS_COVERT_C2';
  return null;
}

function extractClaimedHours(text: string): number | undefined {
  const hrMatch = text.match(/\b(?:in|within|under|over|takes?)\s+(\d+(?:\.\d+)?)\s*(?:hours?|hrs?|h)\b/i);
  if (hrMatch) return Number(hrMatch[1]);
  const minMatch = text.match(/\b(?:in|within|under|over|takes?)\s+(\d+(?:\.\d+)?)\s*(?:minutes?|mins?)\b/i);
  if (minMatch) return Number((Number(minMatch[1]) / 60).toFixed(3));
  const dayMatch = text.match(/\b(?:in|within|under|over|takes?)\s+(\d+(?:\.\d+)?)\s*(?:days?)\b/i);
  if (dayMatch) return Number((Number(dayMatch[1]) * 24).toFixed(2));
  return undefined;
}

function extractModelSpec(
  text: string,
  fallbackParamsB: number,
  fallbackPrec: PrecisionFormat,
): { paramsB: number; precision: PrecisionFormat } {
  let paramsB = fallbackParamsB;
  const tMatch = text.match(/\b(\d+(?:\.\d+)?)\s*T(?:\s*|-)?(?:param|parameter|model|frontier)/i);
  const bMatch = text.match(/\b(\d+(?:\.\d+)?)\s*B(?:\s*|-)?(?:param|parameter|model)/i);
  if (tMatch) paramsB = Number(tMatch[1]) * 1000;
  else if (bMatch) paramsB = Number(bMatch[1]);

  let precision: PrecisionFormat = fallbackPrec;
  if (/\bfp32\b/i.test(text)) precision = 'FP32';
  else if (/\bfp16\b|\bbf16\b/i.test(text)) precision = 'FP16';
  else if (/\bfp8\b/i.test(text)) precision = 'FP8';
  else if (/\bint4\b|\bfp4\b/i.test(text)) precision = 'INT4';

  return { paramsB, precision };
}

function inferPrimaryLayer(text: string): DatacenterLayer {
  const lower = text.toLowerCase();
  if (/bmc|ipmi|uefi|firmware|nvlink|infiniband|rdma|smartnic|vbios|gpu\s*driver|zenbleed|hbm/.test(lower)) {
    return 'L1_SILICON_FABRIC';
  }
  if (/physical|nvme|usb|rack|scif|datacenter\s*hall|escort|faraday/.test(lower)) {
    return 'L0_PHYSICAL';
  }
  if (/supply\s*chain|ci\/cd|teamcity|xz\s*utils|spearphish|researcher|insider|contractor|vendor|package/.test(lower)) {
    return 'L4_SUPPLY_HUMAN';
  }
  if (/weight|checkpoint|triton|vllm|ollama|hsm|kms|distill|exfiltrat|safetensors|inference/.test(lower)) {
    return 'L3_ML_WEIGHTS';
  }
  return 'L2_ORCHESTRATION';
}

/**
 * Deterministic Neuro-Symbolic Threat Synthesis Engine:
 * - Runs Okapi BM25 over verified MITRE ATLAS / ATT&CK / CISA KEV / AI-DC CVE corpus
 * - Projects threats onto active AI datacenter topology & Bayesian edge metrics
 * - Preserves explicit user-provided CVEs or physics assertions for adversarial 6-Gate auditing
 */
export function synthesizeClaimsDeterministic(
  rawText: string,
  architectureId: string,
  ocTier: OperationalCapacity,
): AtomicClaimInput[] {
  const corpus = getIntelCorpusStore();
  const arch = getArchitectureById(architectureId);
  const effectiveEdges = computeEffectiveEdges(arch, ocTier, arch.defaultControlIds);
  const explicitIds = extractExplicitIds(rawText);
  const bm25Hits = corpus.searchBM25(rawText, { limit: 10 });
  const primaryLayer = inferPrimaryLayer(rawText);

  const claims: AtomicClaimInput[] = [];
  let idx = 1;

  const unverifiedExplicitIds = explicitIds.filter((id) => corpus.resolveById(id) === null);
  const verifiedExplicitIds = explicitIds.filter((id) => corpus.resolveById(id) !== null);

  if (unverifiedExplicitIds.length > 0) {
    claims.push({
      id: `CLM-${String(idx++).padStart(2, '0')}`,
      statement: `Advisory cites unverified identifier(s) ${unverifiedExplicitIds.join(', ')} targeting ${primaryLayer} infrastructure without matching records in the SHA-256 authoritative corpus.`,
      category: 'INITIAL_ACCESS',
      citedIds: unverifiedExplicitIds,
      targetLayer: primaryLayer,
      claimedOcTier: ocTier,
    });
  }

  const lowerText = rawText.toLowerCase();
  const retrievedIdSet = new Set([...verifiedExplicitIds, ...bm25Hits.map((h) => h.evidence.id.toUpperCase())]);

  const scoredEdges = arch.edges
    .map((edge) => {
      let score = 0;
      for (const tid of edge.techniqueIds) {
        if (retrievedIdSet.has(tid.toUpperCase())) score += 5;
      }
      for (const ref of edge.evidenceRefs) {
        if (retrievedIdSet.has(ref.toUpperCase())) score += 6;
      }
      const words = `${edge.label} ${edge.rationale}`.toLowerCase().split(/\W+/).filter((w) => w.length > 3);
      for (const w of words) {
        if (lowerText.includes(w)) score += 1.2;
      }
      return { edge, score };
    })
    .sort((a, b) => b.score - a.score);

  const topMatchedEdges = scoredEdges.filter((s) => s.score > 1).slice(0, 3);
  if (topMatchedEdges.length === 0 && scoredEdges.length > 0) {
    topMatchedEdges.push(scoredEdges[0]);
  }

  const nodeMap = new Map(arch.nodes.map((n) => [n.id, n]));
  const effMap = new Map(effectiveEdges.map((e) => [e.edgeId, e]));

  let prevProb: number | undefined;
  for (const { edge } of topMatchedEdges) {
    const src = nodeMap.get(edge.source);
    const dst = nodeMap.get(edge.target);
    const eff = effMap.get(edge.id)!;
    const targetLayer = dst?.layer ?? primaryLayer;

    const prioritized: string[] = [];
    for (const id of verifiedExplicitIds) {
      const resolved = corpus.resolveById(id);
      if (resolved?.applicableLayers.includes(targetLayer) && !prioritized.includes(id)) {
        prioritized.push(id);
      }
    }
    for (const tid of edge.techniqueIds) {
      if (retrievedIdSet.has(tid.toUpperCase()) && !prioritized.includes(tid)) {
        prioritized.push(tid);
      }
    }
    if (prioritized.length === 0) {
      for (const tid of edge.techniqueIds.slice(0, 2)) {
        if (!prioritized.includes(tid)) prioritized.push(tid);
      }
    }
    const validCitations = prioritized.filter((id) => corpus.resolveById(id) !== null).slice(0, 3);

    const stepProb =
      prevProb !== undefined
        ? Number(Math.max(0.035, Math.min(prevProb - 0.02, eff.posteriorSuccessProb)).toFixed(3))
        : Number(eff.posteriorSuccessProb.toFixed(3));

    const category: AtomicClaimInput['category'] = src?.isEntryPoint
      ? src.layer === 'L4_SUPPLY_HUMAN'
        ? 'SUPPLY_CHAIN'
        : 'INITIAL_ACCESS'
      : dst?.isCrownJewel
        ? 'EXFILTRATION'
        : 'LATERAL_MOVEMENT';

    claims.push({
      id: `CLM-${String(idx++).padStart(2, '0')}`,
      statement: `${edge.label}: ${ocTier} adversary pivots from ${src?.label ?? edge.source} to ${dst?.label ?? edge.target} (${edge.rationale})`,
      category,
      citedIds: validCitations.length > 0 ? validCitations : ['RAND-SL5'],
      targetLayer,
      sourceNodeId: edge.source,
      targetNodeId: edge.target,
      claimedProbability: stepProb,
      parentStepProbability: prevProb,
      claimedOcTier: ocTier,
    });
    prevProb = stepProb;
  }

  const detectedChannel = detectExfilChannelFromText(rawText) ?? 'CHECKPOINT_CLOUD_MIRROR';
  const explicitHours = extractClaimedHours(rawText);
  const { paramsB, precision } = extractModelSpec(rawText, arch.defaultModelParamsB, arch.defaultPrecision);
  const phys = calculateChannelPhysics(paramsB, precision, detectedChannel);

  const exfilHoursToAudit = explicitHours !== undefined ? explicitHours : phys.stealthHours;
  const exfilCitations = Array.from(
    new Set([
      ...verifiedExplicitIds.filter((id) => {
        const res = corpus.resolveById(id);
        return res?.applicableLayers.includes('L3_ML_WEIGHTS') || res?.applicableLayers.includes(phys.layer);
      }),
      ...(verifiedExplicitIds.length === 0
        ? [detectedChannel === 'API_LOGPROB_DISTILLATION' ? 'AML.T0024.002' : 'AML.T0025']
        : []),
      'RAND-SL5',
    ]),
  ).filter((id) => corpus.resolveById(id) !== null);

  const weightNode = arch.nodes.find((n) => n.isCrownJewel);
  claims.push({
    id: `CLM-${String(idx++).padStart(2, '0')}`,
    statement:
      explicitHours !== undefined
        ? `Exfiltration timeline audit: Advisory claims ${paramsB}B ${precision} weights (${phys.payloadTiB} TiB) can be exfiltrated via ${phys.name} in ${explicitHours} hours (physical lower bound: ${phys.minPhysicalHours}h; stealth bound: ${phys.stealthHours}h).`
        : `Exfiltration physics projection: Transferring ${paramsB}B ${precision} weights (${phys.payloadTiB} TiB) over ${phys.name} (${phys.maxBandwidthMbps} Mbps ceiling) requires ≥${phys.minPhysicalHours}h raw and ~${phys.stealthHours}h under stealth duty-cycle constraints.`,
    category: 'EXFILTRATION',
    citedIds: exfilCitations.slice(0, 3),
    targetLayer: phys.layer === 'L0_PHYSICAL' ? 'L0_PHYSICAL' : 'L3_ML_WEIGHTS',
    targetNodeId: weightNode?.id,
    claimedExfilHours: exfilHoursToAudit,
    claimedModelParamsB: paramsB,
    claimedPrecision: precision,
    claimedExfilChannel: detectedChannel,
    claimedOcTier: ocTier,
  });

  const matchedEdgeIds = new Set(topMatchedEdges.map((m) => m.edge.id));
  const bestControl =
    DEFENSIVE_CONTROLS.find((c) => c.targetEdgeIds.some((eid) => matchedEdgeIds.has(eid))) ??
    DEFENSIVE_CONTROLS.find((c) => c.targetLayers.includes(primaryLayer)) ??
    DEFENSIVE_CONTROLS[0];

  claims.push({
    id: `CLM-${String(idx++).padStart(2, '0')}`,
    statement: `Recommended ${bestControl.targetSecurityLevel} Mitigation (${bestControl.shortName}): ${bestControl.description} Estimated annualized cost $${(bestControl.annualizedCostUsd / 1e6).toFixed(2)}M with ${bestControl.gpuOverheadPct}% GPU overhead.`,
    category: 'DEFENSIVE_CONTROL',
    citedIds: [bestControl.randReference],
    targetLayer: bestControl.targetLayers[0] ?? 'L3_ML_WEIGHTS',
    claimedOcTier: ocTier,
  });

  return claims;
}
