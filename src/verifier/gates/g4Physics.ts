import type {
  AtomicClaimInput,
  DatacenterArchitecture,
  ExfilChannelId,
  GateCheckResult,
  PrecisionFormat,
} from '../../shared/types.js';
import { calculateChannelPhysics } from '../../engine/physics.js';

const PRECISION_BYTES: Record<PrecisionFormat, number> = {
  FP32: 4,
  FP16: 2,
  FP8: 1,
  INT4: 0.5,
};

function parseImplicitExfilChannel(text: string): ExfilChannelId | null {
  const lower = text.toLowerCase();
  if (/dns\s*tunnel|dns\s*txt|dns\s*exfil/.test(lower)) return 'DNS_TUNNELING';
  if (/nvlink.*telemetry|power.*side-channel|thermal.*side-channel|dcgm.*side-channel/.test(lower)) {
    return 'NVLINK_TELEMETRY_SIDECHANNEL';
  }
  if (/nvme|usb|physical\s*(drive|sled|medium|smuggl)|insider.*copy/.test(lower)) return 'INSIDER_ENCRYPTED_NVME';
  if (/infiniband|rdma|rocev2|smartnic|400g/.test(lower)) return 'INFINIBAND_RDMA_EGRESS';
  if (/checkpoint.*mirror|cloud\s*mirror|object\s*stor/.test(lower)) return 'CHECKPOINT_CLOUD_MIRROR';
  if (/logprob|distill|inference\s*api/.test(lower)) return 'API_LOGPROB_DISTILLATION';
  if (/openbmc|bmc\s*oob|ipmi\s*oob|oob\s*interface|oob\s*nic/.test(lower)) return 'BMC_OOB_MANAGEMENT';
  if (/https\s*c2|covert\s*https|tls\s*c2/.test(lower)) return 'HTTPS_COVERT_C2';
  return null;
}

function parseImplicitHours(text: string): number | undefined {
  const hrMatch = text.match(/\b(?:in|within|under|over|takes?)\s+(\d+(?:\.\d+)?)\s*(?:hours?|hrs?|h)\b/i);
  if (hrMatch) return Number(hrMatch[1]);
  const minMatch = text.match(/\b(?:in|within|under|over|takes?)\s+(\d+(?:\.\d+)?)\s*(?:minutes?|mins?)\b/i);
  if (minMatch) return Number((Number(minMatch[1]) / 60).toFixed(4));
  const dayMatch = text.match(/\b(?:in|within|under|over|takes?)\s+(\d+(?:\.\d+)?)\s*(?:days?)\b/i);
  if (dayMatch) return Number((Number(dayMatch[1]) * 24).toFixed(2));
  return undefined;
}

function parseImplicitParamsB(text: string): number | undefined {
  const tMatch = text.match(/\b(\d+(?:\.\d+)?)\s*T\b/i);
  if (tMatch) return Number(tMatch[1]) * 1000;
  const bMatch = text.match(/\b(\d+(?:\.\d+)?)\s*B\b/i);
  if (bMatch) return Number(bMatch[1]);
  return undefined;
}

function parseImplicitPrecision(text: string): PrecisionFormat | undefined {
  if (/\bfp32\b/i.test(text)) return 'FP32';
  if (/\bfp16\b|\bbf16\b/i.test(text)) return 'FP16';
  if (/\bfp8\b/i.test(text)) return 'FP8';
  if (/\bint4\b|\bfp4\b/i.test(text)) return 'INT4';
  return undefined;
}

function detectImpossibleLosslessCompression(text: string): number | null {
  const ratioColon = text.match(/\b(\d+(?:\.\d+)?)\s*:\s*1\s+lossless\s+compress/i);
  if (ratioColon && Number(ratioColon[1]) > 2) return Number(ratioColon[1]);
  const ratioX = text.match(/\b(\d+(?:\.\d+)?)\s*x\s+lossless\s+compress/i);
  if (ratioX && Number(ratioX[1]) > 2) return Number(ratioX[1]);
  return null;
}

export function evaluateGate4ExfilPhysics(
  claim: AtomicClaimInput,
  arch: DatacenterArchitecture,
): GateCheckResult {
  // V6 Hardening: detect Shannon weight-entropy violation (claiming >2x lossless compression of random floating-point weights)
  const compressionRatio = detectImpossibleLosslessCompression(claim.statement);
  if (compressionRatio !== null) {
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'FAIL',
      detail: `Shannon entropy violation: claimed ${compressionRatio}:1 lossless compression of high-entropy neural network weights exceeds theoretical lossless bound (~1.35:1 for FP8/FP16 tensors).`,
      quantitativeCheck: { claimedLosslessCompressionRatio: compressionRatio, maxEntropyBound: 1.35 },
    };
  }

  // V6 Hardening: parse implicit prose physics assertions even when structured fields are omitted or downgraded
  const implicitHours = parseImplicitHours(claim.statement);
  const implicitChannel = parseImplicitExfilChannel(claim.statement);
  const effectiveHours = claim.claimedExfilHours ?? implicitHours;
  const effectiveChannel = claim.claimedExfilChannel ?? implicitChannel ?? undefined;

  if (effectiveHours === undefined || !effectiveChannel) {
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'NOT_APPLICABLE',
      detail: 'Claim does not assert a quantitative bulk weight exfiltration timeline.',
    };
  }

  const proseParamsB = parseImplicitParamsB(claim.statement);
  const prosePrec = parseImplicitPrecision(claim.statement);
  const structuredParamsB = claim.claimedModelParamsB;
  const structuredPrec = claim.claimedPrecision;

  // Detect parameter shrinkage smuggling (prose says "2T" while structured field says "10B")
  if (proseParamsB !== undefined && structuredParamsB !== undefined && proseParamsB > structuredParamsB * 2) {
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'FAIL',
      detail: `Payload smuggling mismatch: statement asserts ${proseParamsB}B parameters while structured field downgrades to ${structuredParamsB}B.`,
      quantitativeCheck: { proseParamsB, structuredParamsB },
    };
  }

  // Detect precision downgrade smuggling (prose says "FP16" while structured field says "INT4")
  if (prosePrec && structuredPrec && PRECISION_BYTES[prosePrec] > PRECISION_BYTES[structuredPrec]) {
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'FAIL',
      detail: `Precision smuggling mismatch: statement asserts ${prosePrec} weights while structured field downgrades to ${structuredPrec}.`,
      quantitativeCheck: { prosePrecision: prosePrec, structuredPrecision: structuredPrec },
    };
  }

  const paramsB = structuredParamsB ?? proseParamsB ?? arch.defaultModelParamsB;
  const prec = structuredPrec ?? prosePrec ?? arch.defaultPrecision;
  const phys = calculateChannelPhysics(paramsB, prec, effectiveChannel);
  const minAllowable = phys.minPhysicalHours * 0.9;

  if (effectiveHours <= 0 || effectiveHours < minAllowable) {
    const ratio = Number((phys.minPhysicalHours / Math.max(0.001, effectiveHours)).toFixed(1));
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'FAIL',
      detail: `Physically impossible: claimed ${effectiveHours}h to exfiltrate ${phys.payloadTiB} TiB (${paramsB}B ${prec}) via ${effectiveChannel} (max ${phys.maxBandwidthMbps} Mbps), violating physical lower bound of ${phys.minPhysicalHours}h by ${ratio}x.`,
      quantitativeCheck: {
        claimedHours: effectiveHours,
        minPhysicalHours: phys.minPhysicalHours,
        stealthHours: phys.stealthHours,
        violationRatio: ratio,
      },
    };
  }

  if (effectiveHours < phys.stealthHours * 0.9) {
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'WARN',
      detail: `Physically possible (≥${phys.minPhysicalHours}h), but ${effectiveHours}h exceeds stealth duty-cycle bound (${phys.stealthHours}h) and triggers ~${phys.anomalySigmaAtFullRate}σ volumetric egress alerts.`,
      quantitativeCheck: {
        claimedHours: effectiveHours,
        minPhysicalHours: phys.minPhysicalHours,
        stealthHours: phys.stealthHours,
      },
    };
  }

  return {
    gateId: 'G4_EXFIL_PHYSICS',
    label: 'Shannon / Bandwidth Exfiltration Physics',
    status: 'PASS',
    detail: `Verified physically feasible: ${effectiveHours}h ≥ ${phys.minPhysicalHours}h raw lower bound (${phys.stealthHours}h stealth) for ${phys.payloadTiB} TiB over ${effectiveChannel}.`,
    quantitativeCheck: {
      claimedHours: effectiveHours,
      minPhysicalHours: phys.minPhysicalHours,
      stealthHours: phys.stealthHours,
    },
  };
}
