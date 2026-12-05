import type { AtomicClaimInput, DatacenterArchitecture, GateCheckResult } from '../../shared/types.js';
import { calculateChannelPhysics } from '../../engine/physics.js';

export function evaluateGate4ExfilPhysics(
  claim: AtomicClaimInput,
  arch: DatacenterArchitecture,
): GateCheckResult {
  if (claim.claimedExfilHours === undefined || !claim.claimedExfilChannel) {
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'NOT_APPLICABLE',
      detail: 'Claim does not assert a quantitative bulk weight exfiltration timeline.',
    };
  }

  const paramsB = claim.claimedModelParamsB ?? arch.defaultModelParamsB;
  const prec = claim.claimedPrecision ?? arch.defaultPrecision;
  const phys = calculateChannelPhysics(paramsB, prec, claim.claimedExfilChannel);
  const minAllowable = phys.minPhysicalHours * 0.9;

  if (claim.claimedExfilHours <= 0 || claim.claimedExfilHours < minAllowable) {
    const ratio = Number((phys.minPhysicalHours / Math.max(0.001, claim.claimedExfilHours)).toFixed(1));
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'FAIL',
      detail: `Physically impossible: claimed ${claim.claimedExfilHours}h to exfiltrate ${phys.payloadTiB} TiB (${paramsB}B ${prec}) via ${claim.claimedExfilChannel} (max ${phys.maxBandwidthMbps} Mbps), violating physical lower bound of ${phys.minPhysicalHours}h by ${ratio}x.`,
      quantitativeCheck: {
        claimedHours: claim.claimedExfilHours,
        minPhysicalHours: phys.minPhysicalHours,
        stealthHours: phys.stealthHours,
        violationRatio: ratio,
      },
    };
  }

  if (claim.claimedExfilHours < phys.stealthHours * 0.9) {
    return {
      gateId: 'G4_EXFIL_PHYSICS',
      label: 'Shannon / Bandwidth Exfiltration Physics',
      status: 'WARN',
      detail: `Physically possible (≥${phys.minPhysicalHours}h), but ${claim.claimedExfilHours}h exceeds stealth duty-cycle bound (${phys.stealthHours}h) and triggers ~${phys.anomalySigmaAtFullRate}σ volumetric egress alerts.`,
      quantitativeCheck: {
        claimedHours: claim.claimedExfilHours,
        minPhysicalHours: phys.minPhysicalHours,
        stealthHours: phys.stealthHours,
      },
    };
  }

  return {
    gateId: 'G4_EXFIL_PHYSICS',
    label: 'Shannon / Bandwidth Exfiltration Physics',
    status: 'PASS',
    detail: `Verified physically feasible: ${claim.claimedExfilHours}h ≥ ${phys.minPhysicalHours}h raw lower bound (${phys.stealthHours}h stealth) for ${phys.payloadTiB} TiB over ${claim.claimedExfilChannel}.`,
    quantitativeCheck: {
      claimedHours: claim.claimedExfilHours,
      minPhysicalHours: phys.minPhysicalHours,
      stealthHours: phys.stealthHours,
    },
  };
}
