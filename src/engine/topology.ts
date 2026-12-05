import type { DatacenterArchitecture, DefensiveControl } from '../shared/types.js';
import { getAegisDatabase } from '../storage/db.js';
import { AIRGAPPED_SL5_VAULT_ARCH } from './architectures/airgappedVault.js';
import { FRONTIER_TRAINING_ARCH } from './architectures/frontierTraining.js';
import { SOVEREIGN_INFERENCE_ARCH } from './architectures/sovereignInference.js';
import { DEFENSIVE_CONTROLS } from './controls.js';
import { OC_PROFILES } from './ocProfiles.js';

export { DEFENSIVE_CONTROLS, OC_PROFILES };

export const DATACENTER_ARCHITECTURES: DatacenterArchitecture[] = [
  FRONTIER_TRAINING_ARCH,
  SOVEREIGN_INFERENCE_ARCH,
  AIRGAPPED_SL5_VAULT_ARCH,
];

export function getAllArchitectures(): DatacenterArchitecture[] {
  try {
    const custom = getAegisDatabase().listCustomArchitectures();
    return [...DATACENTER_ARCHITECTURES, ...custom];
  } catch {
    return [...DATACENTER_ARCHITECTURES];
  }
}

export function getArchitectureById(id: string): DatacenterArchitecture {
  const builtin = DATACENTER_ARCHITECTURES.find((a) => a.id === id);
  if (builtin) return builtin;
  try {
    const custom = getAegisDatabase().getCustomArchitecture(id);
    if (custom) return custom;
  } catch {
    // Fallback to default architecture if DB unavailable
  }
  return DATACENTER_ARCHITECTURES[0];
}

export function getControlById(id: string): DefensiveControl | undefined {
  return DEFENSIVE_CONTROLS.find((c) => c.id === id);
}
