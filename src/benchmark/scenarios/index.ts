import type { BenchmarkScenario } from '../../shared/types.js';
import { SILICON_FABRIC_SCENARIOS } from './siliconFabric.js';
import { ORCHESTRATION_EXFIL_SCENARIOS } from './orchestrationExfil.js';
import { SUPPLY_ADVERSARIAL_SCENARIOS } from './supplyAdversarial.js';

export { SILICON_FABRIC_SCENARIOS, ORCHESTRATION_EXFIL_SCENARIOS, SUPPLY_ADVERSARIAL_SCENARIOS };

export const BENCHMARK_SCENARIOS: BenchmarkScenario[] = [
  ...SILICON_FABRIC_SCENARIOS,
  ...ORCHESTRATION_EXFIL_SCENARIOS,
  ...SUPPLY_ADVERSARIAL_SCENARIOS,
];
