import type { OperationalCapacity } from "../shared/types.js";

export const OC_PROFILES: Record<
  OperationalCapacity,
  {
    tier: OperationalCapacity;
    name: string;
    budgetLabel: string;
    exampleActors: string[];
    zeroDayCapability: string;
    description: string;
  }
> = {
  OC1: {
    tier: 'OC1',
    name: 'Opportunistic / Amateur',
    budgetLabel: '< $10K',
    exampleActors: ['Opportunistic scanners', 'Public exploit runners'],
    zeroDayCapability: 'Public PoCs only (N-day)',
    description: 'Exploits exposed dashboards, unpatched edge services, and leaked credentials.',
  },
  OC2: {
    tier: 'OC2',
    name: 'Cybercrime Syndicate',
    budgetLabel: '$100K – $1M',
    exampleActors: ['Ransomware affiliates', 'Initial access brokers'],
    zeroDayCapability: 'N-day + occasional purchased 1-day',
    description: 'Targets exposed VPNs, CI/CD tokens, and cloud storage for extortion or resale.',
  },
  OC3: {
    tier: 'OC3',
    name: 'Well-Resourced Criminal / Mid-Tier State',
    budgetLabel: '$1M – $10M',
    exampleActors: ['APT32', 'Financially motivated espionage crews'],
    zeroDayCapability: '1–2 targeted software zero-days',
    description: 'Capable of multi-hop spearphishing, container escapes, and covert cloud egress.',
  },
  OC4: {
    tier: 'OC4',
    name: 'Standard Nation-State Operations',
    budgetLabel: '$10M – $100M',
    exampleActors: ['APT28', 'Lazarus Group', 'APT41', 'Kimsuky'],
    zeroDayCapability: 'Multiple software zero-days + CI/CD supply chain',
    description: 'Runs sustained multi-month espionage operations targeting researcher endpoints, CI/CD, and orchestrators.',
  },
  OC5: {
    tier: 'OC5',
    name: 'Top Cyber-Capable Nation-State (SL5 Threat)',
    budgetLabel: '$100M+ / Sovereign Intel',
    exampleActors: ['APT29', 'Volt Typhoon', 'Salt Typhoon', 'Equation', 'Sandworm Team'],
    zeroDayCapability: 'Chained 0-days + Hardware/Firmware Implants + Coerced Insiders',
    description:
      'Top sovereign intelligence services capable of silicon/BMC supply-chain interdiction, kernel/driver zero-days, insider recruitment, and covert high-speed weight exfiltration.',
  },
};
