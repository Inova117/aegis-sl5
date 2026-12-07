import type { DatacenterLayer } from '../../shared/types.js';

export function inferAtlasLayers(name: string, description: string, tactics: string[]): DatacenterLayer[] {
  const text = `${name} ${description} ${tactics.join(' ')}`.toLowerCase();
  const layers = new Set<DatacenterLayer>();
  if (/supply chain|poison|dataset|vendor|publish|open source|repository|package/.test(text)) {
    layers.add('L4_SUPPLY_HUMAN');
  }
  if (/exfiltrat|model|weight|inference|api|extract|distill|prompt|ml|checkpoint|artifact|training/.test(text)) {
    layers.add('L3_ML_WEIGHTS');
  }
  if (/container|cluster|kubernetes|cloud|credential|valid account|lateral|remote|orchestr|discovery/.test(text)) {
    layers.add('L2_ORCHESTRATION');
  }
  if (/hardware|gpu|firmware|side-channel|physical|accelerator|chip/.test(text)) {
    layers.add('L1_SILICON_FABRIC');
  }
  if (/physical|facility|insider/.test(text)) {
    layers.add('L0_PHYSICAL');
  }
  if (layers.size === 0) {
    layers.add('L3_ML_WEIGHTS');
  }
  return Array.from(layers);
}

export function inferAttackLayers(name: string, description: string, tactics: string[]): DatacenterLayer[] {
  const text = `${name} ${description} ${tactics.join(' ')}`.toLowerCase();
  const layers = new Set<DatacenterLayer>();
  if (/firmware|bios|uefi|bootkit|hardware|bmc|ipmi|nic|pcie|kernel|driver|rootkit|pre-os|silicon/.test(text)) {
    layers.add('L1_SILICON_FABRIC');
  }
  if (/physical|usb|removable|facility|datacenter|hardware addition/.test(text)) {
    layers.add('L0_PHYSICAL');
  }
  if (/container|kubernetes|ssh|bastion|lateral|remote service|vpn|exploit public|privilege escalation|cloud|network|firewall|rdp|admin|slurm/.test(text)) {
    layers.add('L2_ORCHESTRATION');
  }
  if (/exfiltration|archive|data staged|automated collection|crypt|key|secret|storage|object|s3|cloud storage|transfer/.test(text)) {
    layers.add('L3_ML_WEIGHTS');
  }
  if (/supply chain|phishing|trusted relationship|insider|valid account|build|ci\/cd|software deployment|code signing/.test(text)) {
    layers.add('L4_SUPPLY_HUMAN');
  }
  if (layers.size === 0) {
    layers.add('L2_ORCHESTRATION');
  }
  return Array.from(layers);
}

export function classifyKevForAiDc(entry: {
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  shortDescription: string;
}): { relevant: boolean; layers: DatacenterLayer[]; components: string[] } {
  const text = `${entry.vendorProject} ${entry.product} ${entry.vulnerabilityName} ${entry.shortDescription}`.toLowerCase();
  const layers = new Set<DatacenterLayer>();
  const components = new Set<string>();

  if (/nvidia|gpu|cuda|triton|amd|intel|bmc|supermicro|ipmi|firmware|uefi|bios|esxi|vmware|vcenter|hypervisor/.test(text)) {
    layers.add('L1_SILICON_FABRIC');
    components.add('silicon_firmware');
  }
  if (/linux|kernel|kubernetes|docker|runc|container|openssh|slurm|cisco|palo alto|pan-os|fortinet|fortios|fortimanager|ivanti|juniper|citrix|nginx|haproxy|f5|big-ip/.test(text)) {
    layers.add('L2_ORCHESTRATION');
    components.add('cluster_network_os');
  }
  if (/gitlab|github|jenkins|teamcity|confluence|jira|jetbrains|solarwinds|supply chain|git|artifact|npm|pypi|build/.test(text)) {
    layers.add('L4_SUPPLY_HUMAN');
    components.add('cicd_supply_chain');
  }
  if (/redis|minio|s3|storage|veeam|backup|vault|kms|hsm|database|postgres|ray|mlflow|pytorch|tensorflow/.test(text)) {
    layers.add('L3_ML_WEIGHTS');
    components.add('storage_ml_runtime');
  }

  return {
    relevant: layers.size > 0,
    layers: Array.from(layers),
    components: Array.from(components),
  };
}
