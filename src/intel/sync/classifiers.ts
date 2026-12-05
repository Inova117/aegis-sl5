import type { DatacenterLayer } from '../../shared/types.js';

export const CORE_ATTACK_TECHNIQUE_IDS = new Set([
  'T1195', 'T1195.001', 'T1195.002', 'T1195.003',
  'T1200',
  'T1542', 'T1542.001', 'T1542.002', 'T1542.003', 'T1542.004', 'T1542.005',
  'T1190', 'T1133', 'T1078', 'T1078.001', 'T1078.003', 'T1078.004', 'T1199',
  'T1566', 'T1566.001', 'T1566.002', 'T1204',
  'T1610', 'T1611', 'T1609', 'T1613',
  'T1068', 'T1574', 'T1574.006', 'T1548', 'T1055',
  'T1021', 'T1021.004', 'T1021.007', 'T1563', 'T1550',
  'T1003', 'T1552', 'T1552.001', 'T1552.004', 'T1552.005', 'T1552.007', 'T1528', 'T1558',
  'T1562', 'T1562.001', 'T1562.004', 'T1562.008', 'T1070', 'T1014', 'T1554', 'T1553',
  'T1005', 'T1039', 'T1530', 'T1560', 'T1074', 'T1074.001', 'T1074.002', 'T1119',
  'T1041', 'T1048', 'T1048.001', 'T1048.002', 'T1048.003', 'T1567', 'T1567.002', 'T1052', 'T1052.001', 'T1029', 'T1030',
  'T1059', 'T1059.004', 'T1059.006',
  'T1071', 'T1071.001', 'T1071.004', 'T1572', 'T1090', 'T1105',
  'T1485', 'T1486', 'T1495', 'T1565', 'T1565.001',
  'T1046', 'T1082', 'T1083', 'T1580', 'T1526',
]);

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
