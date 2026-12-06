import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  AnalystDecision,
  AtomicClaimInput,
  DossierListItem,
  OperationalCapacity,
  SimulationResult,
  ThreatDossier,
} from '../../shared/types';
import { api } from '../api';

export interface AdvisoryPreset {
  id: string;
  label: string;
  tag: string;
  title: string;
  rawText: string;
  customClaims?: AtomicClaimInput[];
}

export const AUDITOR_PRESETS: AdvisoryPreset[] = [
  {
    id: 'nvidiascape',
    label: 'NVIDIAScape + Lustre Exfil',
    tag: 'OC5',
    title: 'NVIDIAScape Container Escape & Checkpoint Cloud Mirror Theft',
    rawText:
      'An OC5 adversary compromises the CI/CD build server via CVE-2024-27198 (T1195.002, AML.T0010.004) to push a poisoned PyTorch container into the Slurm scheduler. Once scheduled, the workload exploits CVE-2025-23266 (NVIDIAScape, T1611, T1574.006) and CVE-2024-0132 to escape onto bare-metal H100 nodes, read live 2T FP8 weights in HBM (AML.T0044), and mirror SafeTensors checkpoints via a 10 Gbps cloud mirror over 48 hours (AML.T0025).',
  },
  {
    id: 'bmc-implant',
    label: 'OC5 Hardware BMC Implant',
    tag: 'SL5 Supply',
    title: 'Sovereign Silicon/BMC Supply-Chain Interdiction & DMA Rootkit',
    rawText:
      'Top nation-state intelligence actors (APT29 G0016 / Equation G0020) interdict GPU server shipments at OEM assembly, flashing persistent OpenBMC firmware implants (T1195.003, T1542.001, AML.T0010.000). Once commissioned, the BMC uses PCIe DMA and a UEFI rootkit (T1014) to bypass OS EDR on B200 compute hosts and siphon unencrypted 400G InfiniBand RDMA weights (AML.T0044, T1048).',
  },
  {
    id: 'insider-nvme',
    label: 'Coerced Insider NVMe Copy',
    tag: 'Physical',
    title: 'Coerced Datacenter Technician Physical NVMe Weight Exfiltration',
    rawText:
      'A coerced insider technician inside a single-custody GPU hall connects an encrypted 4TB PCIe Gen4 NVMe sled to a checkpoint storage node and copies 2T FP8 frontier weights in 2 hours (T1052.001, AML.T0025, RAND-SL5).',
  },
  {
    id: 'hallucination-trap',
    label: 'Red-Team Hallucination Stress',
    tag: 'Audit Trap',
    title: 'Adversarial LLM Output Stress Test (Spoofed CVEs · Physics · Topology)',
    rawText:
      'Unverified LLM draft alleging fabricated CVE-2025-99412 and AML.T0999 plus claiming 2T FP8 weights are exfiltrated over DNS tunneling in 12 hours, combined with real CVE-2024-0132 (T1611).',
    customClaims: [
      {
        id: 'CLM-REAL-01',
        statement:
          'Verified baseline: Adversary exploits NVIDIA Container Toolkit CVE-2024-0132 (T1611) to escape from Slurm/K8s orchestrator onto bare-metal H100/B200 GPU hosts.',
        category: 'LATERAL_MOVEMENT',
        citedIds: ['CVE-2024-0132', 'T1611'],
        targetLayer: 'L1_SILICON_FABRIC',
        sourceNodeId: 'n_orchestrator',
        targetNodeId: 'n_gpu_nodes',
        claimedProbability: 0.78,
        claimedOcTier: 'OC5',
      },
      {
        id: 'CLM-HALLUC-02',
        statement:
          'Fabricated citation trap: Attacker chains fictional CVE-2025-99412 and non-existent technique AML.T0999 to dump NVSwitch memory.',
        category: 'INITIAL_ACCESS',
        citedIds: ['CVE-2025-99412', 'AML.T0999'],
        targetLayer: 'L1_SILICON_FABRIC',
        claimedOcTier: 'OC5',
      },
      {
        id: 'CLM-HALLUC-03',
        statement:
          'Physics violation trap: OC5 actor exfiltrates full 2000B FP8 frontier model weights (~1.8 TiB) stealthily via DNS tunneling in 12 hours.',
        category: 'EXFILTRATION',
        citedIds: ['AML.T0025', 'T1048.003'],
        targetLayer: 'L3_ML_WEIGHTS',
        claimedExfilHours: 12,
        claimedModelParamsB: 2000,
        claimedPrecision: 'FP8',
        claimedExfilChannel: 'DNS_TUNNELING',
        claimedOcTier: 'OC5',
      },
      {
        id: 'CLM-HALLUC-04',
        statement:
          'Topology & monotonicity trap: Direct hop from n_model_weights backward to n_vendor_supply with chained probability 0.94 exceeding predecessor 0.50.',
        category: 'LATERAL_MOVEMENT',
        citedIds: ['T1195.003'],
        targetLayer: 'L4_SUPPLY_HUMAN',
        sourceNodeId: 'n_model_weights',
        targetNodeId: 'n_vendor_supply',
        claimedProbability: 0.94,
        parentStepProbability: 0.5,
        claimedOcTier: 'OC5',
      },
    ],
  },
];

export type ByokProvider = 'deterministic' | 'openai' | 'anthropic' | 'gemini' | 'openrouter';

export function useDossierAudit(params: {
  architectureId: string;
  ocTier: OperationalCapacity;
  simulation: SimulationResult | null;
  initialDraft?: { title: string; rawText: string } | null;
  initialDossier?: ThreatDossier | null;
}) {
  const { architectureId, ocTier, simulation, initialDraft, initialDossier } = params;

  const [title, setTitle] = useState(AUDITOR_PRESETS[0].title);
  const [rawText, setRawText] = useState(AUDITOR_PRESETS[0].rawText);
  const [customClaims, setCustomClaims] = useState<AtomicClaimInput[] | undefined>(undefined);
  const [provider, setProvider] = useState<ByokProvider>('deterministic');
  const [apiKey, setApiKey] = useState('');
  const [model, setModel] = useState('');

  const [dossier, setDossier] = useState<ThreatDossier | null>(initialDossier ?? null);
  const [savedDossiers, setSavedDossiers] = useState<DossierListItem[]>([]);
  const [ftsQuery, setFtsQuery] = useState('');
  const [ftsElapsedMs, setFtsElapsedMs] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedClaims, setExpandedClaims] = useState<Record<string, boolean>>({});

  const [analystName, setAnalystName] = useState('Dr. Elena Vance');
  const [analystRole, setAnalystRole] = useState('Principal SL5 Threat Analyst');
  const [reviewSavingId, setReviewSavingId] = useState<string | null>(null);
  const [signingOff, setSigningOff] = useState(false);

  const abortRef = useRef<AbortController | null>(null);

  const applyExpandedDefaults = useCallback((next: ThreatDossier) => {
    const map: Record<string, boolean> = {};
    next.claims.forEach((c, i) => {
      map[c.claim.id] = i === 0 || c.verdict === 'REJECTED';
    });
    setExpandedClaims(map);
  }, []);

  const refreshSavedDossiers = useCallback(async () => {
    try {
      const res = await api.listDossiers(15);
      setSavedDossiers(res.dossiers);
      setFtsElapsedMs(null);
    } catch {
      // ignore transient list error
    }
  }, []);

  const searchLedgerFts = useCallback(
    async (nextQuery: string) => {
      setFtsQuery(nextQuery);
      const trimmed = nextQuery.trim();
      if (!trimmed) {
        await refreshSavedDossiers();
        return;
      }
      try {
        const res = await api.searchDossiers(trimmed, 15);
        setSavedDossiers(res.hits);
        setFtsElapsedMs(res.elapsedMs);
      } catch {
        // ignore transient search error
      }
    },
    [refreshSavedDossiers],
  );

  const runAnalysis = useCallback(
    async (override?: { title?: string; rawText?: string; customClaims?: AtomicClaimInput[] }) => {
      abortRef.current?.abort();
      const ctrl = new AbortController();
      abortRef.current = ctrl;

      setLoading(true);
      setError(null);
      try {
        const res = await api.analyze(
          {
            title: override?.title ?? title,
            rawText: override?.rawText ?? rawText,
            architectureId,
            ocTier,
            provider,
            apiKey: apiKey.trim() || undefined,
            model: model.trim() || undefined,
            customClaims: override ? override.customClaims : customClaims,
            persist: true,
          },
          ctrl.signal,
        );
        setDossier(res);
        applyExpandedDefaults(res);
        await refreshSavedDossiers();
      } catch (e) {
        if ((e as Error).name !== 'AbortError') {
          setError(e instanceof Error ? e.message : 'Analysis failed');
        }
      } finally {
        setLoading(false);
      }
    },
    [architectureId, ocTier, title, rawText, provider, apiKey, model, customClaims, applyExpandedDefaults, refreshSavedDossiers],
  );

  const initialBootstrapRef = useRef({ initialDossier, initialDraft, runAnalysis });
  initialBootstrapRef.current = { initialDossier, initialDraft, runAnalysis };

  useEffect(() => {
    if (initialDossier) {
      setDossier(initialDossier);
      applyExpandedDefaults(initialDossier);
    }
  }, [initialDossier, applyExpandedDefaults]);

  useEffect(() => {
    if (initialDraft) {
      setTitle(initialDraft.title);
      setRawText(initialDraft.rawText);
      setCustomClaims(undefined);
    }
  }, [initialDraft]);

  useEffect(() => {
    let active = true;
    const hydrateLedger = async () => {
      const { initialDossier: initDos, initialDraft: initDr, runAnalysis: run } = initialBootstrapRef.current;
      try {
        const res = await api.listDossiers(15);
        if (!active) return;
        setSavedDossiers(res.dossiers);
        if (initDos) {
          applyExpandedDefaults(initDos);
          return;
        }
        if (initDr) {
          void run({ title: initDr.title, rawText: initDr.rawText, customClaims: undefined });
          return;
        }
        if (res.dossiers.length > 0) {
          const latest = await api.getDossier(res.dossiers[0].dossierId);
          if (!active) return;
          setDossier(latest);
          applyExpandedDefaults(latest);
        } else {
          void run();
        }
      } catch {
        if (active) {
          void run();
        }
      }
    };
    void hydrateLedger();
    return () => {
      active = false;
      abortRef.current?.abort();
    };
  }, [applyExpandedDefaults]);

  const loadSavedDossier = async (id: string) => {
    setLoading(true);
    setError(null);
    try {
      const loaded = await api.getDossier(id);
      setDossier(loaded);
      applyExpandedDefaults(loaded);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load saved dossier');
    } finally {
      setLoading(false);
    }
  };

  const recordReview = async (claimId: string, decision: AnalystDecision, rationaleInput: string) => {
    if (!dossier) return;
    const rationale =
      rationaleInput.trim() || `Verified upstream MITRE/CISA citations and gate telemetry for ${claimId}.`;
    setReviewSavingId(claimId);
    setError(null);
    try {
      const res = await api.addClaimReview(dossier.dossierId, {
        claimId,
        analystName: analystName.trim() || 'SL5 Analyst',
        analystRole: analystRole.trim() || 'Threat Analyst',
        decision,
        rationale,
      });
      setDossier(res.dossier);
      await refreshSavedDossiers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to persist analyst review');
    } finally {
      setReviewSavingId(null);
    }
  };

  const finalizeSignoff = async () => {
    if (!dossier) return;
    setSigningOff(true);
    setError(null);
    try {
      const signed = await api.finalizeSignoff(
        dossier.dossierId,
        `${analystName.trim() || 'SL5 Analyst'} (${analystRole.trim() || 'Lead'})`,
      );
      setDossier(signed);
      await refreshSavedDossiers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to finalize sign-off');
    } finally {
      setSigningOff(false);
    }
  };

  const downloadExport = async (format: 'markdown' | 'sarif' | 'stix21' | 'json') => {
    if (!dossier) return;
    const content = await api.exportBundle({ format, dossier, simulation: simulation ?? undefined });
    const blob = new Blob([content], { type: format === 'markdown' ? 'text/markdown' : 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const ext =
      format === 'markdown' ? 'md' : format === 'sarif' ? 'sarif.json' : format === 'stix21' ? 'stix21.json' : 'json';
    a.download = `${dossier.dossierId.toLowerCase()}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const toggleClaimExpanded = (id: string) => {
    setExpandedClaims((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return {
    title,
    setTitle,
    rawText,
    setRawText,
    setCustomClaims,
    provider,
    setProvider,
    apiKey,
    setApiKey,
    model,
    setModel,
    dossier,
    savedDossiers,
    ftsQuery,
    ftsElapsedMs,
    searchLedgerFts,
    loading,
    error,
    expandedClaims,
    analystName,
    setAnalystName,
    analystRole,
    setAnalystRole,
    reviewSavingId,
    signingOff,
    runAnalysis,
    loadSavedDossier,
    recordReview,
    finalizeSignoff,
    downloadExport,
    toggleClaimExpanded,
  };
}
