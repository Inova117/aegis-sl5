import React, { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import type {
  DatacenterArchitecture,
  DefensiveControl,
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
  SimulationResult,
  ThreatDossier,
} from '../shared/types';
import { api, type HealthResponse } from './api';
import { ErrorBoundary } from './components/ErrorBoundary';
import { OpsView } from './components/OpsView';
import { type ActiveTab, NAV_TABS, TabNavigation } from './components/layout/TabNavigation';
import { TopHeader } from './components/layout/TopHeader';

const ClaimAuditorView = lazy(() =>
  import('./components/ClaimAuditorView').then((m) => ({ default: m.ClaimAuditorView })),
);
const MerkleConsoleView = lazy(() =>
  import('./components/MerkleConsoleView').then((m) => ({ default: m.MerkleConsoleView })),
);
const SimulationLabView = lazy(() =>
  import('./components/SimulationLabView').then((m) => ({ default: m.SimulationLabView })),
);
const OptimizerView = lazy(() =>
  import('./components/OptimizerView').then((m) => ({ default: m.OptimizerView })),
);
const CorpusView = lazy(() =>
  import('./components/CorpusView').then((m) => ({ default: m.CorpusView })),
);
const BenchmarkView = lazy(() =>
  import('./components/BenchmarkView').then((m) => ({ default: m.BenchmarkView })),
);
const TopologyEditorModal = lazy(() =>
  import('./components/TopologyEditorModal').then((m) => ({ default: m.TopologyEditorModal })),
);
const JudgeWalkthroughDrawer = lazy(() =>
  import('./components/JudgeWalkthroughDrawer').then((m) => ({ default: m.JudgeWalkthroughDrawer })),
);

const VALID_TABS = new Set<ActiveTab>(NAV_TABS.map((t) => t.id));

function getInitialTabFromUrl(): ActiveTab {
  if (typeof window === 'undefined') return 'ops';
  const param = new URLSearchParams(window.location.search).get('tab') as ActiveTab | null;
  return param && VALID_TABS.has(param) ? param : 'ops';
}

function getInitialDemoFromUrl(): boolean {
  if (typeof window === 'undefined') return false;
  return new URLSearchParams(window.location.search).get('demo') === '1';
}

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<ActiveTab>(getInitialTabFromUrl);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [architectures, setArchitectures] = useState<DatacenterArchitecture[]>([]);
  const [controls, setControls] = useState<DefensiveControl[]>([]);
  const [architectureId, setArchitectureId] = useState<string>('frontier-100k-training');
  const [ocTier, setOcTier] = useState<OperationalCapacity>('OC5');
  const [activeControlIds, setActiveControlIds] = useState<string[]>([]);
  const [modelParamsB, setModelParamsB] = useState<number>(2000);
  const [precision, setPrecision] = useState<PrecisionFormat>('FP8');
  const [exfilChannelId, setExfilChannelId] = useState<ExfilChannelId>('CHECKPOINT_CLOUD_MIRROR');
  const [trials, setTrials] = useState<number>(10000);
  const [seed, setSeed] = useState<number>(20261205);

  const [simulation, setSimulation] = useState<SimulationResult | null>(null);
  const [simLoading, setSimLoading] = useState<boolean>(false);
  const [auditorDraft, setAuditorDraft] = useState<{ title: string; rawText: string } | null>(null);
  const [auditorDossier, setAuditorDossier] = useState<ThreatDossier | null>(null);
  const [consoleDossier, setConsoleDossier] = useState<ThreatDossier | null>(null);
  const [showTopologyModal, setShowTopologyModal] = useState<boolean>(false);
  const [showJudgeDemo, setShowJudgeDemo] = useState<boolean>(getInitialDemoFromUrl);
  const [bootError, setBootError] = useState<string | null>(null);

  const simAbortRef = useRef<AbortController | null>(null);

  // Global keyboard shortcuts: Escape closes overlays; keys 1-7 switch views when not typing
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (showTopologyModal) setShowTopologyModal(false);
        if (showJudgeDemo) setShowJudgeDemo(false);
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < NAV_TABS.length) {
        setActiveTab(NAV_TABS[idx].id);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showTopologyModal, showJudgeDemo]);

  const loadBootstrap = useCallback(async (keepArchId?: string) => {
    try {
      const [h, archRes] = await Promise.all([api.health(), api.architectures()]);
      setHealth(h);
      setArchitectures(archRes.architectures);
      setControls(archRes.controls);
      const chosen =
        (keepArchId ? archRes.architectures.find((a) => a.id === keepArchId) : null) ?? archRes.architectures[0];
      if (chosen) {
        setArchitectureId(chosen.id);
        setActiveControlIds(chosen.defaultControlIds);
        setModelParamsB(chosen.defaultModelParamsB);
        setPrecision(chosen.defaultPrecision);
      }
    } catch (err) {
      setBootError(err instanceof Error ? err.message : 'Unable to reach AEGIS-SL5 API server');
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  const runSimulation = useCallback(async () => {
    if (architectures.length === 0) return;
    simAbortRef.current?.abort();
    const ctrl = new AbortController();
    simAbortRef.current = ctrl;
    setSimLoading(true);
    try {
      const res = await api.simulate(
        { architectureId, ocTier, activeControlIds, modelParamsB, precision, exfilChannelId, trials, seed },
        ctrl.signal,
      );
      setSimulation(res);
    } catch (err) {
      if ((err as Error).name !== 'AbortError') {
        setBootError(err instanceof Error ? err.message : 'Simulation failed');
      }
    } finally {
      setSimLoading(false);
    }
  }, [architectures.length, architectureId, ocTier, activeControlIds, modelParamsB, precision, exfilChannelId, trials, seed]);

  useEffect(() => {
    void runSimulation();
    return () => {
      simAbortRef.current?.abort();
    };
  }, [runSimulation]);

  const currentArch = architectures.find((a) => a.id === architectureId) ?? architectures[0] ?? null;

  const handleSelectArchitecture = (nextId: string) => {
    setArchitectureId(nextId);
    const found = architectures.find((a) => a.id === nextId);
    if (found) {
      setActiveControlIds(found.defaultControlIds);
      setModelParamsB(found.defaultModelParamsB);
      setPrecision(found.defaultPrecision);
    }
  };

  const handleDeleteCurrentCustomArch = async () => {
    if (!currentArch?.isCustom) return;
    await api.deleteArchitecture(currentArch.id);
    await loadBootstrap('frontier-100k-training');
  };

  const handleToggleControl = (controlId: string) => {
    setActiveControlIds((prev) =>
      prev.includes(controlId) ? prev.filter((id) => id !== controlId) : [...prev, controlId],
    );
  };

  return (
    <div className="min-h-screen bg-[#F7F6F2] text-[#111110] flex flex-col max-w-full overflow-x-clip">
      <header className="sticky top-0 z-30 bg-white border-b border-[#E3E0D8]">
        <TopHeader
          architectures={architectures}
          architectureId={architectureId}
          currentArch={currentArch}
          ocTier={ocTier}
          simulation={simulation}
          onSelectArchitecture={handleSelectArchitecture}
          onOpenTopologyModal={() => setShowTopologyModal(true)}
          onDeleteCustomArch={() => void handleDeleteCurrentCustomArch()}
          onSelectOcTier={setOcTier}
          onOpenJudgeDemo={() => setShowJudgeDemo(true)}
        />
        <TabNavigation activeTab={activeTab} onSelectTab={setActiveTab} health={health} />
      </header>

      <main
        role="tabpanel"
        id={`panel-${activeTab}`}
        aria-labelledby={`tab-${activeTab}`}
        className="flex-1 max-w-[1600px] w-full mx-auto px-4 sm:px-5 py-4"
      >
        <ErrorBoundary>
          {bootError ? (
            <div role="alert" className="p-4 rounded bg-[#FEF2F2] border border-[#FECACA] font-mono text-xs text-[#B91C1C]">
              Backend API error: {bootError}. Ensure AEGIS-SL5 is running (`pnpm dev` or `pnpm start`).
            </div>
          ) : !currentArch ? (
            <div aria-live="polite" className="p-10 text-center font-mono text-xs text-[#78716C]">
              Initializing AI Data Center Digital Twin &amp; SHA-256 Verified Threat Corpus…
            </div>
          ) : (
            <Suspense
              fallback={
                <div aria-live="polite" className="p-10 text-center font-mono text-xs text-[#78716C]">
                  Loading view module…
                </div>
              }
            >
              {activeTab === 'ops' && (
                <OpsView
                  architecture={currentArch}
                  controls={controls}
                  activeControlIds={activeControlIds}
                  onToggleControl={handleToggleControl}
                  onApplyPresetControls={setActiveControlIds}
                  simulation={simulation}
                  simLoading={simLoading}
                  ocTier={ocTier}
                  onGoToAuditorWithContext={(t, txt) => {
                    setAuditorDossier(null);
                    setAuditorDraft({ title: t, rawText: txt });
                    setActiveTab('auditor');
                  }}
                />
              )}

              {activeTab === 'auditor' && (
                <ClaimAuditorView
                  architectureId={architectureId}
                  ocTier={ocTier}
                  simulation={simulation}
                  initialDraft={auditorDraft}
                  initialDossier={auditorDossier}
                  envByokConfigured={
                    health?.envByokConfigured ?? { openai: false, anthropic: false, gemini: false, openrouter: false }
                  }
                  onOpenInMerkleConsole={(d) => {
                    setConsoleDossier(d);
                    setActiveTab('merkle');
                  }}
                />
              )}

              {activeTab === 'merkle' && <MerkleConsoleView initialDossier={consoleDossier} />}

              {activeTab === 'simulation' && (
                <SimulationLabView
                  simulation={simulation}
                  simLoading={simLoading}
                  ocTier={ocTier}
                  modelParamsB={modelParamsB}
                  precision={precision}
                  exfilChannelId={exfilChannelId}
                  trials={trials}
                  seed={seed}
                  onUpdateParams={(next) => {
                    if (next.modelParamsB !== undefined) setModelParamsB(next.modelParamsB);
                    if (next.precision !== undefined) setPrecision(next.precision);
                    if (next.exfilChannelId !== undefined) setExfilChannelId(next.exfilChannelId);
                    if (next.trials !== undefined) setTrials(next.trials);
                    if (next.seed !== undefined) setSeed(next.seed);
                  }}
                  onRerun={() => void runSimulation()}
                />
              )}

              {activeTab === 'optimizer' && (
                <OptimizerView
                  architectureId={architectureId}
                  ocTier={ocTier}
                  onApplyPortfolio={(ids) => {
                    setActiveControlIds(ids);
                    setActiveTab('ops');
                  }}
                />
              )}

              {activeTab === 'corpus' && (
                <CorpusView
                  onSendToAuditor={(t, txt) => {
                    setAuditorDossier(null);
                    setAuditorDraft({ title: t, rawText: txt });
                    setActiveTab('auditor');
                  }}
                  onCorpusSynced={() => void loadBootstrap(architectureId)}
                />
              )}

              {activeTab === 'benchmark' && <BenchmarkView />}
            </Suspense>
          )}
        </ErrorBoundary>
      </main>

      <Suspense fallback={null}>
        {showTopologyModal && currentArch && (
          <TopologyEditorModal
            baseArchitecture={currentArch}
            onClose={() => setShowTopologyModal(false)}
            onSaved={(savedArch) => {
              void loadBootstrap(savedArch.id);
            }}
          />
        )}

        {showJudgeDemo && (
          <JudgeWalkthroughDrawer
            architectureId={architectureId}
            onClose={() => setShowJudgeDemo(false)}
            onApplyOptimalControls={(ids) => {
              setActiveControlIds(ids);
              setActiveTab('ops');
            }}
            onNavigateTab={(tab, d) => {
              if (tab === 'auditor' && d) setAuditorDossier(d);
              if (tab === 'merkle' && d) setConsoleDossier(d);
              setActiveTab(tab);
            }}
          />
        )}
      </Suspense>
    </div>
  );
};

export default App;
