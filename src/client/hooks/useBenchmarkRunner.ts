import { useCallback, useEffect, useState } from 'react';
import type { BenchmarkReport } from '../../shared/types';
import { api, type BenchmarkApiResponse, type RedTeamApiResponse } from '../api';

export type LiveBenchProvider = 'openrouter' | 'openai' | 'anthropic' | 'gemini';

const DEFAULT_MODELS: Record<LiveBenchProvider, string> = {
  openrouter: 'anthropic/claude-3.5-sonnet',
  openai: 'gpt-4o-mini',
  anthropic: 'claude-3-5-sonnet-latest',
  gemini: 'gemini-2.0-flash',
};

export function useBenchmarkRunner() {
  const [data, setData] = useState<BenchmarkApiResponse | null>(null);
  const [report, setReport] = useState<BenchmarkReport | null>(null);
  const [redteam, setRedteam] = useState<RedTeamApiResponse | null>(null);
  const [loading, setLoading] = useState(false);

  const [liveProvider, setLiveProvider] = useState<LiveBenchProvider>('openrouter');
  const [liveApiKey, setLiveApiKey] = useState('');
  const [liveModel, setLiveModel] = useState(DEFAULT_MODELS.openrouter);
  const [liveLimit, setLiveLimit] = useState(4);
  const [liveRunning, setLiveRunning] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);

  const runOffline = useCallback(async () => {
    setLoading(true);
    setLiveError(null);
    try {
      const [res, rt] = await Promise.all([api.benchmark(), api.redteam()]);
      setData(res);
      setReport(res.report);
      setRedteam(rt);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void runOffline();
  }, [runOffline]);

  const selectProvider = (p: LiveBenchProvider) => {
    setLiveProvider(p);
    setLiveModel(DEFAULT_MODELS[p]);
  };

  const runLiveByok = async () => {
    setLiveRunning(true);
    setLiveError(null);
    try {
      const res = await api.runLiveBenchmark({
        provider: liveProvider,
        apiKey: liveApiKey.trim() || undefined,
        model: liveModel.trim() || undefined,
        limit: liveLimit,
      });
      setReport(res.report);
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : 'Live BYOK LLM benchmark failed');
    } finally {
      setLiveRunning(false);
    }
  };

  return {
    data,
    report,
    redteam,
    loading,
    liveProvider,
    selectProvider,
    liveApiKey,
    setLiveApiKey,
    liveModel,
    setLiveModel,
    liveLimit,
    setLiveLimit,
    liveRunning,
    liveError,
    runOffline,
    runLiveByok,
  };
}
