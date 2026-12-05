import React, { useState } from 'react';
import { Plus, Trash2, X } from 'lucide-react';
import type { DatacenterArchitecture, DatacenterLayer, TopologyEdge, TopologyNode } from '../../shared/types';
import { api } from '../api';
import { SAMPLE_YAML_TEMPLATE } from './topologyTemplate';

interface TopologyEditorModalProps {
  baseArchitecture: DatacenterArchitecture;
  onClose: () => void;
  onSaved: (arch: DatacenterArchitecture) => void;
}

export const TopologyEditorModal: React.FC<TopologyEditorModalProps> = ({
  baseArchitecture,
  onClose,
  onSaved,
}) => {
  const [mode, setMode] = useState<'visual' | 'yaml'>('visual');
  const [draft, setDraft] = useState<DatacenterArchitecture>(() => ({
    ...structuredClone(baseArchitecture),
    id: baseArchitecture.isCustom ? baseArchitecture.id : `${baseArchitecture.id}-custom`,
    name: baseArchitecture.isCustom ? baseArchitecture.name : `${baseArchitecture.name} (Custom)`,
    isCustom: true,
  }));

  const [rawSpec, setRawSpec] = useState(SAMPLE_YAML_TEMPLATE);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [newNodeLabel, setNewNodeLabel] = useState('');
  const [newNodeLayer, setNewNodeLayer] = useState<DatacenterLayer>('L1_SILICON_FABRIC');
  const [newNodeEntry, setNewNodeEntry] = useState(false);
  const [newNodeCrown, setNewNodeCrown] = useState(false);

  const [newEdgeSource, setNewEdgeSource] = useState(draft.nodes[0]?.id ?? '');
  const [newEdgeTarget, setNewEdgeTarget] = useState(draft.nodes[draft.nodes.length - 1]?.id ?? '');
  const [newEdgeLabel, setNewEdgeLabel] = useState('Custom Lateral Pivot');
  const [newEdgeTech, setNewEdgeTech] = useState('T1021.004');
  const [newEdgeOc5, setNewEdgeOc5] = useState(0.65);

  const handleAddNode = () => {
    if (!newNodeLabel.trim()) return;
    const slug = newNodeLabel.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 24);
    const layerX: Record<DatacenterLayer, number> = {
      L4_SUPPLY_HUMAN: 140,
      L0_PHYSICAL: 260,
      L2_ORCHESTRATION: 460,
      L1_SILICON_FABRIC: 650,
      L3_ML_WEIGHTS: 860,
    };
    const nextNode: TopologyNode = {
      id: `n_${slug}_${draft.nodes.length + 1}`,
      label: newNodeLabel.trim(),
      layer: newNodeLayer,
      componentType: 'custom_node',
      description: `Custom ${newNodeLayer} component added in Topology Studio.`,
      isEntryPoint: newNodeEntry,
      isCrownJewel: newNodeCrown,
      securityLevelBaseline: newNodeCrown ? 'SL4' : 'SL3',
      egressBandwidthMbps: 10_000,
      privilegeLevel: newNodeCrown ? 'ROOT_CRYPTO' : 'CLUSTER_ADMIN',
      attestationRequired: true,
      mappedCveIds: [],
      x: layerX[newNodeLayer],
      y: 90 + ((draft.nodes.length * 75) % 430),
    };
    setDraft((prev) => ({ ...prev, nodes: [...prev.nodes, nextNode] }));
    setNewNodeLabel('');
  };

  const handleAddEdge = () => {
    if (!newEdgeSource || !newEdgeTarget || newEdgeSource === newEdgeTarget) return;
    const edge: TopologyEdge = {
      id: `e_custom_${Date.now().toString(36).slice(-4)}`,
      source: newEdgeSource,
      target: newEdgeTarget,
      label: newEdgeLabel.trim() || 'Custom Transition',
      techniqueIds: [newEdgeTech.trim() || 'T1190'],
      baseSuccessProb: {
        OC1: Number((newEdgeOc5 * 0.15).toFixed(2)),
        OC2: Number((newEdgeOc5 * 0.3).toFixed(2)),
        OC3: Number((newEdgeOc5 * 0.55).toFixed(2)),
        OC4: Number((newEdgeOc5 * 0.8).toFixed(2)),
        OC5: newEdgeOc5,
      },
      baseDetectionProb: 0.25,
      dwellHoursPert: [4, 24, 96],
      rationale: 'Custom transition defined in Topology Studio.',
      evidenceRefs: [newEdgeTech.trim() || 'T1190'],
    };
    setDraft((prev) => ({ ...prev, edges: [...prev.edges, edge] }));
  };

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    try {
      const res =
        mode === 'visual'
          ? await api.importArchitecture({ architecture: draft })
          : await api.importArchitecture({ spec: rawSpec });
      onSaved(res.architecture);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Validation failed');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="topology-modal-title"
      className="fixed inset-0 z-50 bg-[#111110]/45 backdrop-blur-[2px] flex items-center justify-center p-4"
    >
      <div className="bg-white border border-[#CCC7BC] rounded max-w-5xl w-full max-h-[90vh] flex flex-col overflow-hidden shadow-xl">
        <div className="px-5 py-3 border-b border-[#E3E0D8] flex items-center justify-between bg-[#FAF9F6]">
          <h2 id="topology-modal-title" className="font-serif text-lg font-medium text-[#111110]">
            AI Data Center Topology Studio &amp; JSON/YAML Importer
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close topology studio modal"
            className="text-[#78716C] hover:text-[#111110] p-1"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="px-5 pt-2 border-b border-[#E3E0D8] flex items-center gap-6 bg-white">
          <button
            type="button"
            onClick={() => setMode('visual')}
            className={`pb-2 text-xs font-medium border-b-2 transition ${
              mode === 'visual' ? 'border-[#111110] text-[#111110]' : 'border-transparent text-[#78716C]'
            }`}
          >
            Clone &amp; Visual Editor ({draft.nodes.length} nodes · {draft.edges.length} edges)
          </button>
          <button
            type="button"
            onClick={() => setMode('yaml')}
            className={`pb-2 text-xs font-medium border-b-2 transition ${
              mode === 'yaml' ? 'border-[#111110] text-[#111110]' : 'border-transparent text-[#78716C]'
            }`}
          >
            Import JSON / YAML Spec
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 bg-[#F7F6F2]">
          {error && (
            <div className="p-2.5 rounded bg-[#FEF2F2] border border-[#FECACA] text-xs font-mono text-[#B91C1C]">
              {error}
            </div>
          )}

          {mode === 'visual' ? (
            <>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 bg-white p-3.5 rounded border border-[#E3E0D8]">
                <div>
                  <label htmlFor="topo-twin-id" className="text-[10.5px] text-[#78716C] block mb-1">Custom Twin ID</label>
                  <input
                    id="topo-twin-id"
                    value={draft.id}
                    onChange={(e) => setDraft({ ...draft, id: e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, '-') })}
                    className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs font-mono text-[#111110]"
                  />
                </div>
                <div>
                  <label htmlFor="topo-arch-name" className="text-[10.5px] text-[#78716C] block mb-1">Architecture Name</label>
                  <input
                    id="topo-arch-name"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2.5 py-1.5 text-xs text-[#111110]"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label htmlFor="topo-gpu-count" className="text-[10.5px] text-[#78716C] block mb-1">GPUs</label>
                    <input
                      id="topo-gpu-count"
                      type="number"
                      value={draft.gpuCount}
                      onChange={(e) => setDraft({ ...draft, gpuCount: Number(e.target.value) || 1024 })}
                      className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1.5 text-xs font-mono text-[#111110]"
                    />
                  </div>
                  <div>
                    <label htmlFor="topo-params-b" className="text-[10.5px] text-[#78716C] block mb-1">Params (B)</label>
                    <input
                      id="topo-params-b"
                      type="number"
                      value={draft.defaultModelParamsB}
                      onChange={(e) => setDraft({ ...draft, defaultModelParamsB: Number(e.target.value) || 1000 })}
                      className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1.5 text-xs font-mono text-[#111110]"
                    />
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="border border-[#E3E0D8] rounded p-3.5 bg-white space-y-2.5">
                  <div className="text-xs font-semibold text-[#111110]">Nodes ({draft.nodes.length})</div>
                  <div className="grid grid-cols-12 gap-1.5">
                    <input
                      value={newNodeLabel}
                      onChange={(e) => setNewNodeLabel(e.target.value)}
                      placeholder="New node (e.g. Optical Diode)"
                      className="col-span-6 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1 text-xs"
                    />
                    <select
                      value={newNodeLayer}
                      onChange={(e) => setNewNodeLayer(e.target.value as DatacenterLayer)}
                      className="col-span-4 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-1.5 py-1 text-[10.5px] font-mono"
                    >
                      <option value="L0_PHYSICAL">L0_PHYSICAL</option>
                      <option value="L1_SILICON_FABRIC">L1_SILICON_FABRIC</option>
                      <option value="L2_ORCHESTRATION">L2_ORCHESTRATION</option>
                      <option value="L3_ML_WEIGHTS">L3_ML_WEIGHTS</option>
                      <option value="L4_SUPPLY_HUMAN">L4_SUPPLY_HUMAN</option>
                    </select>
                    <button type="button" onClick={handleAddNode} className="col-span-2 py-1 rounded bg-[#111110] text-white flex items-center justify-center">
                      <Plus className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="flex gap-4 text-[11px] text-[#57534E]">
                    <label className="flex items-center gap-1.5">
                      <input type="checkbox" checked={newNodeEntry} onChange={(e) => setNewNodeEntry(e.target.checked)} /> Entry
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input type="checkbox" checked={newNodeCrown} onChange={(e) => setNewNodeCrown(e.target.checked)} /> Crown Jewel
                    </label>
                  </div>
                  <div className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded max-h-52 overflow-y-auto">
                    {draft.nodes.map((n) => (
                      <div key={n.id} className="flex items-center justify-between px-2.5 py-1.5 text-[11.5px]">
                        <span className="truncate text-[#111110]">
                          {n.label} <span className="font-mono text-[10px] text-[#78716C]">{n.layer}</span>
                        </span>
                        <button
                          type="button"
                          onClick={() => setDraft((p) => ({
                              ...p,
                              nodes: p.nodes.filter((x) => x.id !== n.id),
                              edges: p.edges.filter((e) => e.source !== n.id && e.target !== n.id),
                            }))
                          }
                          className="text-[#78716C] hover:text-[#B91C1C]"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="border border-[#E3E0D8] rounded p-3.5 bg-white space-y-2.5">
                  <div className="text-xs font-semibold text-[#111110]">
                    Directed Edges ({draft.edges.length}) <span className="font-normal text-[#78716C]">— cut edge to air-gap</span>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <select value={newEdgeSource} onChange={(e) => setNewEdgeSource(e.target.value)} className="bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1 text-[11px] font-mono">
                      {draft.nodes.map((n) => <option key={n.id} value={n.id}>From: {n.label}</option>)}
                    </select>
                    <select value={newEdgeTarget} onChange={(e) => setNewEdgeTarget(e.target.value)} className="bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1 text-[11px] font-mono">
                      {draft.nodes.map((n) => <option key={n.id} value={n.id}>To: {n.label}</option>)}
                    </select>
                  </div>
                  <div className="grid grid-cols-12 gap-1.5">
                    <input value={newEdgeLabel} onChange={(e) => setNewEdgeLabel(e.target.value)} className="col-span-5 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1 text-xs" />
                    <input value={newEdgeTech} onChange={(e) => setNewEdgeTech(e.target.value)} className="col-span-3 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-2 py-1 text-xs font-mono" />
                    <input type="number" step={0.05} min={0.05} max={0.95} value={newEdgeOc5} onChange={(e) => setNewEdgeOc5(Number(e.target.value))} className="col-span-2 bg-[#FCFBF8] border border-[#D6D3CB] rounded px-1.5 py-1 text-xs font-mono" />
                    <button type="button" onClick={handleAddEdge} className="col-span-2 py-1 rounded bg-[#1E3A5F] text-white flex items-center justify-center">
                      <Plus className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="divide-y divide-[#EDEAE2] border border-[#E3E0D8] rounded max-h-52 overflow-y-auto">
                    {draft.edges.map((e) => (
                      <div key={e.id} className="flex items-center justify-between px-2.5 py-1.5 text-[11px]">
                        <div className="min-w-0">
                          <div className="text-[#111110] truncate">{e.label}</div>
                          <div className="font-mono text-[9.5px] text-[#78716C]">{e.source} → {e.target}</div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setDraft((p) => ({ ...p, edges: p.edges.filter((x) => x.id !== e.id) }))}
                          className="text-[#78716C] hover:text-[#B91C1C]"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="space-y-2 bg-white p-4 rounded border border-[#E3E0D8]">
              <div className="flex items-center justify-between text-xs text-[#57534E]">
                <span>Paste custom AI Data Center JSON or YAML specification (strictly validated via Zod):</span>
                <button type="button" onClick={() => setRawSpec(JSON.stringify(draft, null, 2))} className="font-mono text-[11px] text-[#1E3A5F] hover:underline">
                  Load current twin as JSON
                </button>
              </div>
              <textarea
                rows={18}
                value={rawSpec}
                onChange={(e) => setRawSpec(e.target.value)}
                className="w-full bg-[#FCFBF8] border border-[#D6D3CB] rounded p-3 text-xs font-mono text-[#111110] leading-relaxed"
              />
            </div>
          )}
        </div>

        <div className="px-5 py-3 border-t border-[#E3E0D8] bg-[#FAF9F6] flex items-center justify-between">
          <span className="text-[11px] text-[#78716C]">Persists to SQLite WAL and activates immediately in Monte Carlo &amp; Optimizer.</span>
          <div className="flex items-center gap-2">
            <button type="button" onClick={onClose} className="px-3 py-1.5 rounded border border-[#D6D3CB] bg-white text-xs text-[#57534E]">
              Cancel
            </button>
            <button type="button" onClick={() => void handleSave()} disabled={saving} className="px-4 py-1.5 rounded bg-[#111110] hover:bg-[#292524] text-white text-xs font-medium disabled:opacity-50">
              {saving ? 'Validating…' : 'Save & Activate Custom Twin'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
