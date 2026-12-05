import React, { useState } from 'react';
import { ArrowUpRight, Check } from 'lucide-react';
import type {
  DatacenterArchitecture,
  DefensiveControl,
  OperationalCapacity,
  SimulationResult,
} from '../../shared/types';
import { TopologyGraph } from './TopologyGraph';

interface OpsViewProps {
  architecture: DatacenterArchitecture;
  controls: DefensiveControl[];
  activeControlIds: string[];
  onToggleControl: (controlId: string) => void;
  onApplyPresetControls: (controlIds: string[]) => void;
  simulation: SimulationResult | null;
  simLoading: boolean;
  ocTier: OperationalCapacity;
  onGoToAuditorWithContext: (title: string, rawText: string) => void;
}

export const OpsView: React.FC<OpsViewProps> = ({
  architecture,
  controls,
  activeControlIds,
  onToggleControl,
  onApplyPresetControls,
  simulation,
  simLoading,
  ocTier,
  onGoToAuditorWithContext,
}) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>('n_model_weights');
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [highlightedPathRank, setHighlightedPathRank] = useState<number | null>(1);

  const selectedNode = selectedNodeId ? architecture.nodes.find((n) => n.id === selectedNodeId) ?? null : null;
  const selectedEdge = selectedEdgeId ? architecture.edges.find((e) => e.id === selectedEdgeId) ?? null : null;
  const selectedEffEdge = selectedEdgeId
    ? simulation?.effectiveEdges.find((e) => e.edgeId === selectedEdgeId) ?? null
    : null;

  const activeControlSet = new Set(activeControlIds);
  const totalCostM =
    controls.filter((c) => activeControlSet.has(c.id)).reduce((acc, c) => acc + c.annualizedCostUsd, 0) / 1e6;
  const totalOverhead = controls
    .filter((c) => activeControlSet.has(c.id))
    .reduce((acc, c) => acc + c.gpuOverheadPct, 0);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      {/* Left Rail: SL3 -> SL5 Defensive Control Matrix */}
      <aside className="xl:col-span-3 bg-white border border-[#E3E0D8] rounded flex flex-col max-h-[calc(100vh-132px)]">
        <div className="px-3.5 py-2.5 border-b border-[#E3E0D8] flex items-baseline justify-between">
          <h2 className="font-serif text-[15px] font-medium text-[#111110]">SL3 → SL5 Defense Stack</h2>
          <span className="font-mono text-[11px] text-[#166534] font-medium">
            {activeControlIds.length}/{controls.length}
          </span>
        </div>

        <div className="px-3.5 py-2 border-b border-[#E3E0D8] bg-[#FAF9F6] flex items-center justify-between text-[11px] font-mono text-[#57534E]">
          <span>
            Cost <strong className="text-[#111110]">${totalCostM.toFixed(2)}M/yr</strong>
          </span>
          <span>
            GPU tax <strong className="text-[#111110]">{totalOverhead.toFixed(1)}%</strong>
          </span>
        </div>

        <div className="px-3.5 py-2 border-b border-[#E3E0D8] flex gap-1.5 text-[11px]">
          <button
            type="button"
            onClick={() => onApplyPresetControls([])}
            className="flex-1 py-1 px-2 rounded border border-[#E3E0D8] bg-white hover:bg-[#F7F6F2] text-[#57534E] font-medium transition"
          >
            Unprotected
          </button>
          <button
            type="button"
            onClick={() => onApplyPresetControls(architecture.defaultControlIds)}
            className="flex-1 py-1 px-2 rounded border border-[#E3E0D8] bg-white hover:bg-[#F7F6F2] text-[#1E3A5F] font-medium transition"
          >
            Baseline
          </button>
          <button
            type="button"
            onClick={() => onApplyPresetControls(controls.map((c) => c.id))}
            className="flex-1 py-1 px-2 rounded border border-[#BBF7D0] bg-[#F0FDF4] hover:bg-[#DCFCE7] text-[#166534] font-medium transition"
          >
            Full SL5
          </button>
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-[#EDEAE2]">
          {controls.map((ctrl) => {
            const active = activeControlSet.has(ctrl.id);
            return (
              <button
                type="button"
                key={ctrl.id}
                onClick={() => onToggleControl(ctrl.id)}
                className={`w-full text-left px-3.5 py-2.5 transition flex items-start gap-2.5 ${
                  active ? 'bg-[#F0FDF4]/60 hover:bg-[#F0FDF4]' : 'hover:bg-[#FAF9F6]'
                }`}
              >
                <div
                  className={`mt-0.5 w-3.5 h-3.5 rounded-[2px] border flex items-center justify-center shrink-0 ${
                    active ? 'bg-[#166534] border-[#166534] text-white' : 'border-[#CCC7BC] bg-white'
                  }`}
                >
                  {active && <Check className="w-2.5 h-2.5 stroke-[3]" />}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className={`text-xs font-medium truncate ${active ? 'text-[#111110]' : 'text-[#44403C]'}`}>
                      {ctrl.shortName}
                    </span>
                    <span className="font-mono text-[10px] text-[#78716C] shrink-0">{ctrl.targetSecurityLevel}</span>
                  </div>
                  <div className="mt-0.5 flex items-center gap-2 text-[10.5px] font-mono text-[#78716C]">
                    <span>${(ctrl.annualizedCostUsd / 1e6).toFixed(2)}M</span>
                    <span>·</span>
                    <span>{ctrl.gpuOverheadPct}% GPU</span>
                    <span>·</span>
                    <span className="text-[#166534]">−Δ{ctrl.hardeningLogOddsDelta}</span>
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </aside>

      {/* Center Stage: Digital Twin Attack Graph + Top Stealth Paths */}
      <section className="xl:col-span-6 flex flex-col gap-4">
        <div className="h-[465px] relative">
          {simLoading && (
            <div className="absolute top-11 right-3 z-20 px-2.5 py-1 rounded bg-white border border-[#E3E0D8] text-[10.5px] font-mono text-[#1E3A5F] shadow-sm">
              Recomputing Bayesian graph…
            </div>
          )}
          <TopologyGraph
            architecture={architecture}
            effectiveEdges={simulation?.effectiveEdges ?? []}
            topPaths={simulation?.topPaths ?? []}
            highlightedPathRank={highlightedPathRank}
            selectedNodeId={selectedNodeId}
            selectedEdgeId={selectedEdgeId}
            onSelectNode={(nid) => {
              setSelectedNodeId(nid);
              setSelectedEdgeId(null);
            }}
            onSelectEdge={(eid) => {
              setSelectedEdgeId(eid);
              setSelectedNodeId(null);
            }}
          />
        </div>

        {/* Top Computed Stealth Attack Chains (Editorial Hairline Table) */}
        <div className="bg-white border border-[#E3E0D8] rounded">
          <div className="px-4 py-2.5 border-b border-[#E3E0D8] flex items-baseline justify-between">
            <h2 className="font-serif text-[15px] font-medium text-[#111110]">
              Highest-Likelihood {ocTier} Stealth Attack Chains{' '}
              <span className="font-sans text-xs text-[#78716C] font-normal">(Yen&apos;s −ln P solver)</span>
            </h2>
            <span className="font-mono text-[10.5px] text-[#78716C]">
              {simulation ? `${simulation.computeMs} ms` : ''}
            </span>
          </div>

          <div className="divide-y divide-[#EDEAE2] max-h-[240px] overflow-y-auto">
            {(simulation?.topPaths ?? []).slice(0, 5).map((p) => {
              const selected = highlightedPathRank === p.rank;
              const nodeLabels = p.nodeIds.map(
                (nid) => architecture.nodes.find((n) => n.id === nid)?.label.replace('CROWN JEWEL: ', '') ?? nid,
              );
              return (
                <div
                  key={p.rank}
                  className={`px-4 py-2.5 transition ${
                    selected ? 'bg-[#FEF2F2]/70 border-l-2 border-l-[#B91C1C]' : 'hover:bg-[#FAF9F6]'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => setHighlightedPathRank(p.rank)}
                    className="w-full text-left flex items-center justify-between gap-3 text-xs cursor-pointer"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`font-mono text-[11px] font-semibold shrink-0 ${
                          p.rank === 1 ? 'text-[#B91C1C]' : 'text-[#57534E]'
                        }`}
                      >
                        #{p.rank}
                      </span>
                      <span className="font-mono text-[11.5px] text-[#111110] truncate">
                        {nodeLabels.join(' → ')}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 font-mono text-[11.5px]">
                      <span className="text-[#B91C1C] font-semibold">
                        {(p.cumulativeStealthProb * 100).toFixed(2)}% stealth
                      </span>
                      <span className="text-[#78716C]">{p.expectedDwellHours}h</span>
                    </div>
                  </button>
                  <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-[#57534E]">
                    <span>{p.techniquesUsed.slice(0, 6).join(' · ')}</span>
                    <button
                      type="button"
                      onClick={() =>
                        onGoToAuditorWithContext(
                          `Attack Chain #${p.rank} Audit (${ocTier})`,
                          `${ocTier} attack path on ${architecture.name}: ${nodeLabels.join(' -> ')} using techniques ${p.techniquesUsed.join(', ')}. Expected dwell ${p.expectedDwellHours} hours. Audit topological reachability, citations, and exfiltration physics for ${architecture.defaultModelParamsB}B ${architecture.defaultPrecision} model weights.`,
                        )
                      }
                      className="text-[#1E3A5F] hover:underline font-medium flex items-center gap-0.5"
                    >
                      Verify chain <ArrowUpRight className="w-3 h-3" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Right Rail: Architectural Node / Edge Evidence Inspector + Chokepoints */}
      <aside className="xl:col-span-3 flex flex-col gap-4 max-h-[calc(100vh-132px)] overflow-y-auto">
        <div className="bg-white border border-[#E3E0D8] rounded p-4">
          <div className="pb-2.5 mb-3 border-b border-[#E3E0D8] flex items-baseline justify-between">
            <h2 className="font-serif text-[15px] font-medium text-[#111110]">
              {selectedEdge ? 'Edge Bayesian Audit' : 'Node Evidence Inspector'}
            </h2>
            <span className="font-mono text-[10px] text-[#78716C]">
              {selectedEdge ? selectedEdge.id : selectedNode?.securityLevelBaseline ?? ''}
            </span>
          </div>

          {selectedEdge && selectedEffEdge ? (
            <div className="space-y-3 text-xs">
              <div>
                <div className="font-semibold text-[#111110]">{selectedEdge.label}</div>
                <p className="text-[#57534E] text-[11.5px] mt-1 leading-relaxed">{selectedEdge.rationale}</p>
              </div>

              <div className="grid grid-cols-2 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden font-mono">
                <div className="p-2 bg-white">
                  <div className="text-[9.5px] text-[#78716C]">Prior ({ocTier})</div>
                  <div className="text-sm font-semibold text-[#111110]">
                    {(selectedEffEdge.priorSuccessProb * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="p-2 bg-white">
                  <div className="text-[9.5px] text-[#78716C]">Posterior</div>
                  <div className="text-sm font-semibold text-[#92400E]">
                    {(selectedEffEdge.posteriorSuccessProb * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="p-2 bg-white">
                  <div className="text-[9.5px] text-[#78716C]">Detection</div>
                  <div className="text-sm font-semibold text-[#166534]">
                    {(selectedEffEdge.posteriorDetectionProb * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="p-2 bg-white">
                  <div className="text-[9.5px] text-[#78716C]">Stealth</div>
                  <div className="text-sm font-semibold text-[#B91C1C]">
                    {(selectedEffEdge.stealthTraversalProb * 100).toFixed(1)}%
                  </div>
                </div>
              </div>

              <div className="text-[11px] font-mono text-[#57534E]">
                PERT dwell: [{selectedEdge.dwellHoursPert.join('h / ')}h] (E[t]={selectedEffEdge.expectedDwellHours}h)
              </div>

              <div className="pt-2 border-t border-[#EDEAE2]">
                <div className="text-[10.5px] text-[#78716C] mb-1">Verified citations</div>
                <div className="font-mono text-[11px] text-[#1E3A5F] leading-relaxed">
                  {selectedEdge.evidenceRefs.join(' · ')}
                </div>
              </div>

              {selectedEffEdge.activeCveBoosts.length > 0 && (
                <div className="p-2.5 rounded bg-[#FFFBEB] border border-[#FDE68A] text-[11px] font-mono text-[#92400E]">
                  Live CVE Bayesian LR boost: {selectedEffEdge.activeCveBoosts.join(', ')}
                </div>
              )}

              <div className="pt-2 border-t border-[#EDEAE2]">
                <div className="text-[10.5px] text-[#78716C] mb-1">Active mitigations</div>
                {selectedEffEdge.appliedControls.length > 0 ? (
                  <ul className="space-y-1 text-[11px] text-[#166534]">
                    {selectedEffEdge.appliedControls.map((cid) => (
                      <li key={cid} className="flex items-center gap-1.5">
                        <span className="w-1.5 h-1.5 rounded-full bg-[#166534]" />
                        {controls.find((c) => c.id === cid)?.shortName ?? cid}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="text-[11px] text-[#B91C1C] flex items-center gap-1.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#B91C1C]" />
                    Unmitigated transition — high {ocTier} leverage
                  </div>
                )}
              </div>
            </div>
          ) : selectedNode ? (
            <div className="space-y-3 text-xs">
              <div>
                <div className="font-mono text-[10.5px] text-[#78716C]">{selectedNode.layer}</div>
                <div className="font-semibold text-[#111110] text-[13px] mt-0.5">{selectedNode.label}</div>
                <p className="text-[#57534E] text-[11.5px] mt-1 leading-relaxed">{selectedNode.description}</p>
              </div>

              <div className="grid grid-cols-2 gap-px bg-[#E3E0D8] border border-[#E3E0D8] rounded overflow-hidden font-mono text-[11px]">
                <div className="p-2 bg-white">
                  <div className="text-[9.5px] text-[#78716C]">Privilege</div>
                  <div className="text-[#111110] mt-0.5">{selectedNode.privilegeLevel}</div>
                </div>
                <div className="p-2 bg-white">
                  <div className="text-[9.5px] text-[#78716C]">Egress Cap</div>
                  <div className="text-[#111110] mt-0.5">
                    {(selectedNode.egressBandwidthMbps / 1000).toFixed(1)} Gbps
                  </div>
                </div>
              </div>

              <div className="pt-2 border-t border-[#EDEAE2]">
                <div className="text-[10.5px] text-[#78716C] mb-1.5">
                  Mapped live CVEs ({selectedNode.mappedCveIds.length})
                </div>
                {selectedNode.mappedCveIds.length > 0 ? (
                  <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px]">
                    {selectedNode.mappedCveIds.map((cve) => (
                      <a
                        key={cve}
                        href={`https://nvd.nist.gov/vuln/detail/${cve}`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-[#B91C1C] hover:underline"
                      >
                        {cve} ↗
                      </a>
                    ))}
                  </div>
                ) : (
                  <div className="text-[11px] font-mono text-[#78716C]">No active software CVEs mapped</div>
                )}
              </div>
            </div>
          ) : null}
        </div>

        {/* Min-Cut Chokepoints */}
        <div className="bg-white border border-[#E3E0D8] rounded p-4">
          <h3 className="font-serif text-[15px] font-medium text-[#111110] pb-2 mb-3 border-b border-[#E3E0D8]">
            Highest-Leverage Chokepoints
          </h3>
          <div className="space-y-2.5">
            {(simulation?.chokepoints ?? []).slice(0, 5).map((cp) => (
              <button
                type="button"
                key={cp.edgeId}
                onClick={() => {
                  setSelectedEdgeId(cp.edgeId);
                  setSelectedNodeId(null);
                }}
                className="w-full text-left group"
              >
                <div className="flex items-center justify-between text-[11.5px]">
                  <span className="text-[#44403C] group-hover:text-[#1E3A5F] truncate pr-2">{cp.label}</span>
                  <span className="font-mono text-[#166534] font-medium shrink-0">
                    −{(cp.marginalRiskReduction * 100).toFixed(1)}pp
                  </span>
                </div>
                <div className="mt-1 h-1 bg-[#F2F0EA] rounded-sm overflow-hidden">
                  <div
                    className="h-full bg-[#1E3A5F]"
                    style={{ width: `${Math.min(100, cp.marginalRiskReduction * 280)}%` }}
                  />
                </div>
              </button>
            ))}
          </div>
        </div>
      </aside>
    </div>
  );
};
