import React from 'react';
import type {
  AttackPathResult,
  DatacenterArchitecture,
  DatacenterLayer,
  EffectiveEdgeMetric,
  TopologyNode,
} from '../../shared/types';

interface TopologyGraphProps {
  architecture: DatacenterArchitecture;
  effectiveEdges: EffectiveEdgeMetric[];
  topPaths: AttackPathResult[];
  highlightedPathRank: number | null;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
}

const LAYER_META: Record<DatacenterLayer, { short: string; bar: string }> = {
  L0_PHYSICAL: { short: 'L0 Physical', bar: '#92400E' },
  L1_SILICON_FABRIC: { short: 'L1 Silicon', bar: '#1E3A5F' },
  L2_ORCHESTRATION: { short: 'L2 Orchestration', bar: '#475569' },
  L3_ML_WEIGHTS: { short: 'L3 Weights', bar: '#B91C1C' },
  L4_SUPPLY_HUMAN: { short: 'L4 Supply', bar: '#3F6212' },
};

export const TopologyGraph: React.FC<TopologyGraphProps> = ({
  architecture,
  effectiveEdges,
  topPaths,
  highlightedPathRank,
  selectedNodeId,
  selectedEdgeId,
  onSelectNode,
  onSelectEdge,
}) => {
  const nodeMap = new Map<string, TopologyNode>(architecture.nodes.map((n) => [n.id, n]));
  const effMap = new Map<string, EffectiveEdgeMetric>(effectiveEdges.map((e) => [e.edgeId, e]));

  const activePath =
    highlightedPathRank !== null
      ? topPaths.find((p) => p.rank === highlightedPathRank) ?? topPaths[0]
      : topPaths[0];
  const activePathEdgeSet = new Set(activePath?.edgeIds ?? []);
  const activePathNodeSet = new Set(activePath?.nodeIds ?? []);

  return (
    <div className="w-full h-full bg-white border border-[#E3E0D8] rounded overflow-hidden select-none flex flex-col">
      {/* Archival Legend Strip */}
      <div className="px-3.5 py-2 bg-[#FAF9F6] border-b border-[#E3E0D8] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#57534E] shrink-0">
        <div className="flex flex-wrap items-center gap-4">
          <span className="flex items-center gap-1.5 font-medium text-[#B91C1C]">
            <span className="w-3 h-[2px] bg-[#B91C1C] inline-block" /> Critical Path #{activePath?.rank ?? 1}
          </span>
          <span className="flex items-center gap-1.5 font-medium text-[#166534]">
            <span className="w-3 h-[2px] bg-[#166534] inline-block" /> SL5 Hardened
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-[#1E3A5F] inline-block" /> Entry Surface
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-[#B91C1C] rotate-45 inline-block" /> Crown Jewel
          </span>
        </div>
        <span className="font-mono text-[10.5px] text-[#78716C]">
          {architecture.nodes.length} nodes · {architecture.edges.length} directed edges
        </span>
      </div>

      {/* Archival Dot-Grid SVG Canvas */}
      <div className="flex-1 min-h-0 monograph-grid relative">
        <svg viewBox="0 0 1010 585" className="w-full h-full" preserveAspectRatio="xMidYMid meet">
          <defs>
            <marker id="arrow-muted" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#A8A29E" />
            </marker>
            <marker id="arrow-crit" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#B91C1C" />
            </marker>
            <marker id="arrow-hard" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#166534" />
            </marker>
            <marker id="arrow-sel" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto">
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#1E3A5F" />
            </marker>
          </defs>

          {/* Architectural Stratum Columns */}
          <line x1="205" y1="20" x2="205" y2="552" stroke="#E3E0D8" strokeDasharray="2 4" strokeWidth="1" />
          <line x1="600" y1="20" x2="600" y2="552" stroke="#E3E0D8" strokeDasharray="2 4" strokeWidth="1" />
          <line x1="802" y1="20" x2="802" y2="552" stroke="#E3E0D8" strokeDasharray="2 4" strokeWidth="1" />
          <text x="102" y="570" textAnchor="middle" fill="#78716C" fontSize="9.5" fontFamily="JetBrains Mono">
            INGRESS · SUPPLY · HUMAN
          </text>
          <text x="402" y="570" textAnchor="middle" fill="#78716C" fontSize="9.5" fontFamily="JetBrains Mono">
            ORCHESTRATION · CONTROL · OOB
          </text>
          <text x="701" y="570" textAnchor="middle" fill="#78716C" fontSize="9.5" fontFamily="JetBrains Mono">
            SILICON · HBM · FABRIC
          </text>
          <text x="904" y="570" textAnchor="middle" fill="#B91C1C" fontSize="9.5" fontFamily="JetBrains Mono" fontWeight="600">
            CROWN JEWEL VAULT
          </text>

          {/* Directed Edges */}
          {architecture.edges.map((edge) => {
            const src = nodeMap.get(edge.source);
            const dst = nodeMap.get(edge.target);
            if (!src || !dst) return null;
            const eff = effMap.get(edge.id);
            const isOnActivePath = activePathEdgeSet.has(edge.id);
            const isSelected = selectedEdgeId === edge.id;
            const isHardened = (eff?.appliedControls.length ?? 0) > 0;

            const dx = dst.x - src.x;
            const dy = dst.y - src.y;
            const dist = Math.hypot(dx, dy) || 1;
            const padSrc = 58;
            const padDst = 64;
            const sx = src.x + (dx / dist) * padSrc;
            const sy = src.y + (dy / dist) * (padSrc * 0.45);
            const tx = dst.x - (dx / dist) * padDst;
            const ty = dst.y - (dy / dist) * (padDst * 0.45);

            const curveBias = ((edge.id.charCodeAt(edge.id.length - 1) % 3) - 1) * 18;
            const mx = (sx + tx) / 2 - (dy / dist) * curveBias;
            const my = (sy + ty) / 2 + (dx / dist) * curveBias;
            const pathD = `M ${sx} ${sy} Q ${mx} ${my} ${tx} ${ty}`;

            const strokeColor = isSelected
              ? '#1E3A5F'
              : isOnActivePath
                ? '#B91C1C'
                : isHardened
                  ? '#166534'
                  : '#B5AFA6';
            const markerId = isSelected
              ? 'url(#arrow-sel)'
              : isOnActivePath
                ? 'url(#arrow-crit)'
                : isHardened
                  ? 'url(#arrow-hard)'
                  : 'url(#arrow-muted)';

            const stealthPct = eff ? `${Math.round(eff.stealthTraversalProb * 100)}%` : '--';

            return (
              // biome-ignore lint/a11y/useSemanticElements: SVG attack edge group cannot use HTML button
              <g
                key={edge.id}
                role="button"
                tabIndex={0}
                aria-label={`Inspect attack edge ${edge.label} (${stealthPct})`}
                onClick={() => onSelectEdge(edge.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectEdge(edge.id);
                  }
                }}
                className="cursor-pointer"
              >
                <path d={pathD} fill="none" stroke="transparent" strokeWidth={14} />
                <path
                  d={pathD}
                  fill="none"
                  stroke={strokeColor}
                  strokeWidth={isSelected ? 2.5 : isOnActivePath ? 2.2 : isHardened ? 1.4 : 1.2}
                  strokeOpacity={isSelected || isOnActivePath ? 1 : 0.72}
                  markerEnd={markerId}
                />
                {isOnActivePath && (
                  <path
                    d={pathD}
                    fill="none"
                    stroke="#FFFFFF"
                    strokeWidth={1.1}
                    strokeDasharray="4 6"
                    className="animate-dash-flow pointer-events-none"
                  />
                )}
                <g transform={`translate(${(sx + 2 * mx + tx) / 4}, ${(sy + 2 * my + ty) / 4})`}>
                  <rect
                    x={-18}
                    y={-8.5}
                    width={36}
                    height={16}
                    rx={2.5}
                    fill={isOnActivePath ? '#FEF2F2' : '#FFFFFF'}
                    stroke={isSelected ? '#1E3A5F' : isOnActivePath ? '#B91C1C' : isHardened ? '#86EFAC' : '#D6D3CB'}
                    strokeWidth={0.9}
                  />
                  <text
                    x={0}
                    y={2.5}
                    textAnchor="middle"
                    fontSize="9"
                    fontFamily="JetBrains Mono"
                    fontWeight={isOnActivePath || isSelected ? '600' : '500'}
                    fill={isSelected ? '#1E3A5F' : isOnActivePath ? '#B91C1C' : isHardened ? '#166534' : '#57534E'}
                  >
                    {stealthPct}
                  </text>
                </g>
              </g>
            );
          })}

          {/* Architectural Nodes */}
          {architecture.nodes.map((node) => {
            const isSelected = selectedNodeId === node.id;
            const isOnPath = activePathNodeSet.has(node.id);
            const layerInfo = LAYER_META[node.layer];
            const w = 158;
            const h = 56;
            const cleanTitle = node.label.replace('CROWN JEWEL: ', '');

            const borderStroke = isSelected
              ? '#1E3A5F'
              : node.isCrownJewel
                ? '#B91C1C'
                : isOnPath
                  ? '#DC2626'
                  : '#D6D3CB';

            return (
              // biome-ignore lint/a11y/useSemanticElements: SVG topology node group cannot use HTML button
              <g
                key={node.id}
                role="button"
                tabIndex={0}
                aria-label={`Inspect datacenter node ${cleanTitle}`}
                transform={`translate(${node.x - w / 2}, ${node.y - h / 2})`}
                onClick={() => onSelectNode(node.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectNode(node.id);
                  }
                }}
                className="cursor-pointer"
              >
                {isSelected && (
                  <rect
                    x={-3}
                    y={-3}
                    width={w + 6}
                    height={h + 6}
                    rx={4.5}
                    fill="none"
                    stroke="#1E3A5F"
                    strokeWidth={1.2}
                    strokeOpacity={0.5}
                  />
                )}
                <rect
                  x={0}
                  y={0}
                  width={w}
                  height={h}
                  rx={3}
                  fill={node.isCrownJewel ? '#FEF2F2' : '#FFFFFF'}
                  stroke={borderStroke}
                  strokeWidth={isSelected || node.isCrownJewel ? 1.5 : 1}
                />
                {/* 3px Architectural Stratum Bar */}
                <rect x={0} y={0} width={3.5} height={h} rx={1} fill={layerInfo.bar} />

                <text x={10} y={14} fontSize="8.5" fontFamily="JetBrains Mono" fontWeight="500" fill="#78716C">
                  {layerInfo.short}
                </text>

                {node.isEntryPoint && (
                  <text x={w - 8} y={14} textAnchor="end" fontSize="8" fontFamily="JetBrains Mono" fontWeight="600" fill="#1E3A5F">
                    ENTRY
                  </text>
                )}

                {node.isCrownJewel && (
                  <text x={w - 8} y={14} textAnchor="end" fontSize="8" fontFamily="JetBrains Mono" fontWeight="600" fill="#B91C1C">
                    CROWN JEWEL
                  </text>
                )}

                {!node.isEntryPoint && !node.isCrownJewel && node.mappedCveIds.length > 0 && (
                  <text x={w - 8} y={14} textAnchor="end" fontSize="8" fontFamily="JetBrains Mono" fill="#92400E">
                    {node.mappedCveIds.length} CVE{node.mappedCveIds.length > 1 ? 's' : ''}
                  </text>
                )}

                <text x={10} y={32} fontSize="10.5" fontWeight="600" fill="#111110">
                  {cleanTitle.length > 23 ? `${cleanTitle.slice(0, 22)}…` : cleanTitle}
                </text>

                <text x={10} y={46} fontSize="8.5" fontFamily="JetBrains Mono" fill="#78716C">
                  {node.securityLevelBaseline} · {node.privilegeLevel.replace('_', ' ')}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Single-Line Archival Footer */}
      <div className="px-3.5 py-1.5 bg-[#FAF9F6] border-t border-[#E3E0D8] flex items-center justify-between gap-3 text-[10.5px] text-[#78716C] shrink-0">
        <span className="truncate">Select any node or edge to audit Bayesian priors, CISA KEV boosts, and MITRE citations</span>
        <span className="font-mono text-[10px] text-[#1E3A5F] shrink-0 hidden md:inline">
          {architecture.gpuModel.split('(')[0].trim()}
        </span>
      </div>
    </div>
  );
};
