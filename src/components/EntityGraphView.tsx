import React, {useMemo, useState} from 'react';
import {Bookmark, Check, Crosshair, RotateCcw, ZoomIn, ZoomOut} from 'lucide-react';
import type {
  CustomGraphLink,
  InvestigationEntity,
  InvestigationResult,
  PinnedObservable,
  TargetType,
} from '../types/osint';

interface EntityGraphViewProps {
  result: InvestigationResult | null;
  customLinks: CustomGraphLink[];
  onAddCustomLink: (link: Omit<CustomGraphLink, 'id'>) => void;
  onPivot: (target: string, type?: TargetType) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
}

interface PositionedNode extends InvestigationEntity {
  x: number;
  y: number;
  ring: number;
  color: string;
}

const TYPE_COLORS: Record<InvestigationEntity['type'], string> = {
  target: '#2563EB',
  ip: '#0EA5E9',
  domain: '#16A34A',
  subdomain: '#0D9488',
  mx: '#D97706',
  ns: '#6366F1',
  registrar: '#64748B',
  asn: '#4F46E5',
  social: '#16A34A',
  cert: '#0D9488',
  tech: '#64748B',
  email: '#2563EB',
};

export const EntityGraphView: React.FC<EntityGraphViewProps> = ({
  result,
  customLinks,
  onPivot,
  onPinObservable,
  pinnedValues,
}) => {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({x: 0, y: 0});
  const [dragging, setDragging] = useState<{x: number; y: number} | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const {nodes, edges} = useMemo(() => {
    const rawEntities: InvestigationEntity[] = result?.entities ?? [];
    const nodeMap = new Map<string, InvestigationEntity>();
    rawEntities.forEach((e) => nodeMap.set(e.label, e));

    if (result?.target && !nodeMap.has(result.target)) {
      nodeMap.set(result.target, {
        id: `target:${result.target}`,
        label: result.target,
        type: 'target',
        relation: 'Main Target',
        pivotable: false,
      });
    }

    for (const link of customLinks) {
      if (!nodeMap.has(link.sourceLabel)) {
        nodeMap.set(link.sourceLabel, {
          id: `custom:${link.sourceLabel}`,
          label: link.sourceLabel,
          type: 'domain',
          relation: 'Custom Note',
          pivotable: true,
        });
      }
      if (!nodeMap.has(link.targetLabel)) {
        nodeMap.set(link.targetLabel, {
          id: `custom:${link.targetLabel}`,
          label: link.targetLabel,
          type: 'social',
          relation: link.relation,
          pivotable: true,
        });
      }
    }

    const all = Array.from(nodeMap.values());
    const center = all.find((n) => n.type === 'target') ?? all[0];
    const outer = all.filter((n) => n.id !== center?.id);

    const cx = 480;
    const cy = 280;
    const positioned: PositionedNode[] = [];

    if (center) {
      positioned.push({
        ...center,
        x: cx,
        y: cy,
        ring: 0,
        color: TYPE_COLORS[center.type],
      });
    }

    const innerCount = Math.min(outer.length, 10);
    const outerCount = Math.max(0, outer.length - innerCount);

    outer.forEach((entity, idx) => {
      const isInner = idx < innerCount;
      const ringRadius = isInner ? 155 : 245;
      const countInRing = isInner ? innerCount : outerCount;
      const indexInRing = isInner ? idx : idx - innerCount;
      const angleOffset = isInner ? -Math.PI / 2 : -Math.PI / 2 + 0.28;
      const angle = angleOffset + (indexInRing / Math.max(1, countInRing)) * Math.PI * 2;
      positioned.push({
        ...entity,
        x: cx + Math.cos(angle) * ringRadius,
        y: cy + Math.sin(angle) * ringRadius,
        ring: isInner ? 1 : 2,
        color: TYPE_COLORS[entity.type],
      });
    });

    const edgeList: Array<{from: PositionedNode; to: PositionedNode; label: string}> = [];
    const byLabel = new Map(positioned.map((n) => [n.label, n]));
    const centerNode = center ? byLabel.get(center.label) : undefined;

    if (centerNode) {
      for (const n of positioned) {
        if (n.id !== centerNode.id && !n.id.startsWith('custom:')) {
          edgeList.push({from: centerNode, to: n, label: n.relation});
        }
      }
    }

    for (const link of customLinks) {
      const from = byLabel.get(link.sourceLabel);
      const to = byLabel.get(link.targetLabel);
      if (from && to) {
        edgeList.push({from, to, label: link.relation});
      }
    }

    return {nodes: positioned, edges: edgeList};
  }, [result, customLinks]);

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedId) ?? nodes[0] ?? null,
    [nodes, selectedId]
  );

  if (!result) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-10 text-center">
        <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Nothing mapped yet
        </h3>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Search for any website, username, email, or IP first to see how everything connects in a picture.
        </p>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
      {/* Visual Map Canvas */}
      <div className="lg:col-span-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Connection Map for {result.target}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Click any dot to see what it is, or drag to move around
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.15).toFixed(2))))}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Zoom in"
            >
              <ZoomIn className="w-4 h-4" />
            </button>
            <button
              onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.15).toFixed(2))))}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Zoom out"
            >
              <ZoomOut className="w-4 h-4" />
            </button>
            <button
              onClick={() => {
                setZoom(1);
                setPan({x: 0, y: 0});
              }}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Reset map"
            >
              <RotateCcw className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div
          className="relative h-[500px] bg-slate-50 dark:bg-slate-950/60 select-none overflow-hidden cursor-grab active:cursor-grabbing"
          onMouseDown={(e) => setDragging({x: e.clientX - pan.x, y: e.clientY - pan.y})}
          onMouseMove={(e) => {
            if (!dragging) return;
            setPan({x: e.clientX - dragging.x, y: e.clientY - dragging.y});
          }}
          onMouseUp={() => setDragging(null)}
          onMouseLeave={() => setDragging(null)}
        >
          <svg
            viewBox="0 0 960 560"
            className="w-full h-full"
            style={{
              transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
              transformOrigin: 'center center',
            }}
          >
            {edges.map((edge, idx) => {
              const isHighlighted =
                selectedNode &&
                (edge.from.id === selectedNode.id || edge.to.id === selectedNode.id);
              return (
                <line
                  key={`${edge.from.id}-${edge.to.id}-${idx}`}
                  x1={edge.from.x}
                  y1={edge.from.y}
                  x2={edge.to.x}
                  y2={edge.to.y}
                  stroke={isHighlighted ? '#3B82F6' : '#64748B'}
                  strokeOpacity={isHighlighted ? 0.85 : 0.3}
                  strokeWidth={isHighlighted ? 2 : 1.25}
                />
              );
            })}

            {nodes.map((node) => {
              const isSelected = selectedNode?.id === node.id;
              const radius = node.type === 'target' ? 22 : node.ring === 1 ? 14 : 11;
              const shortLabel =
                node.label.length > 24 ? `${node.label.slice(0, 22)}…` : node.label;
              return (
                <g
                  key={node.id}
                  className="cursor-pointer"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedId(node.id);
                  }}
                >
                  {isSelected && (
                    <circle
                      cx={node.x}
                      cy={node.y}
                      r={radius + 6}
                      fill="none"
                      stroke={node.color}
                      strokeWidth={2}
                      strokeOpacity={0.7}
                    />
                  )}
                  <circle
                    cx={node.x}
                    cy={node.y}
                    r={radius}
                    fill={node.color}
                    stroke="#0F172A"
                    strokeWidth={1.5}
                  />
                  <text
                    x={node.x}
                    y={node.y + radius + 14}
                    textAnchor="middle"
                    className="fill-slate-800 dark:fill-slate-200 text-[10px] font-mono font-medium"
                  >
                    {shortLabel}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </div>

      {/* Simple Selected Item Panel */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 h-fit space-y-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
          Selected Item
        </h3>
        {selectedNode ? (
          <div className="space-y-3 text-sm">
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Name</div>
              <div className="mt-0.5 font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 break-all">
                {selectedNode.label}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">How it connects</div>
              <div className="mt-0.5 text-xs text-slate-800 dark:text-slate-200">
                {selectedNode.relation}
              </div>
            </div>
            <div className="pt-2 flex flex-col gap-2">
              {selectedNode.pivotable && (
                <button
                  onClick={() => onPivot(selectedNode.label, selectedNode.pivotType)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700"
                >
                  <Crosshair className="w-3.5 h-3.5" />
                  <span>Inspect This Next</span>
                </button>
              )}
              <button
                onClick={() =>
                  onPinObservable({
                    value: selectedNode.label,
                    type: selectedNode.pivotType ?? 'entity',
                    relation: selectedNode.relation,
                    sourceTarget: result.target,
                  })
                }
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                {pinnedValues.has(selectedNode.label) ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                    <span>Saved in Notes</span>
                  </>
                ) : (
                  <>
                    <Bookmark className="w-3.5 h-3.5" />
                    <span>Save to Notes</span>
                  </>
                )}
              </button>
            </div>
          </div>
        ) : (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Click any dot on the map to inspect it.
          </p>
        )}
      </div>
    </div>
  );
};
