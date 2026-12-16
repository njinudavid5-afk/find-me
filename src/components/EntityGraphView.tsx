import React, {useEffect, useMemo, useState} from 'react';
import {
  ArrowUpRight,
  Bookmark,
  Check,
  Crosshair,
  Link2,
  Plus,
  RotateCcw,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  CustomGraphLink,
  ExtractedFileTarget,
  InvestigationEntity,
  InvestigationResult,
  MyIpTelemetry,
  NexusEdgeEvidence,
  PinnedObservable,
  SourceReliabilityTier,
  TargetType,
} from '../types/osint';

interface EntityGraphViewProps {
  result: InvestigationResult | null;
  resultsHistory?: InvestigationResult[];
  uploadedFiles?: Array<{fileName: string; targets: ExtractedFileTarget[]}>;
  myIpTelemetry?: MyIpTelemetry | null;
  customLinks: CustomGraphLink[];
  onAddCustomLink: (link: Omit<CustomGraphLink, 'id'>) => void;
  onPivot: (target: string, type?: TargetType) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
  embedded?: boolean;
}

interface PositionedNode extends InvestigationEntity {
  x: number;
  y: number;
  ring: number;
  color: string;
}

interface PositionedEdge {
  id: string;
  from: PositionedNode;
  to: PositionedNode;
  label: string;
  evidenceSource: string;
  evidenceSnippet?: string;
  evidenceUrl?: string;
  reliabilityTier: SourceReliabilityTier;
  confidence: 'high' | 'medium' | 'low';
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
  phone: '#8B5CF6',
  financial: '#10B981',
  mac: '#F59E0B',
  threat_ioc: '#DC2626',
};

export const EntityGraphView: React.FC<EntityGraphViewProps> = ({
  result,
  resultsHistory = [],
  uploadedFiles = [],
  myIpTelemetry,
  customLinks,
  onAddCustomLink,
  onPivot,
  onPinObservable,
  pinnedValues,
  embedded = false,
}) => {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({x: 0, y: 0});
  const [dragging, setDragging] = useState<{x: number; y: number} | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [fullSessionMode, setFullSessionMode] = useState(false);

  const [newFrom, setNewFrom] = useState('');
  const [newTo, setNewTo] = useState('');
  const [newRelation, setNewRelation] = useState('');
  const [newSource, setNewSource] = useState('');
  const [newUrl, setNewUrl] = useState('');
  const [showAddLink, setShowAddLink] = useState(false);

  useEffect(() => {
    setSelectedId(null);
    setSelectedEdgeId(null);
    setPan({x: 0, y: 0});
    setZoom(1);
  }, [result?.target, result?.timestamp]);

  const {nodes, edges} = useMemo(() => {
    const rawEntities: InvestigationEntity[] = result?.entities ?? [];
    const nodeMap = new Map<string, InvestigationEntity>();
    const seenLabels = new Set<string>();

    const addUniqueNode = (ent: InvestigationEntity) => {
      if (!ent.id || nodeMap.has(ent.id)) return;
      nodeMap.set(ent.id, ent);
      seenLabels.add(ent.label);
    };

    rawEntities.forEach((e) => addUniqueNode(e));

    if (result?.target && !seenLabels.has(result.target)) {
      addUniqueNode({
        id: `target:${result.target}`,
        label: result.target,
        type: 'target',
        relation: 'Main Target',
        pivotable: false,
      });
    }

    // Include linked corporate assets / holdings from Oracle directly in the target graph
    for (const asset of result?.oracle?.businessAssets ?? []) {
      const assetId = `asset:${asset.id || asset.name}`;
      if (!seenLabels.has(asset.name)) {
        addUniqueNode({
          id: assetId,
          label: asset.name,
          type: asset.assetType === 'domain_asset' ? 'domain' : 'financial',
          relation: asset.roleOrRelation,
          pivotable: asset.assetType === 'domain_asset',
          pivotType: asset.assetType === 'domain_asset' ? 'domain' : undefined,
          metadata: asset.identifier || asset.jurisdiction,
          evidenceSource: asset.source,
          evidenceUrl: asset.evidenceUrl,
          reliabilityTier: asset.reliabilityTier,
        });
      }
    }

    const extraEdges: Array<{
      fromId: string;
      toId: string;
      label: string;
      evidenceSource: string;
      evidenceSnippet?: string;
      reliabilityTier: SourceReliabilityTier;
      confidence: 'high' | 'medium' | 'low';
    }> = [];

    const allowFullSession = !embedded && fullSessionMode;
    if (allowFullSession) {
      for (const hist of resultsHistory) {
        if (
          result &&
          hist.target.toLowerCase() === result.target.toLowerCase() &&
          hist.detectedType === result.detectedType
        ) {
          continue;
        }
        const histNodeType: InvestigationEntity['type'] =
          hist.detectedType === 'ip'
            ? 'ip'
            : hist.detectedType === 'email'
              ? 'email'
              : hist.detectedType === 'phone'
                ? 'phone'
                : hist.detectedType === 'mpesa'
                  ? 'financial'
                  : hist.detectedType === 'mac'
                    ? 'mac'
                    : hist.detectedType === 'username'
                      ? 'social'
                      : 'domain';
        const histRootId = `hist:${hist.detectedType}:${hist.target}`;
        if (!seenLabels.has(hist.target)) {
          addUniqueNode({
            id: histRootId,
            label: hist.target,
            type: histNodeType,
            relation: `Investigated ${hist.detectedType.toUpperCase()}`,
            pivotable: true,
            pivotType: hist.detectedType,
            evidenceSource: 'Session Investigation History',
            reliabilityTier: 'B2',
          });
        }
        for (const ent of hist.entities.slice(0, 6)) {
          if (ent.type === 'target') continue;
          const namespacedId = `histent:${hist.detectedType}:${hist.target}:${ent.id}`;
          if (!seenLabels.has(ent.label)) {
            addUniqueNode({
              ...ent,
              id: namespacedId,
            });
          }
          const resolvedTo = Array.from(nodeMap.values()).find((n) => n.label === ent.label);
          if (resolvedTo) {
            extraEdges.push({
              fromId: histRootId,
              toId: resolvedTo.id,
              label: ent.relation,
              evidenceSource: ent.evidenceSource ?? `${hist.detectedType.toUpperCase()} Investigation`,
              evidenceSnippet: ent.metadata,
              reliabilityTier: ent.reliabilityTier ?? 'B2',
              confidence: 'medium',
            });
          }
        }
      }

      for (const f of uploadedFiles.slice(0, 6)) {
        const fileNodeId = `file:${f.fileName}`;
        if (!seenLabels.has(f.fileName)) {
          addUniqueNode({
            id: fileNodeId,
            label: f.fileName,
            type: 'cert',
            relation: 'Uploaded Evidence',
            pivotable: false,
            evidenceSource: 'Local Device Evidence Upload',
            reliabilityTier: 'A1',
          });
        }
        for (const t of f.targets.slice(0, 5)) {
          const tType: InvestigationEntity['type'] =
            t.type === 'ip'
              ? 'ip'
              : t.type === 'email'
                ? 'email'
                : t.type === 'phone'
                  ? 'phone'
                  : t.type === 'mac'
                    ? 'mac'
                    : t.type === 'username'
                      ? 'social'
                      : 'domain';
          const clueId = `clue:${t.type}:${t.value}`;
          if (!seenLabels.has(t.value)) {
            addUniqueNode({
              id: clueId,
              label: t.value,
              type: tType,
              relation: `Extracted (${f.fileName})`,
              pivotable: true,
              pivotType: t.type,
              evidenceSource: f.fileName,
              reliabilityTier: t.confidence === 'high' ? 'A1' : 'B2',
            });
          }
          const resolvedTo = Array.from(nodeMap.values()).find((n) => n.label === t.value);
          if (resolvedTo) {
            extraEdges.push({
              fromId: fileNodeId,
              toId: resolvedTo.id,
              label: t.reason,
              evidenceSource: `Uploaded File (${f.fileName})`,
              evidenceSnippet: t.reason,
              reliabilityTier: t.confidence === 'high' ? 'A1' : 'B2',
              confidence: t.confidence,
            });
          }
        }
      }

      if (myIpTelemetry && !seenLabels.has(myIpTelemetry.ip)) {
        addUniqueNode({
          id: `myip:${myIpTelemetry.ip}`,
          label: myIpTelemetry.ip,
          type: 'ip',
          relation: "Analyst What's My IP",
          pivotable: true,
          pivotType: 'ip',
          metadata: [myIpTelemetry.geoIp?.city, myIpTelemetry.geoIp?.country].filter(Boolean).join(', '),
          evidenceSource: myIpTelemetry.observationSource,
          reliabilityTier: 'A1',
        });
      }
    }

    for (const link of customLinks) {
      if (!seenLabels.has(link.sourceLabel)) {
        addUniqueNode({
          id: `custom:${link.sourceLabel}`,
          label: link.sourceLabel,
          type: 'domain',
          relation: 'Analyst Entity',
          pivotable: true,
          evidenceSource: link.evidenceSource ?? 'Analyst Assertion',
          evidenceUrl: link.evidenceUrl,
          reliabilityTier: link.reliabilityTier ?? 'C3',
        });
      }
      if (!seenLabels.has(link.targetLabel)) {
        addUniqueNode({
          id: `custom:${link.targetLabel}`,
          label: link.targetLabel,
          type: 'social',
          relation: link.relation,
          pivotable: true,
          evidenceSource: link.evidenceSource ?? 'Analyst Assertion',
          evidenceUrl: link.evidenceUrl,
          reliabilityTier: link.reliabilityTier ?? 'C3',
        });
      }
    }

    const all = Array.from(nodeMap.values()).slice(0, 34);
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

    const nexusLookup = new Map<string, NexusEdgeEvidence>();
    for (const ne of result?.nexusEdges ?? []) {
      nexusLookup.set(`${ne.source}=>${ne.target}`, ne);
    }

    const edgeList: PositionedEdge[] = [];
    const byId = new Map(positioned.map((n) => [n.id, n]));
    const byLabel = new Map(positioned.map((n) => [n.label, n]));
    const centerNode = center ? byId.get(center.id) : undefined;

    if (centerNode) {
      let edgeIdx = 0;
      for (const n of positioned) {
        if (
          n.id !== centerNode.id &&
          !n.id.startsWith('custom:') &&
          !n.id.startsWith('hist:') &&
          !n.id.startsWith('histent:') &&
          !n.id.startsWith('clue:') &&
          !n.id.startsWith('file:')
        ) {
          const ev = nexusLookup.get(`${centerNode.label}=>${n.label}`);
          const confLabel: 'high' | 'medium' | 'low' = ev
            ? ev.confidence >= 0.8
              ? 'high'
              : ev.confidence >= 0.5
                ? 'medium'
                : 'low'
            : 'medium';
          edgeList.push({
            id: `edge-${centerNode.id}-${n.id}-${edgeIdx++}`,
            from: centerNode,
            to: n,
            label: ev?.relation ?? n.relation,
            evidenceSource: ev?.evidenceSource ?? n.evidenceSource ?? `${n.type.toUpperCase()} Lookup`,
            evidenceSnippet: ev?.evidenceSnippet ?? n.metadata,
            evidenceUrl: ev?.evidenceUrl ?? n.evidenceUrl,
            reliabilityTier: ev?.reliabilityTier ?? n.reliabilityTier ?? 'B2',
            confidence: confLabel,
          });
        }
      }
    }

    for (const [idx, ex] of extraEdges.entries()) {
      const from = byId.get(ex.fromId);
      const to = byId.get(ex.toId);
      if (from && to && from.id !== to.id) {
        edgeList.push({
          id: `extra-${idx}-${from.id}-${to.id}`,
          from,
          to,
          label: ex.label,
          evidenceSource: ex.evidenceSource,
          evidenceSnippet: ex.evidenceSnippet,
          reliabilityTier: ex.reliabilityTier,
          confidence: ex.confidence,
        });
      }
    }

    for (const link of customLinks) {
      const from = byLabel.get(link.sourceLabel);
      const to = byLabel.get(link.targetLabel);
      if (from && to) {
        edgeList.push({
          id: `custom-edge-${link.id}`,
          from,
          to,
          label: link.relation,
          evidenceSource: link.evidenceSource ?? 'Analyst Assertion',
          evidenceUrl: link.evidenceUrl,
          reliabilityTier: link.reliabilityTier ?? 'C3',
          confidence: link.evidenceSource ? 'high' : 'medium',
        });
      }
    }

    return {nodes: positioned, edges: edgeList};
  }, [result, resultsHistory, uploadedFiles, myIpTelemetry, fullSessionMode, customLinks, embedded]);

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedId) ?? nodes[0] ?? null,
    [nodes, selectedId]
  );

  const selectedEdge = useMemo(
    () => (selectedEdgeId ? edges.find((e) => e.id === selectedEdgeId) ?? null : null),
    [edges, selectedEdgeId]
  );

  const nodeConnectedEdges = useMemo(() => {
    if (!selectedNode) return [];
    return edges.filter((e) => e.from.id === selectedNode.id || e.to.id === selectedNode.id);
  }, [edges, selectedNode]);

  if (!result && (embedded || (resultsHistory.length === 0 && uploadedFiles.length === 0))) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-10 text-center">
        <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Nexus Graph Empty
        </h3>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Search for any website, username, email, MAC address, or IP first to generate an evidence-backed Nexus relationship map.
        </p>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
      {/* Visual Map Canvas */}
      <div className="lg:col-span-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Nexus Entity &amp; Asset Graph —{' '}
              {!embedded && fullSessionMode && (resultsHistory.length > 1 || uploadedFiles.length > 0)
                ? `${nodes.length} Entities · ${edges.length} Evidence-Backed Links`
                : `${result?.target ?? 'Target'} (${nodes.length} Nodes · ${edges.length} Evidence Links)`}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Strictly scoped to {result?.target ?? 'active target'}. Click any node or link to inspect source provenance and reliability tier.
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                if (!newFrom && selectedNode) setNewFrom(selectedNode.label);
                setShowAddLink((s) => !s);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Evidence Link</span>
            </button>
            {!embedded && (resultsHistory.length > 1 || uploadedFiles.length > 0) && (
              <button
                type="button"
                onClick={() => setFullSessionMode((m) => !m)}
                className={`px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
                  fullSessionMode
                    ? 'border-blue-500/40 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                    : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                {fullSessionMode ? 'Full Session Graph' : 'Active Target Only'}
              </button>
            )}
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

        {showAddLink && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!newFrom.trim() || !newTo.trim() || !newRelation.trim()) return;
              onAddCustomLink({
                sourceLabel: newFrom.trim(),
                targetLabel: newTo.trim(),
                relation: newRelation.trim(),
                evidenceSource: newSource.trim() || 'Analyst Attribution',
                evidenceUrl: newUrl.trim() || undefined,
                reliabilityTier: newSource.trim() ? 'B2' : 'C3',
              });
              setNewTo('');
              setNewRelation('');
              setNewSource('');
              setNewUrl('');
              setShowAddLink(false);
            }}
            className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 grid grid-cols-1 sm:grid-cols-5 gap-2 text-xs"
          >
            <input
              type="text"
              value={newFrom}
              onChange={(e) => setNewFrom(e.target.value)}
              placeholder="From entity..."
              required
              className="px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={newRelation}
              onChange={(e) => setNewRelation(e.target.value)}
              placeholder="Relation (e.g. Owns)..."
              required
              className="px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={newTo}
              onChange={(e) => setNewTo(e.target.value)}
              placeholder="To entity..."
              required
              className="px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={newSource}
              onChange={(e) => setNewSource(e.target.value)}
              placeholder="Evidence source..."
              className="px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
            <div className="flex gap-1.5">
              <input
                type="url"
                value={newUrl}
                onChange={(e) => setNewUrl(e.target.value)}
                placeholder="Evidence URL (opt)"
                className="flex-1 min-w-0 px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              />
              <button
                type="submit"
                className="px-3 py-1.5 rounded bg-blue-600 text-white font-semibold hover:bg-blue-700 shrink-0"
              >
                Link
              </button>
            </div>
          </form>
        )}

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
            {edges.map((edge) => {
              const isSelectedEdge = selectedEdge?.id === edge.id;
              const isHighlighted =
                isSelectedEdge ||
                (selectedNode &&
                  (edge.from.id === selectedNode.id || edge.to.id === selectedNode.id));
              return (
                <g
                  key={edge.id}
                  className="cursor-pointer"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedEdgeId(edge.id);
                  }}
                >
                  <line
                    x1={edge.from.x}
                    y1={edge.from.y}
                    x2={edge.to.x}
                    y2={edge.to.y}
                    stroke="transparent"
                    strokeWidth={12}
                  />
                  <line
                    x1={edge.from.x}
                    y1={edge.from.y}
                    x2={edge.to.x}
                    y2={edge.to.y}
                    stroke={isSelectedEdge ? '#10B981' : isHighlighted ? '#3B82F6' : '#64748B'}
                    strokeOpacity={isSelectedEdge ? 0.95 : isHighlighted ? 0.85 : 0.35}
                    strokeWidth={isSelectedEdge ? 3 : isHighlighted ? 2 : 1.25}
                  />
                </g>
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
                    setSelectedEdgeId(null);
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

      {/* Right Panel: Selected Edge Evidence OR Selected Node & Connected Evidence */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 h-fit space-y-4">
        {selectedEdge ? (
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Link2 className="w-4 h-4 text-emerald-500" />
                <span>Edge Evidence</span>
              </h3>
              <button
                type="button"
                onClick={() => setSelectedEdgeId(null)}
                className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline"
              >
                Show Node
              </button>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Connection</div>
              <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                {selectedEdge.from.label} —[{selectedEdge.label}]→ {selectedEdge.to.label}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="p-2 rounded bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                <div className="text-[10px] text-slate-500">Reliability</div>
                <div className="font-mono font-bold text-blue-600 dark:text-blue-400">
                  Tier {selectedEdge.reliabilityTier}
                </div>
              </div>
              <div className="p-2 rounded bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                <div className="text-[10px] text-slate-500">Confidence</div>
                <div className="font-mono font-bold uppercase text-slate-800 dark:text-slate-200">
                  {selectedEdge.confidence}
                </div>
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Evidence Source</div>
              <div className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                {selectedEdge.evidenceSource}
              </div>
            </div>
            {selectedEdge.evidenceSnippet && (
              <div>
                <div className="text-slate-500 dark:text-slate-400">Supporting Snippet</div>
                <div className="mt-0.5 text-slate-700 dark:text-slate-300 break-words">
                  {selectedEdge.evidenceSnippet}
                </div>
              </div>
            )}
            {selectedEdge.evidenceUrl && (
              <a
                href={selectedEdge.evidenceUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-blue-600 dark:text-blue-400 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <span>Open Evidence Source</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </a>
            )}
          </div>
        ) : (
          <>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
              Selected Node &amp; Evidence
            </h3>
            {selectedNode ? (
              <div className="space-y-3 text-xs">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Identifier</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                    {selectedNode.label}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Relation</div>
                  <div className="mt-0.5 text-slate-800 dark:text-slate-200">
                    {selectedNode.relation}
                  </div>
                </div>
                {nodeConnectedEdges.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-slate-500 dark:text-slate-400">
                      Attached Edge Evidence ({nodeConnectedEdges.length})
                    </div>
                    <div className="max-h-48 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                      {nodeConnectedEdges.slice(0, 8).map((ed) => (
                        <button
                          key={ed.id}
                          type="button"
                          onClick={() => setSelectedEdgeId(ed.id)}
                          className="w-full text-left p-2 hover:bg-slate-100 dark:hover:bg-slate-800/50 space-y-0.5"
                        >
                          <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                            {ed.label} ({ed.reliabilityTier})
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {ed.evidenceSource}
                          </div>
                        </button>
                      ))}
                    </div>
                  </div>
                )}
                <div className="pt-2 flex flex-col gap-2">
                  {selectedNode.pivotable && (
                    <button
                      onClick={() => onPivot(selectedNode.label, selectedNode.pivotType)}
                      className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700"
                    >
                      <Crosshair className="w-3.5 h-3.5" />
                      <span>Inspect in Omniscope</span>
                    </button>
                  )}
                  <button
                    onClick={() =>
                      onPinObservable({
                        value: selectedNode.label,
                        type: selectedNode.pivotType ?? 'entity',
                        relation: selectedNode.relation,
                        sourceTarget: result?.target ?? resultsHistory[0]?.target ?? 'Session Case',
                        sourceAttribution: selectedNode.evidenceSource ?? 'Nexus Graph',
                        reliabilityTier: selectedNode.reliabilityTier ?? 'B2',
                      })
                    }
                    className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    {pinnedValues.has(selectedNode.label) ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-500" />
                        <span>Saved in Intel Vault</span>
                      </>
                    ) : (
                      <>
                        <Bookmark className="w-3.5 h-3.5" />
                        <span>Save to Intel Vault</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Click any node or edge on the map to inspect its evidence chain.
              </p>
            )}
          </>
        )}
      </div>
    </div>
  );
};

