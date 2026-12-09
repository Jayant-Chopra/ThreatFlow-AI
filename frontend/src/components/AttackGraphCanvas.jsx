import React, { useEffect, useCallback, useMemo, useState } from 'react';
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  MiniMap,
  MarkerType,
  useNodesState,
  useEdgesState,
  useReactFlow,
  useViewport,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { ShieldCheck, ZoomIn, ZoomOut, Maximize2, Crosshair, ChevronLeft, ChevronRight } from 'lucide-react';
import { CyberNode } from './CyberNode';
import { buildGraphHighlights, computeCleanPositions, getCoverageBannerState } from '../services/scanUtils';

const nodeTypes = {
  route: CyberNode,
  function: CyberNode,
  source: CyberNode,
  variable: CyberNode,
  sink: CyberNode,
  finding: CyberNode,
  default: CyberNode,
};

const STRUCTURAL_RELATIONSHIPS = new Set([
  'ROUTE_TO_FUNCTION',
  'FUNCTION_TO_SOURCE',
  'FUNCTION_TO_SINK',
  'SINK_TO_FINDING',
]);

const EDGE_FRIENDLY_LABELS = {
  ROUTE_TO_FUNCTION: 'calls',
  FUNCTION_TO_SOURCE: 'reads input',
  FUNCTION_TO_SINK: 'reaches',
  ASSIGNMENT: 'assigns',
  VARIABLE_TO_VARIABLE: 'passes to',
  DATA_FLOW: 'flows into',
  SINK_TO_FINDING: 'flags',
};

const LEGEND_ITEMS = [
  { color: '#af52de', label: 'Web URL' },
  { color: '#ff9500', label: 'User Input' },
  { color: '#0071e3', label: 'Variable' },
  { color: '#ff3b30', label: 'Sensitive / Issue' },
];

function needsAutoLayout(rawNodes) {
  if (rawNodes.length <= 1) return false;
  const xs = new Set(rawNodes.map((n) => Math.round(n.position?.x ?? 0)));
  return xs.size <= 1;
}

function ZoomPercentButton({ onResetZoom }) {
  const { zoom } = useViewport();
  const zoomPercent = Math.round((zoom || 1) * 100);

  return (
    <button
      type="button"
      onClick={onResetZoom}
      title="Reset to 100% zoom"
      className="mono"
      style={{
        minWidth: 46,
        height: 28,
        padding: '0 8px',
        borderRadius: 999,
        border: 'none',
        background: 'rgba(0, 0, 0, 0.045)',
        color: '#1d1d1f',
        fontSize: '0.72rem',
        fontWeight: 700,
        cursor: 'pointer',
      }}
    >
      {zoomPercent}%
    </button>
  );
}

function GraphInner({ graph, analyzer, activePathId, onSelectNode }) {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [showOnlyRisky, setShowOnlyRisky] = useState(true);
  const [stepCursor, setStepCursor] = useState({ pathId: null, index: 0 });
  const { zoomIn, zoomOut, zoomTo, getZoom, fitView, setCenter } = useReactFlow();

  const totalRawNodes = graph?.nodes?.length || 0;
  const hasAttackPaths = (graph?.attackPaths?.length || 0) > 0;

  useEffect(() => {
    const allRawNodes = graph?.nodes || [];
    const allRawEdges = graph?.edges || [];
    const {
      nodePathIds,
      edgePathIds,
      chokepointByNode,
      standaloneSet,
      unresolvedSet,
      entityById,
    } = buildGraphHighlights(graph, analyzer);

    const shouldFilterRisky = showOnlyRisky && hasAttackPaths && allRawNodes.length > 15;
    const rawNodes = shouldFilterRisky
      ? allRawNodes.filter((n) => {
          const entityId = n.data?.entityId || n.id;
          return (
            (nodePathIds.get(n.id)?.length || 0) > 0 ||
            standaloneSet.has(entityId) ||
            unresolvedSet.has(entityId)
          );
        })
      : allRawNodes;

    const visibleIds = new Set(rawNodes.map((n) => n.id));
    const rawEdges = allRawEdges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target));

    const autoPositions =
      shouldFilterRisky || needsAutoLayout(rawNodes)
        ? computeCleanPositions(rawNodes, rawEdges)
        : null;

    const computedNodes = rawNodes.map((n) => {
      const entityId = n.data?.entityId || n.id;
      const entity = entityById.get(entityId) || null;
      const pathIds = nodePathIds.get(n.id) || [];
      const isOnActivePath = activePathId ? pathIds.includes(activePathId) : false;
      const isHighlighted = activePathId ? isOnActivePath : pathIds.length > 0;
      const isDimmed = activePathId ? !isOnActivePath : false;
      const isStandalone = standaloneSet.has(entityId) || standaloneSet.has(n.id);
      const isUnresolved = unresolvedSet.has(entityId) || unresolvedSet.has(n.id);
      const chokepoint = chokepointByNode.get(n.id) || null;
      const location = entity?.file
        ? `${entity.file}${entity.line ? `:${entity.line}` : ''}`
        : null;

      return {
        ...n,
        position: autoPositions?.get(n.id) || n.position || { x: 0, y: 0 },
        type: nodeTypes[n.type] ? n.type : 'default',
        data: {
          ...n.data,
          id: n.id,
          category: (n.type || 'function').toUpperCase(),
          pathIds,
          isHighlighted,
          isDimmed,
          isStandalone,
          isUnresolved,
          chokepoint,
          entity,
          file: entity?.file || null,
          line: entity?.line || null,
          location,
        },
      };
    });

    const computedEdges = rawEdges.map((e) => {
      const pathIds = edgePathIds.get(e.id) || [];
      const relType = e.data?.relationshipType || '';
      const isStructural = STRUCTURAL_RELATIONSHIPS.has(relType);
      const isOnActivePath = activePathId ? pathIds.includes(activePathId) : false;
      const isOnAnyPath = pathIds.length > 0;
      const isDimmed = activePathId ? !isOnActivePath : false;
      const strokeColor = isOnActivePath
        ? '#ff3b30'
        : isOnAnyPath
          ? '#0071e3'
          : '#c7c7cc';

      return {
        ...e,
        type: 'smoothstep',
        label: isOnActivePath || !activePathId
          ? EDGE_FRIENDLY_LABELS[relType] || (relType ? relType.replace(/_/g, ' ').toLowerCase() : undefined)
          : undefined,
        labelStyle: { fill: isOnActivePath ? '#ff3b30' : '#6e6e73', fontSize: 10, fontWeight: 600 },
        labelBgStyle: { fill: '#ffffff', fillOpacity: 0.92 },
        labelBgPadding: [6, 3],
        labelBgBorderRadius: 6,
        animated: isOnActivePath,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: strokeColor,
          width: 16,
          height: 16,
        },
        style: {
          stroke: strokeColor,
          strokeWidth: isOnActivePath ? 2.6 : isOnAnyPath ? 1.85 : 1.4,
          strokeDasharray: isStructural && !isOnActivePath ? '5 4' : undefined,
          opacity: isDimmed ? 0.16 : 1,
          filter: isOnActivePath ? 'drop-shadow(0 0 6px rgba(255, 59, 48, 0.34))' : undefined,
        },
      };
    });

    setNodes(computedNodes);
    setEdges(computedEdges);

    const timer = setTimeout(() => {
      if (activePathId) {
        const activeNodes = computedNodes.filter((n) => n.data.pathIds.includes(activePathId));
        if (activeNodes.length > 0) {
          fitView({ nodes: activeNodes, padding: 0.28, duration: 600, maxZoom: 1.32 });
          return;
        }
      }
      fitView({ padding: 0.22, duration: 520, maxZoom: 1.25 });
    }, 80);

    return () => clearTimeout(timer);
  }, [graph, analyzer, activePathId, showOnlyRisky, hasAttackPaths, setNodes, setEdges, fitView]);

  const handleNodeClick = useCallback(
    (_, node) => {
      if (node?.position) {
        setCenter(node.position.x + 40, node.position.y + 42, {
          zoom: Math.max(getZoom() || 1, 1.08),
          duration: 520,
        });
      }
      if (onSelectNode) {
        onSelectNode(node.data);
      }
    },
    [onSelectNode, setCenter, getZoom]
  );

  const activePathNodes = useMemo(() => {
    if (!activePathId) return [];
    const activePath = (graph?.attackPaths || []).find((p) => p.id === activePathId);
    if (!activePath?.nodeIds?.length) return [];
    const byId = new Map(nodes.map((n) => [n.id, n]));
    return activePath.nodeIds.map((id) => byId.get(id)).filter(Boolean);
  }, [activePathId, graph, nodes]);

  const currentStepIdx =
    stepCursor.pathId === activePathId && activePathNodes.length > 0
      ? Math.min(stepCursor.index, activePathNodes.length - 1)
      : 0;

  const stepToNode = useCallback(
    (nextIndex) => {
      if (!activePathNodes.length) return;
      const clamped = Math.max(0, Math.min(nextIndex, activePathNodes.length - 1));
      const targetNode = activePathNodes[clamped];
      setStepCursor({ pathId: activePathId, index: clamped });
      if (targetNode?.position) {
        setCenter(targetNode.position.x + 40, targetNode.position.y + 42, {
          zoom: Math.max(getZoom() || 1, 1.14),
          duration: 540,
        });
      }
      if (targetNode && onSelectNode) {
        onSelectNode(targetNode.data);
      }
    },
    [activePathId, activePathNodes, getZoom, onSelectNode, setCenter]
  );

  const handleSmartFit = useCallback(() => {
    if (activePathId) {
      const activeNodes = nodes.filter((n) => n.data?.pathIds?.includes(activePathId));
      if (activeNodes.length > 0) {
        fitView({ nodes: activeNodes, padding: 0.28, duration: 580, maxZoom: 1.32 });
        return;
      }
    }
    fitView({ padding: 0.24, duration: 540, maxZoom: 1.25 });
  }, [activePathId, fitView, nodes]);

  if (!graph?.nodes || graph.nodes.length === 0) {
    const coverageInfo = getCoverageBannerState({
      coverage: analyzer?.coverage,
      diagnostics: analyzer?.diagnostics,
    });
    const isPartial = analyzer?.coverage?.status === 'PARTIAL';
    return (
      <div
        style={{
          position: 'absolute',
          inset: 0,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: 'rgba(255, 255, 255, 0.26)',
          padding: 24,
        }}
      >
        <div className="tf-card" style={{ maxWidth: 440, textAlign: 'center', padding: 36 }}>
          <ShieldCheck size={34} color={isPartial ? '#d97706' : '#16a34a'} style={{ margin: '0 auto 12px' }} />
          <h3 style={{ fontSize: '1.1rem', fontWeight: 700, color: '#0f172a' }}>
            {isPartial ? (coverageInfo?.heading || 'Incomplete Scan') : 'No Flow Paths Found'}
          </h3>
          <p style={{ fontSize: '0.88rem', color: '#475569', marginTop: 6, lineHeight: 1.55 }}>
            {isPartial
              ? `${analyzer?.diagnostics?.length || 0} diagnostic(s) limited full code coverage.`
              : 'No risky paths were found from user input to sensitive code.'}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div style={{ position: 'absolute', inset: 0, background: 'rgba(255, 255, 255, 0.18)' }}>
      {/* Top-Left Filter / Status Pill */}
      <div
        style={{
          position: 'absolute',
          top: 16,
          left: 16,
          zIndex: 25,
          display: 'flex',
          alignItems: 'center',
          gap: 8,
          flexWrap: 'wrap',
        }}
      >
        {hasAttackPaths && totalRawNodes > 15 && (
          <div
            className="tf-glass-bar"
            style={{
              display: 'flex',
              gap: 2,
              padding: 3,
              borderRadius: 999,
              border: '1px solid rgba(0, 0, 0, 0.08)',
              boxShadow: '0 6px 20px rgba(0, 0, 0, 0.08)',
            }}
          >
            <button
              onClick={() => setShowOnlyRisky(true)}
              style={{
                padding: '5px 12px',
                borderRadius: 999,
                border: 'none',
                fontSize: '0.75rem',
                fontWeight: 600,
                cursor: 'pointer',
                background: showOnlyRisky ? '#0071e3' : 'transparent',
                color: showOnlyRisky ? '#ffffff' : '#6e6e73',
                transition: 'all 0.2s ease',
              }}
            >
              Risk Paths
            </button>
            <button
              onClick={() => setShowOnlyRisky(false)}
              style={{
                padding: '5px 12px',
                borderRadius: 999,
                border: 'none',
                fontSize: '0.75rem',
                fontWeight: 600,
                cursor: 'pointer',
                background: !showOnlyRisky ? '#0071e3' : 'transparent',
                color: !showOnlyRisky ? '#ffffff' : '#6e6e73',
                transition: 'all 0.2s ease',
              }}
            >
              All ({totalRawNodes})
            </button>
          </div>
        )}

        <div
          className="tf-glass-bar"
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 10,
            padding: '6px 13px',
            borderRadius: 999,
            border: '1px solid rgba(0, 0, 0, 0.08)',
            boxShadow: '0 4px 14px rgba(0, 0, 0, 0.06)',
            fontSize: '0.73rem',
            color: '#6e6e73',
            fontWeight: 600,
          }}
        >
          <span><strong style={{ color: '#1d1d1f' }}>{nodes.length}</strong> nodes</span>
          <span style={{ opacity: 0.35 }}>•</span>
          <span><strong style={{ color: '#1d1d1f' }}>{edges.length}</strong> links</span>
          {activePathId && (
            <>
              <span style={{ opacity: 0.35 }}>•</span>
              <span style={{ color: '#ff3b30', display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <Crosshair size={12} />
                Focus Mode
              </span>
            </>
          )}
        </div>
      </div>

      {/* Smooth Zoom Control Bar */}
      <div
        className="tf-glass-bar"
        style={{
          position: 'absolute',
          top: 16,
          right: 16,
          zIndex: 25,
          display: 'flex',
          alignItems: 'center',
          gap: 4,
          padding: 4,
          borderRadius: 10,
          border: '1px solid rgba(15, 23, 42, 0.1)',
          boxShadow: '0 8px 24px rgba(15, 23, 42, 0.09)',
        }}
      >
        <button
          type="button"
          className="tf-zoom-btn"
          onClick={() => zoomOut({ duration: 420 })}
          title="Smooth Zoom Out"
        >
          <ZoomOut size={15} />
        </button>

        <ZoomPercentButton onResetZoom={() => zoomTo(1, { duration: 480 })} />

        <button
          type="button"
          className="tf-zoom-btn"
          onClick={() => zoomIn({ duration: 420 })}
          title="Smooth Zoom In"
        >
          <ZoomIn size={15} />
        </button>

        <button
          type="button"
          onClick={handleSmartFit}
          title={activePathId ? 'Focus Active Path' : 'Fit All Nodes'}
          style={{
            height: 28,
            padding: '0 10px',
            borderRadius: 7,
            border: 'none',
            background: activePathId ? 'rgba(37, 99, 235, 0.12)' : 'rgba(15, 23, 42, 0.06)',
            color: activePathId ? '#1d4ed8' : '#0f172a',
            fontSize: '0.73rem',
            fontWeight: 600,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: 5,
            transition: 'all 0.18s ease',
          }}
        >
          <Maximize2 size={12} />
          <span>{activePathId ? 'Focus' : 'Fit'}</span>
        </button>
      </div>

      {/* Attack Chain Stepper Bar */}
      {activePathId && activePathNodes.length > 0 && (
        <div
          className="tf-glass-bar tf-fade-in"
          style={{
            position: 'absolute',
            top: 62,
            right: 16,
            zIndex: 25,
            width: 268,
            padding: '9px 11px',
            borderRadius: 10,
            border: '1px solid rgba(15, 23, 42, 0.1)',
            boxShadow: '0 8px 24px rgba(15, 23, 42, 0.09)',
            display: 'flex',
            flexDirection: 'column',
            gap: 6,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '0.71rem' }}>
            <span className="tf-section-label">Chain Stepper</span>
            <span className="tabular-nums mono" style={{ fontWeight: 700, color: '#2563eb' }}>
              {currentStepIdx + 1} / {activePathNodes.length}
            </span>
          </div>

          <div
            className="mono"
            style={{
              fontSize: '0.76rem',
              fontWeight: 600,
              color: '#0f172a',
              background: '#f8fafc',
              border: '1px solid rgba(15, 23, 42, 0.07)',
              borderRadius: 6,
              padding: '5px 8px',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
            }}
            title={activePathNodes[currentStepIdx]?.data?.label}
          >
            {activePathNodes[currentStepIdx]?.data?.category}: {activePathNodes[currentStepIdx]?.data?.label}
          </div>

          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              className="tf-btn-ghost"
              disabled={currentStepIdx <= 0}
              onClick={() => stepToNode(currentStepIdx - 1)}
              style={{ flex: 1, padding: '4px 8px', fontSize: '0.73rem' }}
            >
              <ChevronLeft size={13} />
              <span>Prev Hop</span>
            </button>
            <button
              type="button"
              className="tf-btn-primary"
              onClick={() => stepToNode(currentStepIdx + 1 >= activePathNodes.length ? 0 : currentStepIdx + 1)}
              style={{ flex: 1, padding: '4px 8px', fontSize: '0.73rem' }}
            >
              <span>{currentStepIdx + 1 >= activePathNodes.length ? 'Restart' : 'Next Hop'}</span>
              <ChevronRight size={13} />
            </button>
          </div>
        </div>
      )}

      <div
        className="tf-glass-bar"
        style={{
          position: 'absolute',
          bottom: 16,
          left: 16,
          zIndex: 25,
          display: 'flex',
          alignItems: 'center',
          gap: 14,
          flexWrap: 'wrap',
          padding: '7px 14px',
          borderRadius: 10,
          border: '1px solid rgba(15, 23, 42, 0.09)',
          boxShadow: '0 6px 20px rgba(15, 23, 42, 0.07)',
        }}
      >
        {LEGEND_ITEMS.map((item) => (
          <div key={item.label} style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.73rem', fontWeight: 600, color: '#0f172a' }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: item.color, boxShadow: `0 0 8px ${item.color}66` }} />
            <span>{item.label}</span>
          </div>
        ))}
      </div>

      <ReactFlow
        style={{ width: '100%', height: '100%', background: 'transparent' }}
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        nodeTypes={nodeTypes}
        onNodeClick={handleNodeClick}
        fitView
        fitViewOptions={{ padding: 0.22, duration: 500 }}
        minZoom={0.12}
        maxZoom={3.5}
        zoomOnScroll
        zoomOnPinch
        zoomOnDoubleClick
        panOnDrag
      >
        <Background color="rgba(37, 99, 235, 0.22)" gap={24} size={1.5} />
        <MiniMap
          zoomable
          pannable
          nodeColor={(node) => {
            const cat = node.data?.category;
            if (cat === 'FINDING' || cat === 'SINK') return '#ff3b30';
            if (cat === 'ROUTE') return '#af52de';
            if (cat === 'SOURCE') return '#ff9500';
            if (cat === 'VARIABLE') return '#0071e3';
            return '#8e8e93';
          }}
          maskColor="rgba(238, 242, 252, 0.7)"
          style={{
            background: 'rgba(255, 255, 255, 0.88)',
            backdropFilter: 'blur(16px)',
            border: '1px solid rgba(0, 0, 0, 0.08)',
          }}
        />
      </ReactFlow>
    </div>
  );
}

export function AttackGraphCanvas(props) {
  return (
    <ReactFlowProvider>
      <GraphInner {...props} />
    </ReactFlowProvider>
  );
}
