import React, { useEffect, useCallback, useState } from 'react';
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  MiniMap,
  MarkerType,
  useNodesState,
  useEdgesState,
  useReactFlow,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { ShieldCheck, ZoomIn, ZoomOut, Maximize2 } from 'lucide-react';
import { CyberNode } from './CyberNode';
import { buildGraphHighlights } from '../services/scanUtils';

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

function computeCleanPositions(rawNodes, rawEdges) {
  if (!rawNodes.length) return new Map();

  const nodeIds = new Set(rawNodes.map((n) => n.id));
  const incoming = new Map(rawNodes.map((n) => [n.id, 0]));
  const outgoing = new Map(rawNodes.map((n) => [n.id, []]));

  for (const e of rawEdges) {
    if (nodeIds.has(e.source) && nodeIds.has(e.target)) {
      outgoing.get(e.source).push(e.target);
      incoming.set(e.target, (incoming.get(e.target) || 0) + 1);
    }
  }

  const depth = new Map();
  const queue = [];
  for (const n of rawNodes) {
    if ((incoming.get(n.id) || 0) === 0) {
      depth.set(n.id, 0);
      queue.push(n.id);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const curr = queue[head++];
    const d = depth.get(curr) || 0;
    for (const next of outgoing.get(curr) || []) {
      const nextDepth = Math.max(depth.get(next) || 0, d + 1);
      if (nextDepth <= rawNodes.length) {
        depth.set(next, nextDepth);
        queue.push(next);
      }
    }
  }

  for (const n of rawNodes) {
    if (!depth.has(n.id)) depth.set(n.id, 0);
  }

  const columns = new Map();
  for (const n of rawNodes) {
    const col = depth.get(n.id) || 0;
    if (!columns.has(col)) columns.set(col, []);
    columns.get(col).push(n);
  }

  const positions = new Map();
  const colKeys = Array.from(columns.keys()).sort((a, b) => a - b);
  const xSpacing = 270;
  const ySpacing = 110;

  for (const col of colKeys) {
    const items = columns.get(col);
    const totalHeight = (items.length - 1) * ySpacing;
    items.forEach((item, idx) => {
      positions.set(item.id, {
        x: col * xSpacing + 40,
        y: idx * ySpacing - totalHeight / 2 + 220,
      });
    });
  }

  return positions;
}

function GraphInner({ graph, analyzer, activePathId, onSelectNode }) {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [showOnlyRisky, setShowOnlyRisky] = useState(true);
  const { zoomIn, zoomOut, fitView } = useReactFlow();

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
          strokeWidth: isOnActivePath ? 2.4 : isOnAnyPath ? 1.8 : 1.4,
          strokeDasharray: isStructural && !isOnActivePath ? '5 4' : undefined,
          opacity: isDimmed ? 0.18 : 1,
        },
      };
    });

    setNodes(computedNodes);
    setEdges(computedEdges);

    const timer = setTimeout(() => {
      if (activePathId) {
        const activeNodes = computedNodes.filter((n) => n.data.pathIds.includes(activePathId));
        if (activeNodes.length > 0) {
          fitView({ nodes: activeNodes, padding: 0.25, duration: 300, maxZoom: 1.35 });
          return;
        }
      }
      fitView({ padding: 0.2, duration: 250, maxZoom: 1.25 });
    }, 80);

    return () => clearTimeout(timer);
  }, [graph, analyzer, activePathId, showOnlyRisky, hasAttackPaths, setNodes, setEdges, fitView]);

  const handleNodeClick = useCallback(
    (_, node) => {
      if (onSelectNode) {
        onSelectNode(node.data);
      }
    },
    [onSelectNode]
  );

  if (!graph?.nodes || graph.nodes.length === 0) {
    const isPartial = analyzer?.coverage?.status === 'PARTIAL';
    return (
      <div
        style={{
          position: 'absolute',
          inset: 0,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: '#fbfbfd',
          padding: 24,
        }}
      >
        <div className="tf-card" style={{ maxWidth: 440, textAlign: 'center', padding: 36 }}>
          <ShieldCheck size={34} color={isPartial ? '#ff9500' : '#28cd41'} style={{ margin: '0 auto 12px' }} />
          <h3 style={{ fontSize: '1.1rem', fontWeight: 700, color: '#1d1d1f' }}>
            {isPartial ? 'Incomplete Scan' : 'No Flow Paths Found'}
          </h3>
          <p style={{ fontSize: '0.88rem', color: '#6e6e73', marginTop: 6, lineHeight: 1.55 }}>
            {isPartial
              ? 'Some files had syntax errors. Fix them and run the scan again.'
              : 'No risky paths were found from user input to sensitive code.'}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div style={{ position: 'absolute', inset: 0, background: '#fbfbfd' }}>
      {/* Top-Left Risk Filter Pill when full graph is large */}
      {hasAttackPaths && totalRawNodes > 15 && (
        <div
          style={{
            position: 'absolute',
            top: 16,
            left: 16,
            zIndex: 25,
            display: 'flex',
            gap: 2,
            background: 'rgba(255, 255, 255, 0.92)',
            backdropFilter: 'blur(16px)',
            padding: 3,
            borderRadius: 999,
            border: '1px solid rgba(0, 0, 0, 0.08)',
            boxShadow: '0 4px 16px rgba(0, 0, 0, 0.08)',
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
            }}
          >
            All ({totalRawNodes})
          </button>
        </div>
      )}

      {/* Apple Floating Zoom Toolbar */}
      <div
        style={{
          position: 'absolute',
          top: 16,
          right: 16,
          zIndex: 25,
          display: 'flex',
          alignItems: 'center',
          gap: 4,
          background: 'rgba(255, 255, 255, 0.92)',
          backdropFilter: 'blur(16px)',
          padding: 5,
          borderRadius: 999,
          border: '1px solid rgba(0, 0, 0, 0.08)',
          boxShadow: '0 6px 20px rgba(0, 0, 0, 0.08)',
        }}
      >
        <button
          type="button"
          onClick={() => zoomIn({ duration: 200 })}
          title="Zoom In"
          style={{
            width: 32,
            height: 32,
            borderRadius: '50%',
            border: 'none',
            background: 'transparent',
            color: '#1d1d1f',
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <ZoomIn size={16} />
        </button>
        <button
          type="button"
          onClick={() => zoomOut({ duration: 200 })}
          title="Zoom Out"
          style={{
            width: 32,
            height: 32,
            borderRadius: '50%',
            border: 'none',
            background: 'transparent',
            color: '#1d1d1f',
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <ZoomOut size={16} />
        </button>
        <button
          type="button"
          onClick={() => fitView({ padding: 0.25, duration: 250 })}
          title="Fit to Screen"
          style={{
            height: 30,
            padding: '0 10px',
            borderRadius: 999,
            border: 'none',
            background: 'rgba(0, 0, 0, 0.06)',
            color: '#1d1d1f',
            fontSize: '0.74rem',
            fontWeight: 600,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: 4,
          }}
        >
          <Maximize2 size={12} />
          <span>Fit</span>
        </button>
      </div>

      {/* Apple Frosted Color Legend */}
      <div
        style={{
          position: 'absolute',
          bottom: 16,
          left: 16,
          zIndex: 25,
          display: 'flex',
          alignItems: 'center',
          gap: 14,
          flexWrap: 'wrap',
          background: 'rgba(255, 255, 255, 0.92)',
          backdropFilter: 'blur(16px)',
          padding: '8px 14px',
          borderRadius: 999,
          border: '1px solid rgba(0, 0, 0, 0.08)',
          boxShadow: '0 4px 16px rgba(0, 0, 0, 0.06)',
        }}
      >
        {LEGEND_ITEMS.map((item) => (
          <div key={item.label} style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.74rem', fontWeight: 500, color: '#1d1d1f' }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: item.color }} />
            <span>{item.label}</span>
          </div>
        ))}
      </div>

      <ReactFlow
        style={{ width: '100%', height: '100%' }}
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        nodeTypes={nodeTypes}
        onNodeClick={handleNodeClick}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        minZoom={0.1}
        maxZoom={4}
        zoomOnScroll
        zoomOnPinch
        zoomOnDoubleClick
        panOnDrag
      >
        <Background color="#e5e5ea" gap={22} size={1.2} />
        <MiniMap
          nodeColor={(node) => {
            const cat = node.data?.category;
            if (cat === 'FINDING' || cat === 'SINK') return '#ff3b30';
            if (cat === 'ROUTE') return '#af52de';
            if (cat === 'SOURCE') return '#ff9500';
            if (cat === 'VARIABLE') return '#0071e3';
            return '#8e8e93';
          }}
          maskColor="rgba(245, 245, 247, 0.75)"
          style={{ background: '#ffffff', border: '1px solid rgba(0, 0, 0, 0.08)' }}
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
