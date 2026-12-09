import React, { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { getNodeCategoryTheme } from './nodeCategoryThemes';

export const CyberNode = memo(({ data, selected }) => {
  const category = (data.category || data.nodeType || 'FUNCTION').toUpperCase();
  const theme = getNodeCategoryTheme(category);
  const Icon = theme.icon;
  const isDimmed = data.isDimmed;
  const isHighlighted = data.isHighlighted;
  const isRiskFocus = isHighlighted && (category === 'FINDING' || category === 'SINK');
  const hasChokepoint = Boolean(data.chokepoint);

  return (
    <div
      className={`tf-node-card ${isRiskFocus ? 'tf-node-active-pulse' : ''}`}
      style={{
        width: 224,
        background: isHighlighted
          ? 'rgba(255, 255, 255, 0.96)'
          : 'rgba(255, 255, 255, 0.88)',
        backdropFilter: 'blur(16px) saturate(170%)',
        WebkitBackdropFilter: 'blur(16px) saturate(170%)',
        borderRadius: 16,
        border: isHighlighted
          ? `1.5px solid ${theme.accent}`
          : selected
            ? '1.5px solid #0071e3'
            : '1px solid rgba(255, 255, 255, 0.85)',
        outline: !isHighlighted && !selected ? '1px solid rgba(0, 0, 0, 0.08)' : undefined,
        boxShadow: isHighlighted
          ? `0 12px 28px ${theme.accent}2e, 0 2px 6px rgba(0,0,0,0.06), inset 0 1px 0 rgba(255,255,255,0.96)`
          : selected
            ? '0 0 0 4px rgba(0, 113, 227, 0.18), 0 10px 24px rgba(0,0,0,0.09)'
            : '0 4px 14px rgba(0, 0, 0, 0.06), inset 0 1px 0 rgba(255,255,255,0.92)',
        padding: '10px 13px 11px',
        opacity: isDimmed ? 0.22 : 1,
        cursor: 'pointer',
        position: 'relative',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          position: 'absolute',
          top: 0,
          left: 0,
          right: 0,
          height: 3,
          background: isHighlighted || selected
            ? `linear-gradient(90deg, ${theme.accent}, ${theme.accent}aa)`
            : `${theme.accent}55`,
        }}
      />

      <Handle
        type="target"
        position={Position.Left}
        style={{ background: theme.accent, width: 9, height: 9, border: '2px solid #ffffff', boxShadow: `0 0 0 2px ${theme.accent}33` }}
      />

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6, marginTop: 2 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span
            style={{
              width: 21,
              height: 21,
              borderRadius: 7,
              background: theme.bg,
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <Icon size={12} color={theme.accent} />
          </span>
          <span style={{ fontSize: '0.7rem', fontWeight: 700, color: '#6e6e73', letterSpacing: '0.01em' }}>
            {theme.title}
          </span>
        </div>
        {data.line && (
          <span className="mono" style={{ fontSize: '0.67rem', color: '#86868b', fontWeight: 600 }}>
            L{data.line}
          </span>
        )}
      </div>

      <div
        className="mono"
        style={{
          fontSize: '0.82rem',
          fontWeight: 600,
          color: '#1d1d1f',
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          textOverflow: 'ellipsis',
        }}
        title={data.label}
      >
        {data.label || data.entityId || 'Node'}
      </div>

      {(hasChokepoint || data.isStandalone || data.isUnresolved) && (
        <div style={{ display: 'flex', gap: 5, marginTop: 6, flexWrap: 'wrap' }}>
          {hasChokepoint && (
            <span
              style={{
                fontSize: '0.63rem',
                fontWeight: 700,
                padding: '1px 7px',
                borderRadius: 999,
                background: 'rgba(40, 205, 65, 0.14)',
                color: '#1b8a2e',
              }}
            >
              Key Fix ({data.chokepoint.pathCount})
            </span>
          )}
          {data.isStandalone && (
            <span
              style={{
                fontSize: '0.63rem',
                fontWeight: 700,
                padding: '1px 7px',
                borderRadius: 999,
                background: 'rgba(255, 149, 0, 0.14)',
                color: '#b85c00',
              }}
            >
              Direct Rule
            </span>
          )}
          {data.isUnresolved && (
            <span
              style={{
                fontSize: '0.63rem',
                fontWeight: 700,
                padding: '1px 7px',
                borderRadius: 999,
                background: 'rgba(175, 82, 222, 0.13)',
                color: '#8944ab',
              }}
            >
              Partial
            </span>
          )}
        </div>
      )}

      <Handle
        type="source"
        position={Position.Right}
        style={{ background: theme.accent, width: 9, height: 9, border: '2px solid #ffffff', boxShadow: `0 0 0 2px ${theme.accent}33` }}
      />
    </div>
  );
});

CyberNode.displayName = 'CyberNode';
