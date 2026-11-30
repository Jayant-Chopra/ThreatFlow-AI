import React, { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { Globe, Code2, LogIn, Boxes, AlertOctagon, ShieldAlert, Cpu } from 'lucide-react';

const CATEGORY_THEMES = {
  ROUTE: { icon: Globe, title: 'Web URL', accent: '#af52de', bg: 'rgba(175, 82, 222, 0.12)' },
  FUNCTION: { icon: Code2, title: 'Function', accent: '#6e6e73', bg: 'rgba(110, 110, 115, 0.12)' },
  SOURCE: { icon: LogIn, title: 'User Input', accent: '#ff9500', bg: 'rgba(255, 149, 0, 0.14)' },
  VARIABLE: { icon: Boxes, title: 'Variable', accent: '#0071e3', bg: 'rgba(0, 113, 227, 0.12)' },
  SINK: { icon: AlertOctagon, title: 'Sensitive', accent: '#ff3b30', bg: 'rgba(255, 59, 48, 0.14)' },
  FINDING: { icon: ShieldAlert, title: 'Issue', accent: '#ff3b30', bg: 'rgba(255, 59, 48, 0.14)' },
};

export const CyberNode = memo(({ data, selected }) => {
  const category = (data.category || data.nodeType || 'FUNCTION').toUpperCase();
  const theme = CATEGORY_THEMES[category] || {
    icon: Cpu,
    title: category,
    accent: '#6e6e73',
    bg: 'rgba(110, 110, 115, 0.12)',
  };
  const Icon = theme.icon;
  const isDimmed = data.isDimmed;
  const isHighlighted = data.isHighlighted;

  return (
    <div
      style={{
        width: 210,
        background: '#ffffff',
        borderRadius: 14,
        border: isHighlighted
          ? `1.5px solid ${theme.accent}`
          : selected
            ? '1.5px solid #0071e3'
            : '1px solid rgba(0, 0, 0, 0.09)',
        boxShadow: isHighlighted
          ? `0 8px 24px ${theme.accent}24, 0 2px 6px rgba(0,0,0,0.05)`
          : '0 3px 12px rgba(0, 0, 0, 0.06)',
        padding: '10px 12px',
        opacity: isDimmed ? 0.25 : 1,
        transition: 'all 0.2s ease',
        cursor: 'pointer',
      }}
    >
      <Handle
        type="target"
        position={Position.Left}
        style={{ background: theme.accent, width: 8, height: 8, border: '2px solid #ffffff' }}
      />

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span
            style={{
              width: 20,
              height: 20,
              borderRadius: 6,
              background: theme.bg,
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <Icon size={12} color={theme.accent} />
          </span>
          <span style={{ fontSize: '0.7rem', fontWeight: 600, color: '#6e6e73' }}>
            {theme.title}
          </span>
        </div>
        {data.line && (
          <span className="mono" style={{ fontSize: '0.68rem', color: '#86868b' }}>
            Line {data.line}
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

      <Handle
        type="source"
        position={Position.Right}
        style={{ background: theme.accent, width: 8, height: 8, border: '2px solid #ffffff' }}
      />
    </div>
  );
});

CyberNode.displayName = 'CyberNode';
