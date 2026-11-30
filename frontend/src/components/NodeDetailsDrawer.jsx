import React from 'react';
import { X, Globe, Code2, LogIn, Boxes, AlertOctagon, ShieldAlert, Filter } from 'lucide-react';
import { NODE_ROLE_INFO, getPlainRuleSummary } from '../services/scanUtils';

const CATEGORY_ICONS = {
  ROUTE: Globe,
  FUNCTION: Code2,
  SOURCE: LogIn,
  VARIABLE: Boxes,
  SINK: AlertOctagon,
  FINDING: ShieldAlert,
};

const CATEGORY_ACCENTS = {
  ROUTE: '#af52de',
  FUNCTION: '#6e6e73',
  SOURCE: '#ff9500',
  VARIABLE: '#0071e3',
  SINK: '#ff3b30',
  FINDING: '#ff3b30',
};

export function NodeDetailsDrawer({ node, onClose, onSelectPath }) {
  if (!node) return null;

  const category = (node.category || 'FUNCTION').toUpperCase();
  const accent = CATEGORY_ACCENTS[category] || '#6e6e73';
  const roleInfo = NODE_ROLE_INFO[category];
  const Icon = CATEGORY_ICONS[category] || Code2;
  const pathIds = node.pathIds || [];
  const entity = node.entity;
  const plainRule = entity?.type ? getPlainRuleSummary(entity.type) : null;

  return (
    <div
      style={{
        position: 'absolute',
        top: 64,
        left: 16,
        width: 340,
        maxHeight: 'calc(100% - 130px)',
        zIndex: 35,
        background: 'rgba(255, 255, 255, 0.94)',
        backdropFilter: 'blur(20px)',
        border: '1px solid rgba(0, 0, 0, 0.08)',
        borderRadius: 18,
        boxShadow: '0 14px 40px rgba(0, 0, 0, 0.14)',
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          padding: '14px 16px',
          borderBottom: '1px solid rgba(0, 0, 0, 0.06)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
          <span
            style={{
              width: 30,
              height: 30,
              borderRadius: 8,
              background: `${accent}18`,
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            <Icon size={16} color={accent} />
          </span>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: '0.7rem', fontWeight: 600, color: '#6e6e73' }}>
              {roleInfo?.title || category}
            </div>
            <div className="mono" style={{ fontSize: '0.9rem', fontWeight: 700, color: '#1d1d1f', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {node.label || 'Details'}
            </div>
          </div>
        </div>

        <button
          onClick={onClose}
          style={{
            background: 'rgba(0, 0, 0, 0.06)',
            border: 'none',
            borderRadius: '50%',
            color: '#6e6e73',
            width: 26,
            height: 26,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            cursor: 'pointer',
          }}
        >
          <X size={14} />
        </button>
      </div>

      <div style={{ padding: 16, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 12 }}>
        {roleInfo && (
          <p style={{ fontSize: '0.82rem', color: '#3a3a3c', lineHeight: 1.5 }}>
            {roleInfo.plain}
          </p>
        )}

        {plainRule && (
          <div style={{ padding: '10px 12px', borderRadius: 10, background: 'rgba(255, 59, 48, 0.07)', fontSize: '0.8rem', color: '#1d1d1f' }}>
            {plainRule}
          </div>
        )}

        <div style={{ background: '#f5f5f7', borderRadius: 10, padding: '10px 12px', fontSize: '0.78rem' }}>
          <div style={{ color: '#6e6e73', marginBottom: 4 }}>Location</div>
          <div className="mono" style={{ color: '#1d1d1f', fontWeight: 600, wordBreak: 'break-all' }}>
            {node.file || 'Unknown'}{node.line ? ` (Line ${node.line})` : ''}
          </div>
        </div>

        {pathIds.length > 0 && (
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {pathIds.map((pId) => (
              <button
                key={pId}
                onClick={() => onSelectPath && onSelectPath(pId)}
                className="tf-btn-ghost"
                style={{ padding: '6px 12px', fontSize: '0.76rem', color: '#0071e3' }}
              >
                <Filter size={12} />
                <span>Focus {pId}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
