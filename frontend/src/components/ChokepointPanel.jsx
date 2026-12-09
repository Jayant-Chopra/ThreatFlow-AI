import React from 'react';
import { Target, ShieldCheck } from 'lucide-react';
import { buildEntityLookup } from '../services/scanUtils';

export function ChokepointPanel({ chokepoints = [], graph, analyzer, onSelectPath }) {
  const list = Array.isArray(chokepoints) ? chokepoints : [];

  if (list.length === 0) {
    return (
      <div className="tf-card" style={{ padding: 16, textAlign: 'center', color: '#6e6e73', fontSize: '0.82rem' }}>
        <ShieldCheck size={22} color="#28cd41" style={{ margin: '0 auto 6px', display: 'block' }} />
        <div style={{ fontWeight: 600, color: '#1d1d1f' }}>No Shared Bottlenecks</div>
      </div>
    );
  }

  const nodeById = new Map((graph?.nodes || []).map((n) => [n.id, n]));
  const entityById = buildEntityLookup(analyzer);

  return (
    <div
      className="tf-card"
      style={{
        padding: 15,
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
        background: 'linear-gradient(135deg, rgba(0, 113, 227, 0.06) 0%, rgba(255, 255, 255, 0.9) 65%)',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
          <span
            style={{
              width: 24,
              height: 24,
              borderRadius: 7,
              background: 'rgba(0, 113, 227, 0.12)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <Target size={14} color="#0071e3" />
          </span>
          <span style={{ fontSize: '0.84rem', fontWeight: 700, color: '#1d1d1f' }}>
            Key Fix Points ({list.length})
          </span>
        </div>
      </div>

      {list.map((cp) => {
        const gNode = nodeById.get(cp.nodeId);
        const entity = entityById.get(gNode?.data?.entityId || cp.nodeId);
        const label = gNode?.data?.label || entity?.expression || entity?.name || cp.nodeId;

        return (
          <div
            key={cp.nodeId}
            style={{
              background: 'rgba(255, 255, 255, 0.78)',
              border: '1px solid rgba(0, 0, 0, 0.06)',
              borderRadius: 12,
              padding: '10px 12px',
              display: 'flex',
              flexDirection: 'column',
              gap: 7,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <span className="mono" style={{ fontSize: '0.78rem', fontWeight: 600, color: '#1d1d1f' }}>
                {label}
              </span>
              <span style={{ fontSize: '0.7rem', fontWeight: 600, color: '#1b8a2e', background: 'rgba(40,205,65,0.14)', padding: '2px 7px', borderRadius: 999 }}>
                {cp.pathCount} paths
              </span>
            </div>

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {(cp.attackPathIds || []).map((pId) => (
                <button
                  key={pId}
                  onClick={() => onSelectPath && onSelectPath(pId)}
                  className="mono"
                  style={{
                    fontSize: '0.68rem',
                    padding: '2px 8px',
                    borderRadius: 999,
                    background: '#ffffff',
                    color: '#0071e3',
                    border: '1px solid rgba(0, 113, 227, 0.25)',
                    cursor: onSelectPath ? 'pointer' : 'default',
                  }}
                >
                  {pId}
                </button>
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}
