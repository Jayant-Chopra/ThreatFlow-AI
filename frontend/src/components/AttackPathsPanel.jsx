import React from 'react';
import { RotateCcw, ShieldCheck, AlertTriangle } from 'lucide-react';
import { SEVERITY_RANK, SEVERITY_STYLES } from '../services/scanUtils';
import { SeverityBadge } from './SeverityBadge';

export function AttackPathsPanel({
  attackPaths = [],
  standaloneFindings = [],
  unresolvedFindings = [],
  activePathId,
  onSelectPath,
}) {
  const sortedPaths = [...attackPaths].sort(
    (a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '2px 4px 4px' }}>
        <span style={{ fontSize: '0.8rem', fontWeight: 600, color: '#6e6e73' }}>
          Paths ({sortedPaths.length})
        </span>
        {activePathId && (
          <button
            onClick={() => onSelectPath(null)}
            style={{
              background: 'none',
              border: 'none',
              color: '#0071e3',
              fontSize: '0.76rem',
              fontWeight: 600,
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: 4,
            }}
          >
            <RotateCcw size={11} />
            <span>Show All</span>
          </button>
        )}
      </div>

      {sortedPaths.length === 0 ? (
        <div className="tf-card" style={{ padding: 20, textAlign: 'center', color: '#6e6e73', fontSize: '0.82rem' }}>
          <ShieldCheck size={22} color="#28cd41" style={{ margin: '0 auto 6px', display: 'block' }} />
          No flow paths found.
        </div>
      ) : (
        sortedPaths.map((path) => {
          const isActive = activePathId === path.id;
          const sev = SEVERITY_STYLES[path.severity] || SEVERITY_STYLES.HIGH;
          const routeLabel = path.route
            ? `${path.route.method} ${path.route.path || ''}`
            : path.finding?.route || 'Internal path';

          return (
            <div
              key={path.id}
              onClick={() => onSelectPath(isActive ? null : path.id)}
              className="tf-card tf-card-interactive"
              style={{
                padding: '13px 15px 13px 18px',
                cursor: 'pointer',
                position: 'relative',
                overflow: 'hidden',
                borderColor: isActive ? '#0071e3' : undefined,
                boxShadow: isActive ? '0 0 0 3px rgba(0, 113, 227, 0.16), 0 12px 28px rgba(0, 113, 227, 0.12)' : undefined,
              }}
            >
              <span
                style={{
                  position: 'absolute',
                  top: 10,
                  bottom: 10,
                  left: 0,
                  width: 3.5,
                  borderRadius: '0 4px 4px 0',
                  background: sev.dot,
                }}
              />
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <SeverityBadge severity={path.severity} compact />
                <span style={{ fontSize: '0.72rem', fontWeight: 600, color: isActive ? '#0071e3' : '#86868b' }}>
                  {path.nodeIds?.length || 0} steps
                </span>
              </div>

              <div style={{ fontSize: '0.88rem', fontWeight: 600, color: '#1d1d1f' }}>
                {path.title}
              </div>
              <div className="mono" style={{ fontSize: '0.72rem', color: '#6e6e73', marginTop: 3 }}>
                {routeLabel}
              </div>
            </div>
          );
        })
      )}

      {(standaloneFindings.length > 0 || unresolvedFindings.length > 0) && (
        <div className="tf-card" style={{ padding: 13, marginTop: 4 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.76rem', fontWeight: 600, color: '#c93400', marginBottom: 6 }}>
            <AlertTriangle size={13} />
            <span>Direct Issues ({standaloneFindings.length + unresolvedFindings.length})</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {[...standaloneFindings, ...unresolvedFindings].map((f) => (
              <div key={f.id} style={{ fontSize: '0.76rem', color: '#3a3a3c' }}>
                • {f.title} <span className="mono" style={{ color: '#86868b' }}>({f.file}:{f.line})</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
