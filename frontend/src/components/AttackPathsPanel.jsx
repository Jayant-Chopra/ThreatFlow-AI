import React from 'react';
import { RotateCcw, ShieldCheck, AlertTriangle } from 'lucide-react';

const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

const SEV_STYLE = {
  CRITICAL: { text: '#d70015', bg: 'rgba(255, 59, 48, 0.1)', border: '#ff3b30' },
  HIGH: { text: '#c93400', bg: 'rgba(255, 149, 0, 0.12)', border: '#ff9500' },
  MEDIUM: { text: '#946800', bg: 'rgba(255, 204, 0, 0.15)', border: '#ffcc00' },
  LOW: { text: '#1b8a2e', bg: 'rgba(40, 205, 65, 0.12)', border: '#28cd41' },
};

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
          const sev = SEV_STYLE[path.severity] || SEV_STYLE.HIGH;
          const routeLabel = path.route
            ? `${path.route.method} ${path.route.path || ''}`
            : path.finding?.route || 'Internal path';

          return (
            <div
              key={path.id}
              onClick={() => onSelectPath(isActive ? null : path.id)}
              className="tf-card tf-card-interactive"
              style={{
                padding: '13px 15px',
                cursor: 'pointer',
                borderColor: isActive ? '#0071e3' : undefined,
                boxShadow: isActive ? '0 0 0 3px rgba(0, 113, 227, 0.14)' : undefined,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span
                  style={{
                    fontSize: '0.68rem',
                    fontWeight: 700,
                    padding: '2px 8px',
                    borderRadius: 999,
                    color: sev.text,
                    background: sev.bg,
                  }}
                >
                  {path.severity}
                </span>
                <span style={{ fontSize: '0.72rem', color: '#86868b' }}>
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
