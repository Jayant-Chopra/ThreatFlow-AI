import React, { useMemo } from 'react';
import { Globe, ShieldCheck, AlertTriangle, Shield, GitFork } from 'lucide-react';

export function RoutePostureMatrix({
  analyzer,
  findings = [],
  attackPaths = [],
  onSelectPath,
  onSelectTab,
}) {
  const routes = useMemo(() => analyzer?.routes || [], [analyzer]);
  const enabledRules = useMemo(() => analyzer?.coverage?.enabledRuleIds || [], [analyzer]);

  const routeRows = useMemo(() => {
    return routes.map((r) => {
      const fullRoute = `${r.method || 'ALL'} ${r.path || ''}`.trim();
      const matchedFindings = findings.filter(
        (f) => f.route === fullRoute || f.route === r.path || (r.file && f.file === r.file && r.path && f.route?.includes(r.path))
      );
      const matchedPath = attackPaths.find(
        (p) => p.routeId === r.id || matchedFindings.some((mf) => mf.id === p.findingId)
      );
      return {
        ...r,
        fullRoute,
        findingCount: matchedFindings.length,
        highestSeverity: matchedFindings[0]?.severity || null,
        pathId: matchedPath?.id || null,
      };
    });
  }, [routes, findings, attackPaths]);

  const cweBreakdown = useMemo(() => {
    const counts = new Map();
    for (const f of findings) {
      const cwes = f.cweIds?.length > 0 ? f.cweIds : [f.type || 'UNCLASSIFIED'];
      for (const cwe of cwes) {
        counts.set(cwe, (counts.get(cwe) || 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .map(([cwe, count]) => ({ cwe, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);
  }, [findings]);

  const maxCweCount = cweBreakdown[0]?.count || 1;

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 14 }}>
      {/* Left: Endpoint Exposure Posture */}
      <div className="tf-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ width: 26, height: 26, borderRadius: 7, background: 'rgba(124, 58, 237, 0.1)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center' }}>
              <Globe size={14} color="#7c3aed" />
            </span>
            <div>
              <div style={{ fontSize: '0.84rem', fontWeight: 700, color: '#0f172a' }}>Endpoint Exposure Matrix</div>
              <div style={{ fontSize: '0.72rem', color: '#64748b' }}>Mapped HTTP handlers vs. detected risks</div>
            </div>
          </div>
          <span className="tabular-nums" style={{ fontSize: '0.72rem', fontWeight: 700, color: '#475569', background: '#f1f5f9', padding: '3px 8px', borderRadius: 6 }}>
            {routeRows.length} Routes
          </span>
        </div>

        {routeRows.length === 0 ? (
          <div style={{ padding: '18px 12px', textAlign: 'center', fontSize: '0.8rem', color: '#64748b', background: '#f8fafc', borderRadius: 8, border: '1px dashed rgba(15, 23, 42, 0.1)' }}>
            No HTTP route handlers discovered in this project.
          </div>
        ) : (
          <div style={{ border: '1px solid rgba(15, 23, 42, 0.08)', borderRadius: 9, overflow: 'hidden' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.77rem' }}>
              <thead>
                <tr style={{ background: '#f8fafc', borderBottom: '1px solid rgba(15, 23, 42, 0.08)', textAlign: 'left', color: '#64748b' }}>
                  <th style={{ padding: '7px 10px', fontWeight: 700, fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Route</th>
                  <th style={{ padding: '7px 10px', fontWeight: 700, fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Source File</th>
                  <th style={{ padding: '7px 10px', fontWeight: 700, fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.05em', textAlign: 'right' }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {routeRows.slice(0, 6).map((r) => (
                  <tr key={r.id || r.fullRoute} className="tf-table-row" style={{ borderBottom: '1px solid rgba(15, 23, 42, 0.05)' }}>
                    <td style={{ padding: '8px 10px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span
                          className="mono"
                          style={{
                            fontSize: '0.66rem',
                            fontWeight: 700,
                            padding: '2px 6px',
                            borderRadius: 4,
                            background: 'rgba(37, 99, 235, 0.1)',
                            color: '#1d4ed8',
                          }}
                        >
                          {r.method || 'HTTP'}
                        </span>
                        <span className="mono" style={{ fontWeight: 600, color: '#0f172a' }}>{r.path}</span>
                      </div>
                    </td>
                    <td className="mono" style={{ padding: '8px 10px', color: '#64748b', fontSize: '0.72rem' }}>
                      {r.file ? `${r.file}${r.line ? `:${r.line}` : ''}` : '—'}
                    </td>
                    <td style={{ padding: '8px 10px', textAlign: 'right' }}>
                      {r.findingCount > 0 ? (
                        <button
                          type="button"
                          onClick={() => (r.pathId && onSelectPath ? onSelectPath(r.pathId) : onSelectTab?.('table'))}
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 4,
                            fontSize: '0.7rem',
                            fontWeight: 700,
                            padding: '2px 8px',
                            borderRadius: 6,
                            border: '1px solid rgba(220, 38, 38, 0.25)',
                            background: 'rgba(220, 38, 38, 0.08)',
                            color: '#dc2626',
                            cursor: 'pointer',
                          }}
                        >
                          <AlertTriangle size={11} />
                          <span className="tabular-nums">{r.findingCount} Exposed</span>
                          {r.pathId && <GitFork size={10} />}
                        </button>
                      ) : (
                        <span
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 4,
                            fontSize: '0.7rem',
                            fontWeight: 600,
                            padding: '2px 8px',
                            borderRadius: 6,
                            background: 'rgba(22, 163, 74, 0.1)',
                            color: '#15803d',
                          }}
                        >
                          <ShieldCheck size={11} />
                          <span>Clean</span>
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Right: CWE Breakdown & Rule Coverage */}
      <div className="tf-card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 12 }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ width: 26, height: 26, borderRadius: 7, background: 'rgba(37, 99, 235, 0.1)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center' }}>
                <Shield size={14} color="#2563eb" />
              </span>
              <div>
                <div style={{ fontSize: '0.84rem', fontWeight: 700, color: '#0f172a' }}>CWE & Rule Posture</div>
                <div style={{ fontSize: '0.72rem', color: '#64748b' }}>Findings by weakness classification & active rules</div>
              </div>
            </div>
            <span className="tabular-nums" style={{ fontSize: '0.72rem', fontWeight: 700, color: '#15803d', background: 'rgba(22, 163, 74, 0.1)', padding: '3px 8px', borderRadius: 6 }}>
              {enabledRules.length} Rules Active
            </span>
          </div>

          {cweBreakdown.length === 0 ? (
            <div style={{ padding: '14px 12px', textAlign: 'center', fontSize: '0.8rem', color: '#15803d', background: 'rgba(22, 163, 74, 0.06)', borderRadius: 8 }}>
              Zero CWE weaknesses reported in this scan.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {cweBreakdown.map((item) => (
                <div key={item.cwe} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span className="mono" style={{ width: 104, fontSize: '0.72rem', fontWeight: 600, color: '#0f172a', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {item.cwe}
                  </span>
                  <div style={{ flex: 1, height: 6, borderRadius: 999, background: 'rgba(15, 23, 42, 0.07)', overflow: 'hidden' }}>
                    <div
                      style={{
                        width: `${Math.round((item.count / maxCweCount) * 100)}%`,
                        height: '100%',
                        borderRadius: 999,
                        background: 'linear-gradient(90deg, #2563eb, #7c3aed)',
                      }}
                    />
                  </div>
                  <span className="tabular-nums mono" style={{ width: 24, textAlign: 'right', fontSize: '0.73rem', fontWeight: 700, color: '#475569' }}>
                    {item.count}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {enabledRules.length > 0 && (
          <div style={{ paddingTop: 10, borderTop: '1px solid rgba(15, 23, 42, 0.07)', display: 'flex', alignItems: 'center', gap: 5, flexWrap: 'wrap' }}>
            <span className="tf-section-label" style={{ marginRight: 4 }}>Evaluated:</span>
            {enabledRules.slice(0, 6).map((rule) => (
              <span
                key={rule}
                className="mono"
                style={{
                  fontSize: '0.66rem',
                  fontWeight: 600,
                  padding: '2px 6px',
                  borderRadius: 5,
                  background: '#f1f5f9',
                  color: '#475569',
                  border: '1px solid rgba(15, 23, 42, 0.06)',
                }}
              >
                {rule}
              </span>
            ))}
            {enabledRules.length > 6 && (
              <span style={{ fontSize: '0.68rem', fontWeight: 600, color: '#64748b' }}>
                +{enabledRules.length - 6} more
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
