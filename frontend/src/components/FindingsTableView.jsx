import React, { useState } from 'react';
import { Search, ShieldCheck, AlertTriangle, ChevronDown, ChevronUp } from 'lucide-react';
import { getPlainMethodLabel, getPlainRuleSummary } from '../services/scanUtils';

const SEV_STYLE = {
  CRITICAL: { dot: '#ff3b30', text: '#d70015', bg: 'rgba(255, 59, 48, 0.1)' },
  HIGH: { dot: '#ff9500', text: '#c93400', bg: 'rgba(255, 149, 0, 0.12)' },
  MEDIUM: { dot: '#ffcc00', text: '#946800', bg: 'rgba(255, 204, 0, 0.15)' },
  LOW: { dot: '#28cd41', text: '#1b8a2e', bg: 'rgba(40, 205, 65, 0.12)' },
};

export function FindingsTableView({
  findings = [],
  standaloneFindingIds = [],
  unresolvedFindingIds = [],
  coverage,
  diagnostics = [],
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);

  const standaloneSet = new Set(standaloneFindingIds);
  const unresolvedSet = new Set(unresolvedFindingIds);
  const isPartial = coverage?.status === 'PARTIAL';

  if (findings.length === 0) {
    return (
      <div style={{ padding: '48px 24px', display: 'flex', justifyContent: 'center' }}>
        <div className="tf-card" style={{ maxWidth: 440, width: '100%', padding: 36, textAlign: 'center' }}>
          {isPartial ? (
            <AlertTriangle size={32} color="#ff9500" style={{ margin: '0 auto 10px' }} />
          ) : (
            <ShieldCheck size={32} color="#28cd41" style={{ margin: '0 auto 10px' }} />
          )}
          <h3 style={{ fontSize: '1.1rem', fontWeight: 700, color: '#1d1d1f' }}>
            {isPartial ? 'Scan Incomplete' : '0 Security Issues'}
          </h3>
          <p style={{ fontSize: '0.88rem', color: '#6e6e73', marginTop: 6 }}>
            {isPartial
              ? `${diagnostics.length} file(s) had syntax errors.`
              : 'All evaluated code checks passed cleanly.'}
          </p>
        </div>
      </div>
    );
  }

  const filtered = findings.filter((f) => {
    const q = searchTerm.toLowerCase();
    const matchesSearch =
      !q ||
      (f.title || '').toLowerCase().includes(q) ||
      (f.file || '').toLowerCase().includes(q) ||
      (f.type || '').toLowerCase().includes(q);
    const matchesSev = filterSeverity === 'ALL' || f.severity === filterSeverity;
    return matchesSearch && matchesSev;
  });

  return (
    <div style={{ padding: '28px 24px', display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <h2 style={{ fontSize: '1.2rem', fontWeight: 700, color: '#1d1d1f' }}>
          All Issues ({filtered.length})
        </h2>

        <div style={{ display: 'flex', gap: 10 }}>
          <div style={{ position: 'relative' }}>
            <Search size={14} color="#86868b" style={{ position: 'absolute', left: 12, top: 11 }} />
            <input
              type="text"
              placeholder="Search issues..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{
                background: '#ffffff',
                border: '1px solid rgba(0, 0, 0, 0.09)',
                borderRadius: 999,
                padding: '7px 14px 7px 34px',
                color: '#1d1d1f',
                fontSize: '0.84rem',
                outline: 'none',
                width: 210,
              }}
            />
          </div>

          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            style={{
              background: '#ffffff',
              border: '1px solid rgba(0, 0, 0, 0.09)',
              borderRadius: 999,
              padding: '7px 14px',
              color: '#1d1d1f',
              fontSize: '0.84rem',
              outline: 'none',
            }}
          >
            <option value="ALL">All Risk Levels</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {filtered.length === 0 ? (
          <div className="tf-card" style={{ padding: 28, textAlign: 'center', color: '#86868b' }}>
            No matching issues.
          </div>
        ) : (
          filtered.map((f) => {
            const sev = SEV_STYLE[f.severity] || SEV_STYLE.HIGH;
            const isOpen = expandedId === f.id;
            const isStandalone = standaloneSet.has(f.id) || f.flow === null;
            const isUnresolved = unresolvedSet.has(f.id);
            const plainRule = getPlainRuleSummary(f.type);
            const method = getPlainMethodLabel(f.detectionMethod).short;

            return (
              <div
                key={f.id}
                className="tf-card tf-card-interactive"
                style={{ padding: '16px 20px', cursor: 'pointer' }}
                onClick={() => setExpandedId(isOpen ? null : f.id)}
              >
                <div style={{ display: 'grid', gridTemplateColumns: '110px 1fr auto auto', alignItems: 'center', gap: 16 }}>
                  <span
                    style={{
                      fontSize: '0.72rem',
                      fontWeight: 700,
                      padding: '4px 10px',
                      borderRadius: 999,
                      background: sev.bg,
                      color: sev.text,
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                      width: 'fit-content',
                    }}
                  >
                    <span style={{ width: 6, height: 6, borderRadius: '50%', background: sev.dot }} />
                    {f.severity}
                  </span>

                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: '0.94rem', color: '#1d1d1f' }}>{f.title}</div>
                    <div className="mono" style={{ fontSize: '0.76rem', color: '#86868b' }}>
                      {f.file}:{f.line}
                      {f.route ? ` • ${f.route}` : ''}
                    </div>
                  </div>

                  <span style={{ fontSize: '0.76rem', color: '#6e6e73', padding: '4px 10px', borderRadius: 999, background: '#f2f2f7' }}>
                    {isUnresolved ? 'Partial Trace' : isStandalone ? 'Setting / Pattern' : 'Data Flow'}
                  </span>

                  {isOpen ? <ChevronUp size={17} color="#86868b" /> : <ChevronDown size={17} color="#86868b" />}
                </div>

                {isOpen && (
                  <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid rgba(0, 0, 0, 0.07)', display: 'flex', flexDirection: 'column', gap: 10 }}>
                    {plainRule && (
                      <p style={{ fontSize: '0.88rem', color: '#3a3a3c', lineHeight: 1.55 }}>{plainRule}</p>
                    )}

                    <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: '0.78rem', color: '#6e6e73' }}>
                      <span>Check: <strong style={{ color: '#1d1d1f' }}>{method}</strong></span>
                      <span>Confidence: <strong style={{ color: '#1d1d1f' }}>{f.confidence}</strong></span>
                      {f.cweIds?.length > 0 && <span>CWE: <code className="mono">{f.cweIds.join(', ')}</code></span>}
                      {f.source && <span>Input: <code className="mono" style={{ color: '#c93400' }}>{f.source}</code></span>}
                      {f.sink && <span>Target: <code className="mono" style={{ color: '#d70015' }}>{f.sink}</code></span>}
                    </div>

                    <div
                      className="mono"
                      style={{
                        fontSize: '0.78rem',
                        color: '#1d1d1f',
                        background: '#f5f5f7',
                        padding: '10px 12px',
                        borderRadius: 10,
                      }}
                    >
                      {f.evidence}
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
