import React, { useMemo, useState } from 'react';
import {
  Search,
  ShieldCheck,
  AlertTriangle,
  GitFork,
  X,
  FileDown,
  Sparkles,
  ArrowRight,
  ChevronRight,
} from 'lucide-react';
import {
  SEVERITY_ORDER,
  SEVERITY_RANK,
  getCoverageBannerState,
  getPlainMethodLabel,
  getPlainRuleSummary,
} from '../services/scanUtils';
import { exportFindingsCsv } from '../services/reportExport';
import { SeverityBadge } from './SeverityBadge';

export function FindingsTableView({
  findings = [],
  standaloneFindingIds = [],
  unresolvedFindingIds = [],
  attackPaths = [],
  selectedFindingId,
  onSelectFindingId,
  onSelectPath,
  onOpenAiTab,
  coverage,
  diagnostics = [],
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('ALL');
  const [filterTrace, setFilterTrace] = useState('ALL');
  const [sortBy, setSortBy] = useState('SEVERITY');

  const standaloneSet = useMemo(() => new Set(standaloneFindingIds), [standaloneFindingIds]);
  const unresolvedSet = useMemo(() => new Set(unresolvedFindingIds), [unresolvedFindingIds]);

  const pathByFindingId = useMemo(() => {
    const map = new Map();
    for (const p of attackPaths) {
      if (p.findingId && !map.has(p.findingId)) {
        map.set(p.findingId, p.id);
      }
    }
    return map;
  }, [attackPaths]);

  const severityCounts = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const f of findings) {
      if (Object.hasOwn(counts, f.severity)) {
        counts[f.severity] += 1;
      }
    }
    return counts;
  }, [findings]);

  const filtered = useMemo(() => {
    const q = searchTerm.toLowerCase();
    const rows = findings.filter((f) => {
      const matchesSearch =
        !q ||
        (f.title || '').toLowerCase().includes(q) ||
        (f.file || '').toLowerCase().includes(q) ||
        (f.type || '').toLowerCase().includes(q) ||
        (f.route || '').toLowerCase().includes(q) ||
        (f.cweIds || []).some((c) => c.toLowerCase().includes(q));
      const matchesSev = filterSeverity === 'ALL' || f.severity === filterSeverity;

      const isStandalone = standaloneSet.has(f.id) || f.flow === null;
      const isUnresolved = unresolvedSet.has(f.id);
      const traceType = isUnresolved ? 'UNRESOLVED' : isStandalone ? 'STANDALONE' : 'FLOW';
      const matchesTrace = filterTrace === 'ALL' || traceType === filterTrace;

      return matchesSearch && matchesSev && matchesTrace;
    });

    return [...rows].sort((a, b) => {
      if (sortBy === 'FILE') {
        return String(a.file || '').localeCompare(String(b.file || '')) || (a.line || 0) - (b.line || 0);
      }
      return (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    });
  }, [findings, searchTerm, filterSeverity, filterTrace, sortBy, standaloneSet, unresolvedSet]);

  const inspectedFinding = useMemo(() => {
    if (!selectedFindingId) return null;
    return filtered.find((f) => f.id === selectedFindingId) || findings.find((f) => f.id === selectedFindingId) || null;
  }, [selectedFindingId, filtered, findings]);

  const isPartial = coverage?.status === 'PARTIAL';
  const coverageInfo = getCoverageBannerState({ coverage, diagnostics });

  if (findings.length === 0) {
    return (
      <div style={{ padding: '48px 24px', display: 'flex', justifyContent: 'center' }}>
        <div className="tf-card" style={{ maxWidth: 460, width: '100%', padding: 40, textAlign: 'center' }}>
          {isPartial ? (
            <AlertTriangle size={34} color="#d97706" style={{ margin: '0 auto 12px' }} />
          ) : (
            <ShieldCheck size={34} color="#16a34a" style={{ margin: '0 auto 12px' }} />
          )}
          <h3 style={{ fontSize: '1.1rem', fontWeight: 700, color: '#0f172a' }}>
            {isPartial ? 'Scan Incomplete' : '0 Security Vulnerabilities'}
          </h3>
          <p style={{ fontSize: '0.86rem', color: '#475569', marginTop: 6, lineHeight: 1.55 }}>
            {isPartial
              ? coverageInfo?.heading || `${diagnostics.length} diagnostic(s) reported during analysis.`
              : 'All evaluated code checks passed cleanly.'}
          </p>
        </div>
      </div>
    );
  }

  const totalCount = findings.length || 1;
  const inspectedPlainRule = inspectedFinding ? getPlainRuleSummary(inspectedFinding.type) : null;
  const inspectedMethod = inspectedFinding ? getPlainMethodLabel(inspectedFinding.detectionMethod) : null;
  const inspectedPathId = inspectedFinding ? pathByFindingId.get(inspectedFinding.id) : null;

  return (
    <div className="tf-fade-in" style={{ padding: '22px 24px 36px', display: 'flex', flexDirection: 'column', gap: 14 }}>
      {/* Severity KPI Filter Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 10 }}>
        {SEVERITY_ORDER.map((sev) => {
          const count = severityCounts[sev.key] || 0;
          const isSelected = filterSeverity === sev.key;
          const pct = Math.round((count / totalCount) * 100);

          return (
            <button
              key={sev.key}
              type="button"
              onClick={() => setFilterSeverity(isSelected ? 'ALL' : sev.key)}
              className="tf-card tf-card-interactive tabular-nums"
              style={{
                padding: '12px 14px',
                textAlign: 'left',
                cursor: 'pointer',
                borderColor: isSelected ? sev.dot : undefined,
                boxShadow: isSelected ? `0 0 0 2px ${sev.dot}2a` : undefined,
                display: 'flex',
                flexDirection: 'column',
                gap: 7,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span
                  style={{
                    fontSize: '0.68rem',
                    fontWeight: 700,
                    padding: '2px 8px',
                    borderRadius: 5,
                    background: sev.bg,
                    color: sev.text,
                  }}
                >
                  {sev.label}
                </span>
                <span style={{ fontSize: '1.28rem', fontWeight: 700, color: '#0f172a', lineHeight: 1 }}>
                  {count}
                </span>
              </div>
              <div style={{ height: 4, borderRadius: 999, background: 'rgba(15, 23, 42, 0.06)', overflow: 'hidden' }}>
                <div
                  style={{
                    width: `${count > 0 ? Math.max(8, pct) : 0}%`,
                    height: '100%',
                    borderRadius: 999,
                    background: sev.dot,
                    transition: 'width 0.4s cubic-bezier(0.22, 1, 0.36, 1)',
                  }}
                />
              </div>
            </button>
          );
        })}
      </div>

      {/* Filter, Search & Export Toolbar */}
      <div
        className="tf-card"
        style={{
          padding: '11px 14px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 10,
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span className="tabular-nums" style={{ fontSize: '0.88rem', fontWeight: 700, color: '#0f172a' }}>
            Vulnerabilities ({filtered.length})
          </span>

          <div style={{ display: 'flex', gap: 3, background: '#f1f5f9', padding: 3, borderRadius: 8, border: '1px solid rgba(15, 23, 42, 0.06)' }}>
            {[
              { id: 'ALL', label: 'All' },
              { id: 'FLOW', label: 'Data Flow' },
              { id: 'STANDALONE', label: 'Direct Rule' },
              { id: 'UNRESOLVED', label: 'Partial' },
            ].map((t) => {
              const active = filterTrace === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setFilterTrace(t.id)}
                  style={{
                    padding: '4px 10px',
                    borderRadius: 6,
                    border: 'none',
                    fontSize: '0.73rem',
                    fontWeight: 600,
                    cursor: 'pointer',
                    background: active ? '#ffffff' : 'transparent',
                    color: active ? '#0f172a' : '#64748b',
                    boxShadow: active ? '0 1px 3px rgba(15, 23, 42, 0.09)' : 'none',
                  }}
                >
                  {t.label}
                </button>
              );
            })}
          </div>
        </div>

        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <div style={{ position: 'relative' }}>
            <Search size={13} color="#64748b" style={{ position: 'absolute', left: 10, top: 9 }} />
            <input
              type="text"
              placeholder="Filter by title, file, CWE..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{
                background: '#ffffff',
                border: '1px solid rgba(15, 23, 42, 0.12)',
                borderRadius: 8,
                padding: '6px 26px 6px 30px',
                color: '#0f172a',
                fontSize: '0.79rem',
                outline: 'none',
                width: 215,
              }}
            />
            {searchTerm && (
              <button
                type="button"
                onClick={() => setSearchTerm('')}
                style={{
                  position: 'absolute',
                  right: 6,
                  top: 6,
                  width: 18,
                  height: 18,
                  borderRadius: '50%',
                  border: 'none',
                  background: 'rgba(15, 23, 42, 0.08)',
                  color: '#475569',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  cursor: 'pointer',
                }}
              >
                <X size={10} />
              </button>
            )}
          </div>

          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            style={{
              background: '#ffffff',
              border: '1px solid rgba(15, 23, 42, 0.12)',
              borderRadius: 8,
              padding: '6px 10px',
              color: '#0f172a',
              fontSize: '0.78rem',
              fontWeight: 500,
              outline: 'none',
              cursor: 'pointer',
            }}
          >
            <option value="SEVERITY">Sort: Severity</option>
            <option value="FILE">Sort: File Path</option>
          </select>

          <button
            type="button"
            className="tf-btn-ghost"
            onClick={() => exportFindingsCsv(filtered)}
            disabled={filtered.length === 0}
            title="Export filtered rows to CSV"
          >
            <FileDown size={13} />
            <span>CSV</span>
          </button>
        </div>
      </div>

      {/* Split-Pane Enterprise Data Grid + Triage Inspector */}
      <div
        className={inspectedFinding ? 'tf-split-triage-grid' : undefined}
        style={
          inspectedFinding
            ? undefined
            : { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 14, alignItems: 'start' }
        }
      >
        {/* Data Table */}
        <div className="tf-card" style={{ overflow: 'hidden' }}>
          {filtered.length === 0 ? (
            <div style={{ padding: 36, textAlign: 'center', color: '#64748b', fontSize: '0.84rem' }}>
              No matching findings for the active filters.
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
                <thead>
                  <tr style={{ background: '#f8fafc', borderBottom: '1px solid rgba(15, 23, 42, 0.08)', textAlign: 'left', color: '#64748b' }}>
                    <th style={{ padding: '9px 14px', fontSize: '0.67rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em' }}>Severity</th>
                    <th style={{ padding: '9px 14px', fontSize: '0.67rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em' }}>Vulnerability</th>
                    <th style={{ padding: '9px 14px', fontSize: '0.67rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em' }}>Location</th>
                    <th style={{ padding: '9px 14px', fontSize: '0.67rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em' }}>Trace</th>
                    <th style={{ padding: '9px 14px', fontSize: '0.67rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em' }}>CWE</th>
                    <th style={{ padding: '9px 14px', width: 32 }}></th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((f) => {
                    const isSelected = inspectedFinding?.id === f.id;
                    const isStandalone = standaloneSet.has(f.id) || f.flow === null;
                    const isUnresolved = unresolvedSet.has(f.id);

                    return (
                      <tr
                        key={f.id}
                        className="tf-table-row"
                        onClick={() => onSelectFindingId?.(isSelected ? null : f.id)}
                        style={{
                          cursor: 'pointer',
                          borderBottom: '1px solid rgba(15, 23, 42, 0.06)',
                          background: isSelected ? 'rgba(37, 99, 235, 0.075)' : undefined,
                        }}
                      >
                        <td style={{ padding: '10px 14px', whiteSpace: 'nowrap' }}>
                          <SeverityBadge severity={f.severity} compact />
                        </td>
                        <td style={{ padding: '10px 14px' }}>
                          <div style={{ fontWeight: 600, color: '#0f172a' }}>{f.title}</div>
                          {f.route && (
                            <div className="mono" style={{ fontSize: '0.7rem', color: '#7c3aed', marginTop: 1 }}>
                              {f.route}
                            </div>
                          )}
                        </td>
                        <td className="mono tabular-nums" style={{ padding: '10px 14px', fontSize: '0.74rem', color: '#475569', whiteSpace: 'nowrap' }}>
                          {f.file}:{f.line}
                        </td>
                        <td style={{ padding: '10px 14px', whiteSpace: 'nowrap' }}>
                          <span
                            style={{
                              fontSize: '0.7rem',
                              fontWeight: 600,
                              padding: '2px 8px',
                              borderRadius: 5,
                              background: '#f1f5f9',
                              color: '#475569',
                            }}
                          >
                            {isUnresolved ? 'Partial Trace' : isStandalone ? 'Direct Rule' : 'Data Flow'}
                          </span>
                        </td>
                        <td className="mono" style={{ padding: '10px 14px', fontSize: '0.72rem', color: '#64748b', whiteSpace: 'nowrap' }}>
                          {f.cweIds?.[0] || '—'}
                        </td>
                        <td style={{ padding: '10px 14px', textAlign: 'right' }}>
                          <ChevronRight size={14} color={isSelected ? '#2563eb' : '#94a3b8'} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Split Inspector Drawer */}
        {inspectedFinding && (
          <div
            className="tf-card tf-slide-in-right"
            style={{
              padding: 18,
              display: 'flex',
              flexDirection: 'column',
              gap: 14,
              position: 'sticky',
              top: 16,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <SeverityBadge severity={inspectedFinding.severity} />
                <span className="mono" style={{ fontSize: '0.7rem', fontWeight: 600, color: '#64748b', background: '#f1f5f9', padding: '3px 7px', borderRadius: 5 }}>
                  {inspectedFinding.type}
                </span>
              </div>
              <button
                type="button"
                onClick={() => onSelectFindingId?.(null)}
                style={{
                  border: 'none',
                  background: 'rgba(15, 23, 42, 0.06)',
                  borderRadius: 6,
                  width: 24,
                  height: 24,
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: '#475569',
                  cursor: 'pointer',
                }}
              >
                <X size={13} />
              </button>
            </div>

            <div>
              <h3 style={{ fontSize: '0.98rem', fontWeight: 700, color: '#0f172a', lineHeight: 1.35 }}>
                {inspectedFinding.title}
              </h3>
              <div className="mono tabular-nums" style={{ fontSize: '0.74rem', color: '#64748b', marginTop: 4 }}>
                {inspectedFinding.file}:{inspectedFinding.line}
                {inspectedFinding.route ? ` • ${inspectedFinding.route}` : ''}
              </div>
            </div>

            {inspectedPlainRule && (
              <p style={{ fontSize: '0.82rem', color: '#334155', lineHeight: 1.55, background: '#f8fafc', padding: '10px 12px', borderRadius: 8, border: '1px solid rgba(15, 23, 42, 0.06)' }}>
                {inspectedPlainRule}
              </p>
            )}

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: '0.74rem' }}>
              <div style={{ background: '#f8fafc', padding: '8px 10px', borderRadius: 8, border: '1px solid rgba(15, 23, 42, 0.06)' }}>
                <div className="tf-section-label">Method</div>
                <div style={{ fontWeight: 600, color: '#0f172a', marginTop: 2 }}>{inspectedMethod?.short}</div>
              </div>
              <div style={{ background: '#f8fafc', padding: '8px 10px', borderRadius: 8, border: '1px solid rgba(15, 23, 42, 0.06)' }}>
                <div className="tf-section-label">Confidence</div>
                <div style={{ fontWeight: 600, color: '#0f172a', marginTop: 2 }}>{inspectedFinding.confidence || '—'}</div>
              </div>
            </div>

            {(inspectedFinding.source || inspectedFinding.sink) && (
              <div style={{ background: 'rgba(220, 38, 38, 0.045)', border: '1px solid rgba(220, 38, 38, 0.16)', borderRadius: 8, padding: '9px 11px', display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', fontSize: '0.73rem' }}>
                {inspectedFinding.source && <code className="mono" style={{ color: '#b45309', fontWeight: 600 }}>{inspectedFinding.source}</code>}
                {inspectedFinding.source && inspectedFinding.sink && <ArrowRight size={12} color="#94a3b8" />}
                {inspectedFinding.sink && <code className="mono" style={{ color: '#dc2626', fontWeight: 600 }}>{inspectedFinding.sink}</code>}
              </div>
            )}

            <div style={{ borderRadius: 9, overflow: 'hidden', border: '1px solid rgba(15, 23, 42, 0.12)', background: '#0f172a' }}>
              <div style={{ padding: '6px 11px', background: 'rgba(255, 255, 255, 0.06)', borderBottom: '1px solid rgba(255, 255, 255, 0.08)', display: 'flex', justifyContent: 'space-between', fontSize: '0.68rem', color: '#94a3b8' }}>
                <span className="mono">{inspectedFinding.file}</span>
                <span className="mono tabular-nums">Line {inspectedFinding.line}</span>
              </div>
              <pre className="mono" style={{ fontSize: '0.75rem', color: '#e2e8f0', padding: '11px 12px', overflowX: 'auto', margin: 0 }}>
                {inspectedFinding.evidence}
              </pre>
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {inspectedPathId && onSelectPath && (
                <button
                  type="button"
                  className="tf-btn-primary"
                  style={{ flex: 1 }}
                  onClick={() => onSelectPath(inspectedPathId)}
                >
                  <GitFork size={13} />
                  <span>Attack Graph</span>
                </button>
              )}
              {onOpenAiTab && (
                <button
                  type="button"
                  className="tf-btn-ghost"
                  style={{ flex: 1 }}
                  onClick={onOpenAiTab}
                >
                  <Sparkles size={13} color="#2563eb" />
                  <span>AI Fix Guide</span>
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
