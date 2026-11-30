import React, { useState } from 'react';
import {
  ArrowRight,
  GitFork,
  ChevronDown,
  ChevronUp,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { getPlainRuleSummary } from '../services/scanUtils';

const SEV_STYLE = {
  CRITICAL: { dot: '#ff3b30', text: '#d70015', bg: 'rgba(255, 59, 48, 0.1)' },
  HIGH: { dot: '#ff9500', text: '#c93400', bg: 'rgba(255, 149, 0, 0.12)' },
  MEDIUM: { dot: '#ffcc00', text: '#946800', bg: 'rgba(255, 204, 0, 0.15)' },
  LOW: { dot: '#28cd41', text: '#1b8a2e', bg: 'rgba(40, 205, 65, 0.12)' },
};

export function AttackStoryFlow({
  attackPaths = [],
  standaloneFindings = [],
  unresolvedFindings = [],
  onSelectPath,
  aiOutput,
  onOpenAiTab,
}) {
  const [expandedId, setExpandedId] = useState(null);

  if (!attackPaths.length && !standaloneFindings.length && !unresolvedFindings.length) {
    return (
      <div className="tf-card" style={{ padding: 40, textAlign: 'center' }}>
        <ShieldCheck size={34} color="#28cd41" style={{ margin: '0 auto 10px' }} />
        <div style={{ fontSize: '1.05rem', fontWeight: 600, color: '#1d1d1f' }}>All Clear</div>
        <p style={{ fontSize: '0.88rem', color: '#6e6e73', marginTop: 4 }}>
          No security risks found in this scan.
        </p>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {attackPaths.map((path) => {
        const sev = SEV_STYLE[path.severity] || SEV_STYLE.HIGH;
        const isOpen = expandedId === path.id;
        const plainRule = getPlainRuleSummary(path.vulnerabilityType);
        const insight = (aiOutput?.insights || []).find((i) => i.findingId === path.findingId);
        const routeText = path.route
          ? `${path.route.method} ${path.route.path || ''}`
          : path.finding?.route || null;

        const keySteps = [
          routeText,
          path.finding?.source,
          path.finding?.sink,
        ].filter(Boolean);

        return (
          <div
            key={path.id}
            className="tf-card tf-card-interactive"
            style={{ padding: '18px 22px', cursor: 'pointer' }}
            onClick={() => setExpandedId(isOpen ? null : path.id)}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 220 }}>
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
                  }}
                >
                  <span style={{ width: 6, height: 6, borderRadius: '50%', background: sev.dot }} />
                  {path.severity}
                </span>

                <div>
                  <div style={{ fontSize: '0.96rem', fontWeight: 600, color: '#1d1d1f' }}>
                    {path.title}
                  </div>
                  {path.finding?.file && (
                    <div className="mono" style={{ fontSize: '0.76rem', color: '#86868b' }}>
                      {path.finding.file}:{path.finding.line}
                    </div>
                  )}
                </div>
              </div>

              {keySteps.length > 0 && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  {keySteps.map((label, i) => (
                    <React.Fragment key={`${path.id}-mini-${i}`}>
                      <span
                        className="mono"
                        style={{
                          fontSize: '0.76rem',
                          padding: '4px 10px',
                          borderRadius: 8,
                          background: '#f5f5f7',
                          border: '1px solid rgba(0, 0, 0, 0.06)',
                          color: i === keySteps.length - 1 ? '#d70015' : '#1d1d1f',
                          fontWeight: 500,
                        }}
                      >
                        {label}
                      </span>
                      {i < keySteps.length - 1 && <ArrowRight size={13} color="#aeaeb2" />}
                    </React.Fragment>
                  ))}
                </div>
              )}

              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <button
                  className="tf-btn-ghost"
                  style={{ padding: '6px 12px', fontSize: '0.78rem' }}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (onSelectPath) onSelectPath(path.id);
                  }}
                >
                  <GitFork size={13} />
                  <span>Map</span>
                </button>
                {isOpen ? <ChevronUp size={18} color="#86868b" /> : <ChevronDown size={18} color="#86868b" />}
              </div>
            </div>

            {isOpen && (
              <div style={{ marginTop: 16, paddingTop: 14, borderTop: '1px solid rgba(0, 0, 0, 0.07)', display: 'flex', flexDirection: 'column', gap: 10 }}>
                <p style={{ fontSize: '0.88rem', color: '#3a3a3c', lineHeight: 1.6 }}>
                  {plainRule || path.evidence}
                </p>
                {insight?.remediation?.summary && (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, padding: '10px 14px', borderRadius: 10, background: 'rgba(0, 113, 227, 0.06)', fontSize: '0.82rem', color: '#1d1d1f' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <Sparkles size={14} color="#0071e3" />
                      <span>{insight.remediation.summary}</span>
                    </span>
                    {onOpenAiTab && (
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenAiTab();
                        }}
                        style={{ background: 'none', border: 'none', color: '#0071e3', fontWeight: 600, fontSize: '0.8rem', cursor: 'pointer' }}
                      >
                        See Fix →
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}

      {standaloneFindings.map((f) => {
        const sev = SEV_STYLE[f.severity] || SEV_STYLE.HIGH;
        const isOpen = expandedId === f.id;
        const plainRule = getPlainRuleSummary(f.type);

        return (
          <div
            key={f.id}
            className="tf-card tf-card-interactive"
            style={{ padding: '18px 22px', cursor: 'pointer' }}
            onClick={() => setExpandedId(isOpen ? null : f.id)}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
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
                  }}
                >
                  <span style={{ width: 6, height: 6, borderRadius: '50%', background: sev.dot }} />
                  {f.severity}
                </span>
                <div>
                  <div style={{ fontSize: '0.96rem', fontWeight: 600, color: '#1d1d1f' }}>{f.title}</div>
                  <div className="mono" style={{ fontSize: '0.76rem', color: '#86868b' }}>{f.file}:{f.line}</div>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: '0.76rem', color: '#6e6e73', padding: '4px 10px', borderRadius: 999, background: '#f2f2f7' }}>
                  Direct Setting
                </span>
                {isOpen ? <ChevronUp size={18} color="#86868b" /> : <ChevronDown size={18} color="#86868b" />}
              </div>
            </div>

            {isOpen && (
              <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid rgba(0, 0, 0, 0.07)' }}>
                <p style={{ fontSize: '0.88rem', color: '#3a3a3c', lineHeight: 1.6 }}>
                  {plainRule || f.evidence}
                </p>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
