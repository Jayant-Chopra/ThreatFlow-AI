import React, { useMemo } from 'react';
import {
  FileCode2,
  ShieldCheck,
  Globe,
  Target,
  GitFork,
  List,
  Sparkles,
  Flame,
} from 'lucide-react';
import { getPlainMethodLabel } from '../services/scanUtils';

const SEVERITY_PENALTY = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
  LOW: 3,
};

export function SecurityBentoWidgets({
  analyzer,
  graph,
  findings = [],
  onOpenTab,
}) {
  const isPartial = analyzer?.coverage?.status === 'PARTIAL';

  const health = useMemo(() => {
    if (isPartial && findings.length === 0) {
      return { score: null, label: 'Incomplete', color: '#ff9500', dashOffset: 88 };
    }
    const penalty = findings.reduce(
      (sum, f) => sum + (SEVERITY_PENALTY[f.severity] || 10),
      0
    );
    const score = Math.max(5, Math.min(100, 100 - penalty));
    if (findings.length === 0) {
      return { score: 100, label: 'Clean', color: '#28cd41', dashOffset: 0 };
    }
    const color = score >= 80 ? '#0071e3' : score >= 55 ? '#ff9500' : '#ff3b30';
    const label = score >= 80 ? 'Low Risk' : score >= 55 ? 'Needs Review' : 'At Risk';
    const circumference = 2 * Math.PI * 38;
    const dashOffset = circumference - (score / 100) * circumference;
    return { score, label, color, dashOffset };
  }, [findings, isPartial]);

  const fileHotspots = useMemo(() => {
    const counts = new Map();
    for (const f of findings) {
      const file = f.file || 'unknown';
      counts.set(file, (counts.get(file) || 0) + 1);
    }
    const sorted = Array.from(counts.entries())
      .map(([file, count]) => ({ file, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 3);
    const maxCount = sorted[0]?.count || 1;
    return sorted.map((item) => ({
      ...item,
      pct: Math.round((item.count / maxCount) * 100),
    }));
  }, [findings]);

  const methodCounts = useMemo(() => {
    const counts = new Map();
    for (const f of findings) {
      const method = f.detectionMethod || 'TAINT';
      counts.set(method, (counts.get(method) || 0) + 1);
    }
    return Array.from(counts.entries()).map(([method, count]) => ({
      method,
      label: getPlainMethodLabel(method).short,
      count,
    }));
  }, [findings]);

  const stats = [
    {
      label: 'Files Checked',
      value: analyzer?.summary?.filesAnalyzed ?? 0,
      icon: FileCode2,
      color: '#0071e3',
      bg: 'rgba(0, 113, 227, 0.1)',
    },
    {
      label: 'Rules Active',
      value: analyzer?.coverage?.enabledRuleIds?.length ?? 0,
      icon: ShieldCheck,
      color: '#28cd41',
      bg: 'rgba(40, 205, 65, 0.12)',
    },
    {
      label: 'URLs Mapped',
      value: analyzer?.routes?.length ?? 0,
      icon: Globe,
      color: '#af52de',
      bg: 'rgba(175, 82, 222, 0.11)',
    },
    {
      label: 'Bottlenecks',
      value: graph?.chokepoints?.length ?? 0,
      icon: Target,
      color: '#ff9500',
      bg: 'rgba(255, 149, 0, 0.12)',
    },
  ];

  const circumference = 2 * Math.PI * 38;

  return (
    <div className="tf-bento-grid">
      {/* Widget 1: Security Health Gauge */}
      <div
        className="tf-card tf-card-interactive tf-bento-span-3 tabular-nums"
        style={{
          gridColumn: 'span 3',
          padding: '18px 16px',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          gap: 10,
        }}
      >
        <div style={{ position: 'relative', width: 92, height: 92 }}>
          <svg width="92" height="92" viewBox="0 0 96 96" style={{ transform: 'rotate(-90deg)' }}>
            <circle
              cx="48"
              cy="48"
              r="38"
              fill="none"
              stroke="rgba(15, 23, 42, 0.07)"
              strokeWidth="8"
            />
            <circle
              className="tf-ring-progress"
              cx="48"
              cy="48"
              r="38"
              fill="none"
              stroke={health.color}
              strokeWidth="8"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={health.dashOffset}
            />
          </svg>
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <span style={{ fontSize: '1.32rem', fontWeight: 700, color: '#0f172a', lineHeight: 1 }}>
              {health.score ?? '—'}
            </span>
            <span style={{ fontSize: '0.62rem', color: '#64748b', fontWeight: 700, marginTop: 2, letterSpacing: '0.06em' }}>
              POSTURE
            </span>
          </div>
        </div>
        <span
          style={{
            fontSize: '0.72rem',
            fontWeight: 700,
            padding: '3px 10px',
            borderRadius: 6,
            background: `${health.color}18`,
            color: health.color,
          }}
        >
          {health.label}
        </span>
      </div>

      {/* Widget 2: Scan Telemetry Mini Tiles */}
      <div
        className="tf-card tf-bento-span-4 tabular-nums"
        style={{
          gridColumn: 'span 4',
          padding: 12,
          display: 'grid',
          gridTemplateColumns: '1fr 1fr',
          gap: 9,
        }}
      >
        {stats.map((st) => {
          const Icon = st.icon;
          return (
            <div
              key={st.label}
              style={{
                background: '#f8fafc',
                borderRadius: 9,
                padding: '11px 12px',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: 6,
                border: '1px solid rgba(15, 23, 42, 0.07)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span
                  style={{
                    width: 26,
                    height: 26,
                    borderRadius: 8,
                    background: st.bg,
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                >
                  <Icon size={14} color={st.color} />
                </span>
                <span style={{ fontSize: '1.25rem', fontWeight: 700, color: '#1d1d1f' }}>
                  {st.value}
                </span>
              </div>
              <div style={{ fontSize: '0.73rem', fontWeight: 600, color: '#6e6e73' }}>
                {st.label}
              </div>
            </div>
          );
        })}
      </div>

      {/* Widget 3: File Hotspots & Quick Actions */}
      <div
        className="tf-card tf-bento-span-5"
        style={{
          gridColumn: 'span 5',
          padding: '18px 20px',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          gap: 12,
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
            <span style={{ fontSize: '0.82rem', fontWeight: 700, color: '#1d1d1f', display: 'flex', alignItems: 'center', gap: 6 }}>
              <Flame size={15} color="#ff9500" />
              <span>File Hotspots</span>
            </span>
            {methodCounts.length > 0 && (
              <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                {methodCounts.map((m) => (
                  <span
                    key={m.method}
                    style={{
                      fontSize: '0.68rem',
                      fontWeight: 600,
                      padding: '2px 8px',
                      borderRadius: 999,
                      background: 'rgba(0, 113, 227, 0.09)',
                      color: '#0071e3',
                    }}
                  >
                    {m.label} ({m.count})
                  </span>
                ))}
              </div>
            )}
          </div>

          {fileHotspots.length === 0 ? (
            <div style={{ fontSize: '0.82rem', color: '#6e6e73', padding: '8px 0' }}>
              All analyzed files reported zero issues.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {fileHotspots.map((item) => (
                <div key={item.file} style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.74rem' }}>
                    <span
                      className="mono"
                      style={{
                        color: '#1d1d1f',
                        fontWeight: 600,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                        maxWidth: '82%',
                      }}
                      title={item.file}
                    >
                      {item.file}
                    </span>
                    <span style={{ color: '#6e6e73', fontWeight: 600 }}>{item.count}</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 999, background: 'rgba(0, 0, 0, 0.05)', overflow: 'hidden' }}>
                    <div
                      style={{
                        width: `${item.pct}%`,
                        height: '100%',
                        borderRadius: 999,
                        background: 'linear-gradient(90deg, #ff9500, #ff3b30)',
                        transition: 'width 0.45s cubic-bezier(0.22, 1, 0.36, 1)',
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div style={{ display: 'flex', gap: 8, paddingTop: 6, borderTop: '1px solid rgba(0, 0, 0, 0.06)', flexWrap: 'wrap' }}>
          <button
            className="tf-btn-ghost"
            style={{ padding: '5px 11px', fontSize: '0.75rem' }}
            onClick={() => onOpenTab && onOpenTab('graph')}
          >
            <GitFork size={12} />
            <span>Flow Map</span>
          </button>
          <button
            className="tf-btn-ghost"
            style={{ padding: '5px 11px', fontSize: '0.75rem' }}
            onClick={() => onOpenTab && onOpenTab('table')}
          >
            <List size={12} />
            <span>Issues</span>
          </button>
          <button
            className="tf-btn-ghost"
            style={{ padding: '5px 11px', fontSize: '0.75rem', color: '#0071e3' }}
            onClick={() => onOpenTab && onOpenTab('ai')}
          >
            <Sparkles size={12} />
            <span>AI Fix</span>
          </button>
        </div>
      </div>
    </div>
  );
}
