import React from 'react';
import { AlertTriangle, AlertOctagon, CheckCircle2 } from 'lucide-react';
import { getCoverageBannerState } from '../services/scanUtils';

const TONE_STYLES = {
  error: {
    icon: AlertOctagon,
    color: '#dc2626',
    bg: 'rgba(220, 38, 38, 0.08)',
    border: '1px solid rgba(220, 38, 38, 0.25)',
    badgeBg: 'rgba(220, 38, 38, 0.14)',
  },
  warning: {
    icon: AlertTriangle,
    color: '#b45309',
    bg: 'rgba(245, 158, 11, 0.1)',
    border: '1px solid rgba(245, 158, 11, 0.3)',
    badgeBg: 'rgba(245, 158, 11, 0.16)',
  },
  success: {
    icon: CheckCircle2,
    color: '#15803d',
    bg: 'rgba(22, 163, 74, 0.08)',
    border: '1px solid rgba(22, 163, 74, 0.24)',
    badgeBg: 'rgba(22, 163, 74, 0.14)',
  },
};

export function CoverageDiagnosticsBanner({ coverage, diagnostics = [], scanStatus }) {
  const banner = getCoverageBannerState({ coverage, diagnostics, scanStatus });
  if (!banner) return null;

  const style = TONE_STYLES[banner.tone] || TONE_STYLES.warning;
  const StatusIcon = style.icon;
  const diagList = banner.diagnostics;

  return (
    <div
      role="status"
      style={{
        margin: '10px 20px 0',
        padding: diagList.length > 0 ? '10px 14px' : '7px 14px',
        borderRadius: 10,
        background: style.bg,
        border: style.border,
        display: 'flex',
        flexDirection: 'column',
        gap: 8,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: style.color, fontSize: '0.81rem', fontWeight: 700 }}>
          <StatusIcon size={15} />
          <span>{banner.heading}</span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          {banner.coverageStatus && (
            <span
              className="mono"
              style={{
                fontSize: '0.69rem',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: 6,
                background: style.badgeBg,
                color: style.color,
              }}
            >
              Coverage: {banner.coverageStatus}
            </span>
          )}
          {diagList.length > 0 && (
            <span
              className="tabular-nums"
              style={{
                fontSize: '0.7rem',
                fontWeight: 600,
                padding: '2px 8px',
                borderRadius: 6,
                background: '#ffffff',
                color: '#334155',
                border: '1px solid rgba(15, 23, 42, 0.09)',
              }}
            >
              {diagList.length} diagnostic{diagList.length === 1 ? '' : 's'}
            </span>
          )}
        </div>
      </div>

      {diagList.length > 0 && (
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 6,
            maxHeight: 150,
            overflowY: 'auto',
          }}
        >
          {diagList.map((d, idx) => (
            <div
              key={`${d.file || 'diag'}-${d.code || 'CODE'}-${idx}`}
              className="mono"
              style={{
                fontSize: '0.72rem',
                padding: '4px 8px',
                borderRadius: 6,
                background: '#ffffff',
                color: '#0f172a',
                border: '1px solid rgba(15, 23, 42, 0.1)',
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                flexWrap: 'wrap',
              }}
            >
              {d.code && (
                <span
                  style={{
                    fontSize: '0.65rem',
                    fontWeight: 700,
                    padding: '1px 5px',
                    borderRadius: 4,
                    background: 'rgba(15, 23, 42, 0.06)',
                    color: '#334155',
                  }}
                >
                  {d.code}
                </span>
              )}
              <span>
                {d.file ? `${d.file}: ` : ''}
                {d.message}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
