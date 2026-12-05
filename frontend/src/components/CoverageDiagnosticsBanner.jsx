import React from 'react';
import { AlertTriangle } from 'lucide-react';

export function CoverageDiagnosticsBanner({ coverage, diagnostics = [] }) {
  const isPartial = coverage?.status === 'PARTIAL';
  if (!isPartial && diagnostics.length === 0) return null;

  return (
    <div
      style={{
        margin: '10px 24px 0',
        padding: '10px 16px',
        borderRadius: 12,
        background: 'rgba(255, 149, 0, 0.1)',
        border: '1px solid rgba(255, 149, 0, 0.3)',
        display: 'flex',
        flexDirection: 'column',
        gap: 6,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#c93400', fontSize: '0.82rem', fontWeight: 700 }}>
        <AlertTriangle size={16} />
        <span>
          Partial Scan — Some files failed to parse ({diagnostics.length} diagnostic{diagnostics.length === 1 ? '' : 's'})
        </span>
      </div>
      {diagnostics.length > 0 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {diagnostics.map((d, idx) => (
            <span
              key={`${d.file}-${d.code}-${idx}`}
              className="mono"
              style={{
                fontSize: '0.72rem',
                padding: '3px 8px',
                borderRadius: 6,
                background: '#ffffff',
                color: '#1d1d1f',
                border: '1px solid rgba(0, 0, 0, 0.08)',
              }}
            >
              {d.file}: {d.message}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
