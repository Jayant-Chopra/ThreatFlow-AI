import React from 'react';
import { SEVERITY_STYLES } from '../services/scanUtils';

export function SeverityBadge({ severity, compact = false }) {
  const sev = SEVERITY_STYLES[severity] || SEVERITY_STYLES.HIGH;

  return (
    <span
      style={{
        fontSize: compact ? '0.68rem' : '0.72rem',
        fontWeight: 700,
        padding: compact ? '2px 8px' : '4px 10px',
        borderRadius: 999,
        background: sev.bg,
        color: sev.text,
        display: 'inline-flex',
        alignItems: 'center',
        gap: compact ? 5 : 6,
        flexShrink: 0,
      }}
    >
      <span
        style={{
          width: compact ? 5 : 6,
          height: compact ? 5 : 6,
          borderRadius: '50%',
          background: sev.dot,
        }}
      />
      {severity}
    </span>
  );
}
