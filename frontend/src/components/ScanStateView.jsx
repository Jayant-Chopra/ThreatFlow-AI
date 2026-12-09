import React from 'react';
import { Shield, Activity, Play, AlertCircle, RotateCcw, FlaskConical } from 'lucide-react';

export function ScanStateView({
  activeScanError,
  activeIsScanning,
  backendOnline,
  scanStatusText,
  activeProjects,
  selectedProjectId,
  onSelectProject,
  onRunScan,
  onToggleDevMode,
  onRetry,
}) {
  if (activeScanError && !activeIsScanning) {
    const isOffline = !backendOnline;
    return (
      <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
        <div className="tf-card tf-fade-in" style={{ maxWidth: 420, width: '100%', padding: 32, textAlign: 'center' }}>
          <AlertCircle size={34} color="#dc2626" style={{ margin: '0 auto 12px' }} />
          <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#0f172a' }}>
            {isOffline ? 'Server Offline' : 'Scan Failed'}
          </h2>
          <p style={{ fontSize: '0.88rem', color: '#475569', marginTop: 6 }}>
            {isOffline
              ? 'Start the backend server or open Sample Mode to preview.'
              : activeScanError}
          </p>
          <div style={{ display: 'flex', justifyContent: 'center', gap: 10, marginTop: 22 }}>
            <button className="tf-btn-primary" onClick={onToggleDevMode}>
              <FlaskConical size={14} />
              <span>Open Sample</span>
            </button>
            <button className="tf-btn-ghost" onClick={onRetry}>
              <RotateCcw size={14} />
              <span>Retry</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (activeIsScanning) {
    return (
      <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 12 }}>
        <Activity size={28} color="#0071e3" className="pulse-dot" />
        <div style={{ fontSize: '0.96rem', fontWeight: 600, color: '#1d1d1f' }}>
          {scanStatusText || 'Scanning...'}
        </div>
      </div>
    );
  }

  return (
    <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
      <div className="tf-card tf-fade-in" style={{ textAlign: 'center', maxWidth: 420, width: '100%', padding: 32 }}>
        <Shield size={36} color="#0071e3" style={{ margin: '0 auto 12px' }} />
        <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#1d1d1f' }}>Ready to Scan</h2>
        <p style={{ fontSize: '0.88rem', color: '#6e6e73', marginTop: 6 }}>
          Select a project below and click Scan, or upload a ZIP archive.
        </p>
        {activeProjects.length > 0 && (
          <div style={{ display: 'flex', gap: 10, justifyContent: 'center', marginTop: 20, flexWrap: 'wrap' }}>
            <select
              value={selectedProjectId}
              onChange={(e) => onSelectProject(e.target.value)}
              style={{
                padding: '8px 14px',
                background: '#f2f2f7',
                border: '1px solid rgba(0, 0, 0, 0.08)',
                borderRadius: 999,
                color: '#1d1d1f',
                fontSize: '0.84rem',
                fontWeight: 500,
                outline: 'none',
              }}
            >
              {activeProjects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <button
              className="tf-btn-primary"
              disabled={!selectedProjectId}
              onClick={() => onRunScan(selectedProjectId)}
            >
              <Play size={14} />
              <span>Scan</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
