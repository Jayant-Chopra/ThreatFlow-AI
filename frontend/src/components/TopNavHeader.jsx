import React, { useRef } from 'react';
import {
  Activity,
  Play,
  Upload,
  FlaskConical,
  Search,
  FileDown,
  ChevronRight,
  Clock,
} from 'lucide-react';

function formatScanDuration(createdAt, completedAt) {
  if (!createdAt || !completedAt) return null;
  const ms = new Date(completedAt).getTime() - new Date(createdAt).getTime();
  if (!Number.isFinite(ms) || ms < 0) return null;
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function TopNavHeader({
  projectName,
  scanData,
  activeViewLabel,
  isDevMockMode,
  activeIsScanning,
  selectedProjectId,
  onUploadFile,
  onRunScan,
  onToggleDevMode,
  onOpenCommandPalette,
  onExportReport,
}) {
  const fileInputRef = useRef(null);
  const durationLabel = formatScanDuration(scanData?.createdAt, scanData?.completedAt);

  return (
    <header
      className="tf-glass-bar"
      style={{
        height: 52,
        flexShrink: 0,
        padding: '0 20px',
        borderBottom: '1px solid rgba(15, 23, 42, 0.08)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: 14,
        position: 'relative',
        zIndex: 20,
      }}
    >
      {/* Left: Enterprise Context Breadcrumb */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0, fontSize: '0.8rem' }}>
        <span style={{ color: '#64748b', fontWeight: 500, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: 180 }}>
          {projectName || 'Workspace'}
        </span>
        {scanData?.id && (
          <>
            <ChevronRight size={13} color="#94a3b8" />
            <span className="mono" style={{ color: '#475569', fontSize: '0.74rem', background: 'rgba(15, 23, 42, 0.05)', padding: '2px 7px', borderRadius: 5 }}>
              {scanData.id}
            </span>
          </>
        )}
        <ChevronRight size={13} color="#94a3b8" />
        <span style={{ fontWeight: 600, color: '#0f172a' }}>{activeViewLabel}</span>

        {durationLabel && (
          <span
            className="tabular-nums"
            style={{
              marginLeft: 6,
              display: 'inline-flex',
              alignItems: 'center',
              gap: 4,
              fontSize: '0.72rem',
              color: '#475569',
              background: '#ffffff',
              border: '1px solid rgba(15, 23, 42, 0.09)',
              padding: '2px 8px',
              borderRadius: 6,
            }}
          >
            <Clock size={11} color="#64748b" />
            <span>{durationLabel}</span>
          </span>
        )}
      </div>

      {/* Right: Command Search & Operational Controls */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <button
          type="button"
          className="tf-btn-ghost"
          onClick={onOpenCommandPalette}
          style={{ padding: '5px 10px', fontSize: '0.78rem', color: '#64748b', minWidth: 170, justifyContent: 'space-between' }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Search size={13} />
            <span>Search...</span>
          </span>
          <span className="tf-kbd">Ctrl K</span>
        </button>

        {scanData?.status === 'COMPLETED' && (
          <button
            type="button"
            className="tf-btn-ghost"
            onClick={onExportReport}
            title="Export Security Audit Report (.md)"
          >
            <FileDown size={13} />
            <span>Export Report</span>
          </button>
        )}

        {!isDevMockMode && (
          <>
            <button
              type="button"
              className="tf-btn-ghost"
              onClick={() => fileInputRef.current?.click()}
              disabled={activeIsScanning}
            >
              <Upload size={13} />
              <span>Upload ZIP</span>
            </button>
            <input
              type="file"
              ref={fileInputRef}
              onChange={onUploadFile}
              accept=".zip"
              style={{ display: 'none' }}
            />

            <button
              type="button"
              className="tf-btn-primary"
              disabled={activeIsScanning || !selectedProjectId}
              onClick={onRunScan}
            >
              {activeIsScanning ? <Activity size={13} className="pulse-dot" /> : <Play size={13} />}
              <span>{activeIsScanning ? 'Scanning...' : 'Run Scan'}</span>
            </button>
          </>
        )}

        <button
          type="button"
          className="tf-btn-ghost"
          onClick={onToggleDevMode}
          style={{
            background: isDevMockMode ? 'rgba(37, 99, 235, 0.1)' : undefined,
            color: isDevMockMode ? '#1d4ed8' : '#475569',
            borderColor: isDevMockMode ? 'rgba(37, 99, 235, 0.28)' : undefined,
          }}
        >
          <FlaskConical size={13} />
          <span>{isDevMockMode ? 'Exit Sample' : 'Demo'}</span>
        </button>
      </div>
    </header>
  );
}
