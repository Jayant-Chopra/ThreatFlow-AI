import React from 'react';
import { X, History, RefreshCw, CheckCircle2, AlertOctagon, Clock } from 'lucide-react';

const STATUS_BADGES = {
  COMPLETED: { color: '#1b8a2e', bg: 'rgba(40, 205, 65, 0.14)', icon: CheckCircle2 },
  FAILED: { color: '#d70015', bg: 'rgba(255, 59, 48, 0.12)', icon: AlertOctagon },
  RUNNING: { color: '#0071e3', bg: 'rgba(0, 113, 227, 0.12)', icon: Clock },
  QUEUED: { color: '#c93400', bg: 'rgba(255, 149, 0, 0.14)', icon: Clock },
};

export function ScanHistoryDrawer({
  isOpen,
  onClose,
  scans = [],
  activeScanId,
  onSelectScan,
  onRefresh,
  isLoading,
}) {
  if (!isOpen) return null;

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 100,
        background: 'rgba(0, 0, 0, 0.25)',
        backdropFilter: 'blur(6px)',
        display: 'flex',
        justifyContent: 'flex-end',
      }}
      onClick={onClose}
    >
      <div
        className="tf-slide-in-right"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: 380,
          maxWidth: '92vw',
          height: '100%',
          background: 'rgba(255, 255, 255, 0.9)',
          backdropFilter: 'blur(24px) saturate(180%)',
          WebkitBackdropFilter: 'blur(24px) saturate(180%)',
          borderLeft: '1px solid rgba(0, 0, 0, 0.08)',
          display: 'flex',
          flexDirection: 'column',
          boxShadow: '-16px 0 44px rgba(0, 0, 0, 0.12)',
        }}
      >
        <div
          style={{
            padding: '18px 20px',
            borderBottom: '1px solid rgba(0, 0, 0, 0.08)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <History size={18} color="#0071e3" />
            <span style={{ fontWeight: 700, fontSize: '0.96rem', color: '#1d1d1f' }}>
              History ({scans.length})
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              onClick={onRefresh}
              disabled={isLoading}
              className="tf-btn-ghost"
              style={{ padding: '6px 9px' }}
              title="Refresh"
            >
              <RefreshCw size={13} />
            </button>
            <button
              onClick={onClose}
              style={{
                background: 'rgba(0, 0, 0, 0.06)',
                border: 'none',
                borderRadius: '50%',
                color: '#6e6e73',
                width: 28,
                height: 28,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                cursor: 'pointer',
              }}
            >
              <X size={15} />
            </button>
          </div>
        </div>

        <div style={{ flex: 1, overflowY: 'auto', padding: 16, display: 'flex', flexDirection: 'column', gap: 8 }}>
          {scans.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 32, color: '#86868b', fontSize: '0.86rem' }}>
              No scans recorded yet.
            </div>
          ) : (
            scans.map((s) => {
              const badge = STATUS_BADGES[s.status] || STATUS_BADGES.QUEUED;
              const StatusIcon = badge.icon;
              const isSelected = s.id === activeScanId;

              return (
                <button
                  key={s.id}
                  onClick={() => {
                    onSelectScan(s.id);
                    onClose();
                  }}
                  style={{
                    textAlign: 'left',
                    padding: '12px 14px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    background: isSelected ? 'rgba(0, 113, 227, 0.08)' : '#f5f5f7',
                    border: `1px solid ${isSelected ? '#0071e3' : 'rgba(0, 0, 0, 0.05)'}`,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 4,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                    <span className="mono" style={{ fontSize: '0.8rem', fontWeight: 600, color: '#1d1d1f' }}>
                      {s.id}
                    </span>
                    <span
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 4,
                        fontSize: '0.68rem',
                        fontWeight: 700,
                        padding: '2px 8px',
                        borderRadius: 999,
                        color: badge.color,
                        background: badge.bg,
                      }}
                    >
                      <StatusIcon size={11} />
                      {s.status}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.72rem', color: '#86868b' }}>
                    {s.createdAt ? new Date(s.createdAt).toLocaleString() : 'Unknown'}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
