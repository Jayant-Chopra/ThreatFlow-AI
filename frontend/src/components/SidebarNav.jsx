import React from 'react';
import {
  Shield,
  History,
  Search,
  PanelLeftClose,
  PanelLeftOpen,
  Cpu,
  FolderGit2,
} from 'lucide-react';
import { DEV_FIXTURE_SCENARIOS } from '../services/devFixtures';

export function SidebarNav({
  tabs,
  activeTab,
  onSelectTab,
  collapsed,
  onToggleCollapse,
  isDevMockMode,
  devScenarioId,
  onChangeDevScenario,
  activeProjects,
  selectedProjectId,
  onSelectProject,
  activeIsScanning,
  backendOnline,
  activeScanError,
  analyzer,
  onOpenHistory,
  onOpenCommandPalette,
}) {
  const rulesCount = analyzer?.coverage?.enabledRuleIds?.length ?? 0;
  const filesCount = analyzer?.summary?.filesAnalyzed ?? 0;
  const coverageStatus = analyzer?.coverage?.status || null;

  return (
    <aside
      className="tf-glass-bar"
      style={{
        width: collapsed ? 66 : 248,
        flexShrink: 0,
        height: '100%',
        borderRight: '1px solid rgba(15, 23, 42, 0.09)',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        transition: 'width 0.22s cubic-bezier(0.22, 1, 0.36, 1)',
        position: 'relative',
        zIndex: 25,
      }}
    >
      <div>
        {/* Brand Header */}
        <div
          style={{
            height: 52,
            padding: collapsed ? '0 12px' : '0 14px 0 16px',
            borderBottom: '1px solid rgba(15, 23, 42, 0.08)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: collapsed ? 'center' : 'space-between',
          }}
        >
          {!collapsed && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
              <div
                style={{
                  width: 28,
                  height: 28,
                  borderRadius: 7,
                  background: 'linear-gradient(180deg, #3b82f6 0%, #2563eb 100%)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 2px 8px rgba(37, 99, 235, 0.28)',
                }}
              >
                <Shield size={15} color="#ffffff" strokeWidth={2.2} />
              </div>
              <div>
                <div style={{ fontWeight: 700, fontSize: '0.92rem', letterSpacing: '-0.02em', color: '#0f172a', lineHeight: 1.1 }}>
                  ThreatFlow
                </div>
                <div style={{ fontSize: '0.6rem', fontWeight: 700, letterSpacing: '0.08em', color: '#64748b' }}>
                  APPSEC WORKBENCH
                </div>
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={onToggleCollapse}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="tf-zoom-btn"
            style={{ color: '#64748b' }}
          >
            {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
        </div>

        {/* Workspace Target Picker */}
        {!collapsed && (
          <div style={{ padding: '14px 14px 8px' }}>
            <div className="tf-section-label" style={{ marginBottom: 6, display: 'flex', alignItems: 'center', gap: 5 }}>
              <FolderGit2 size={11} />
              <span>{isDevMockMode ? 'Contract Scenario' : 'Target Project'}</span>
            </div>
            {isDevMockMode ? (
              <select
                value={devScenarioId}
                onChange={(e) => onChangeDevScenario(e.target.value)}
                style={{
                  width: '100%',
                  padding: '7px 10px',
                  background: '#ffffff',
                  border: '1px solid rgba(15, 23, 42, 0.12)',
                  borderRadius: 8,
                  color: '#0f172a',
                  fontSize: '0.78rem',
                  fontWeight: 600,
                  outline: 'none',
                  cursor: 'pointer',
                }}
              >
                {DEV_FIXTURE_SCENARIOS.map((sc) => (
                  <option key={sc.id} value={sc.id}>
                    {sc.label}
                  </option>
                ))}
              </select>
            ) : (
              <select
                value={selectedProjectId}
                onChange={(e) => onSelectProject(e.target.value)}
                disabled={activeProjects.length === 0 || activeIsScanning}
                style={{
                  width: '100%',
                  padding: '7px 10px',
                  background: '#ffffff',
                  border: '1px solid rgba(15, 23, 42, 0.12)',
                  borderRadius: 8,
                  color: '#0f172a',
                  fontSize: '0.79rem',
                  fontWeight: 600,
                  outline: 'none',
                  cursor: 'pointer',
                }}
              >
                {activeProjects.length === 0 ? (
                  <option value="">No project loaded</option>
                ) : (
                  activeProjects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))
                )}
              </select>
            )}
          </div>
        )}

        {/* Analysis Navigation */}
        <div style={{ padding: collapsed ? '12px 10px' : '10px 12px', display: 'flex', flexDirection: 'column', gap: 3 }}>
          {!collapsed && (
            <div className="tf-section-label" style={{ padding: '4px 6px' }}>
              Analysis
            </div>
          )}
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                title={collapsed ? tab.label : undefined}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: collapsed ? 'center' : 'space-between',
                  gap: 10,
                  padding: collapsed ? '9px' : '8px 10px',
                  borderRadius: 8,
                  border: active ? '1px solid rgba(37, 99, 235, 0.22)' : '1px solid transparent',
                  background: active ? 'rgba(37, 99, 235, 0.09)' : 'transparent',
                  color: active ? '#1d4ed8' : '#334155',
                  fontSize: '0.82rem',
                  fontWeight: active ? 600 : 500,
                  cursor: 'pointer',
                  transition: 'all 0.14s ease',
                }}
              >
                <span style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                  <Icon size={15} color={active ? '#2563eb' : '#64748b'} />
                  {!collapsed && <span>{tab.label}</span>}
                </span>
                {!collapsed && tab.badge !== undefined && (
                  <span
                    className="tabular-nums"
                    style={{
                      fontSize: '0.7rem',
                      fontWeight: 700,
                      padding: '1px 7px',
                      borderRadius: 999,
                      background: active ? '#2563eb' : 'rgba(15, 23, 42, 0.07)',
                      color: active ? '#ffffff' : '#475569',
                    }}
                  >
                    {tab.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Workspace Tools */}
        <div style={{ padding: collapsed ? '4px 10px' : '6px 12px', display: 'flex', flexDirection: 'column', gap: 3 }}>
          {!collapsed && (
            <div className="tf-section-label" style={{ padding: '4px 6px' }}>
              Workspace
            </div>
          )}
          <button
            type="button"
            onClick={onOpenCommandPalette}
            title="Command Palette (Ctrl+K)"
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: collapsed ? 'center' : 'space-between',
              padding: collapsed ? '9px' : '8px 10px',
              borderRadius: 8,
              border: '1px solid transparent',
              background: 'transparent',
              color: '#334155',
              fontSize: '0.81rem',
              fontWeight: 500,
              cursor: 'pointer',
            }}
          >
            <span style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
              <Search size={15} color="#64748b" />
              {!collapsed && <span>Command Search</span>}
            </span>
            {!collapsed && <span className="tf-kbd">Ctrl K</span>}
          </button>

          {!isDevMockMode && (
            <button
              type="button"
              onClick={onOpenHistory}
              title="Scan History"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: collapsed ? 'center' : 'flex-start',
                gap: 9,
                padding: collapsed ? '9px' : '8px 10px',
                borderRadius: 8,
                border: '1px solid transparent',
                background: 'transparent',
                color: '#334155',
                fontSize: '0.81rem',
                fontWeight: 500,
                cursor: 'pointer',
              }}
            >
              <History size={15} color="#64748b" />
              {!collapsed && <span>Scan History</span>}
            </button>
          )}
        </div>
      </div>

      {/* Bottom Engine Status Card */}
      <div style={{ padding: collapsed ? 10 : 12, borderTop: '1px solid rgba(15, 23, 42, 0.08)' }}>
        {collapsed ? (
          <div style={{ display: 'flex', justifyContent: 'center', padding: '4px 0' }}>
            <span
              className={backendOnline && !activeScanError && !isDevMockMode ? 'tf-live-dot' : ''}
              title={isDevMockMode ? 'Sample Mode' : backendOnline ? 'API Online' : 'API Offline'}
              style={{
                width: 9,
                height: 9,
                borderRadius: '50%',
                background: isDevMockMode ? '#2563eb' : activeScanError ? '#dc2626' : backendOnline ? '#16a34a' : '#d97706',
              }}
            />
          </div>
        ) : (
          <div
            style={{
              background: 'rgba(248, 250, 252, 0.9)',
              border: '1px solid rgba(15, 23, 42, 0.08)',
              borderRadius: 10,
              padding: '10px 12px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: '0.74rem', fontWeight: 700, color: '#0f172a' }}>
                <Cpu size={13} color="#2563eb" />
                <span>Engine v2.0</span>
              </span>
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 5,
                  fontSize: '0.68rem',
                  fontWeight: 700,
                  color: isDevMockMode ? '#1d4ed8' : activeScanError ? '#dc2626' : backendOnline ? '#15803d' : '#b45309',
                }}
              >
                <span
                  className={backendOnline && !activeScanError && !isDevMockMode ? 'tf-live-dot' : ''}
                  style={{
                    width: 6,
                    height: 6,
                    borderRadius: '50%',
                    background: isDevMockMode ? '#2563eb' : activeScanError ? '#dc2626' : backendOnline ? '#16a34a' : '#d97706',
                  }}
                />
                {isDevMockMode ? 'Sample Mode' : backendOnline ? 'API Live' : 'Offline'}
              </span>
            </div>

            {analyzer && (
              <div className="tabular-nums" style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.71rem', color: '#475569' }}>
                <span>{filesCount} files • {rulesCount} rules</span>
                {coverageStatus && (
                  <strong style={{ color: coverageStatus === 'PARTIAL' ? '#d97706' : '#15803d' }}>
                    {coverageStatus}
                  </strong>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
