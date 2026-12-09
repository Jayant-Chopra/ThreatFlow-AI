import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  LayoutGrid,
  GitFork,
  Sparkles,
  List,
  CheckCircle2,
  AlertTriangle,
  FileDown,
} from 'lucide-react';
import { useWorkspaceScan } from './hooks/useWorkspaceScan';
import { buildSecurityAuditMarkdown, downloadTextFile } from './services/reportExport';
import { SidebarNav } from './components/SidebarNav';
import { TopNavHeader } from './components/TopNavHeader';
import { ScanStateView } from './components/ScanStateView';
import { CommandPalette } from './components/CommandPalette';
import { AttackGraphCanvas } from './components/AttackGraphCanvas';
import { AttackStoryFlow } from './components/AttackStoryFlow';
import { AttackPathsPanel } from './components/AttackPathsPanel';
import { ChokepointPanel } from './components/ChokepointPanel';
import { AiInsightsView } from './components/AiInsightsView';
import { FindingsTableView } from './components/FindingsTableView';
import { NodeDetailsDrawer } from './components/NodeDetailsDrawer';
import { ScanHistoryDrawer } from './components/ScanHistoryDrawer';
import { CoverageDiagnosticsBanner } from './components/CoverageDiagnosticsBanner';
import { SecurityBentoWidgets } from './components/SecurityBentoWidgets';
import { RoutePostureMatrix } from './components/RoutePostureMatrix';

export function App() {
  const [activeTab, setActiveTab] = useState('story');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [toastMessage, setToastMessage] = useState(null);
  const toastTimerRef = useRef(null);

  const {
    isDevMockMode,
    devScenarioId,
    selectedProjectId,
    setSelectedProjectId,
    scanStatusText,
    backendOnline,
    isGeneratingAi,
    aiRequestError,
    activePathId,
    setActivePathId,
    selectedNode,
    setSelectedNode,
    selectedFindingId,
    setSelectedFindingId,
    isRefreshingHistory,
    activeProjects,
    activeScanHistory,
    activeScanData,
    activeAiOutput,
    activeScanError,
    activeIsScanning,
    analyzer,
    graph,
    findings,
    riskSummary,
    enrichedPaths,
    standaloneFindings,
    unresolvedFindings,
    chokepoints,
    severityDistribution,
    loadScanById,
    bootstrapLive,
    handleToggleDevMode,
    handleChangeDevScenario,
    refreshHistory,
    executeScan,
    handleUploadFile,
    handleTriggerAi,
  } = useWorkspaceScan();

  const showToast = useCallback((msg) => {
    setToastMessage(msg);
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToastMessage(null), 3200);
  }, []);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    };
  }, []);

  const tabs = [
    { id: 'story', icon: LayoutGrid, label: 'Overview' },
    { id: 'graph', icon: GitFork, label: 'Attack Graph', badge: enrichedPaths.length || undefined },
    { id: 'table', icon: List, label: 'Vulnerabilities', badge: findings.length },
    { id: 'ai', icon: Sparkles, label: 'AI Remediation' },
  ];

  const activeViewLabel = tabs.find((t) => t.id === activeTab)?.label || 'Overview';
  const currentProjectName = isDevMockMode
    ? 'Sample Fixture Workspace'
    : activeProjects.find((p) => p.id === selectedProjectId)?.name || 'Workspace';

  const openPathInGraph = useCallback(
    (pathId) => {
      setActivePathId(pathId);
      setActiveTab('graph');
    },
    [setActivePathId]
  );

  const openFindingInTable = useCallback(
    (findingId) => {
      setSelectedFindingId(findingId);
      setActiveTab('table');
    },
    [setSelectedFindingId]
  );

  const handleSelectProject = useCallback(
    (nextId) => {
      setSelectedProjectId(nextId);
      executeScan(nextId);
    },
    [setSelectedProjectId, executeScan]
  );

  const handleExportReport = useCallback(() => {
    if (!activeScanData) return;
    const md = buildSecurityAuditMarkdown({
      projectName: currentProjectName,
      scanData: activeScanData,
      aiOutput: activeAiOutput,
    });
    const filename = `threatflow-audit-${activeScanData.id || 'scan'}.md`;
    downloadTextFile(filename, md, 'text/markdown;charset=utf-8');
    showToast(`Exported ${filename}`);
  }, [activeScanData, activeAiOutput, currentProjectName, showToast]);

  return (
    <div style={{ display: 'flex', height: '100vh', width: '100vw', background: 'transparent', color: '#0f172a', overflow: 'hidden', position: 'relative' }}>
      {/* Rich Light Architectural Enterprise Backdrop */}
      <div className="tf-ambient-backdrop" aria-hidden="true">
        <div className="tf-ambient-orb tf-orb-1" />
        <div className="tf-ambient-orb tf-orb-2" />
        <div className="tf-ambient-orb tf-orb-3" />
        <div className="tf-ambient-orb tf-orb-4" />
        <div className="tf-ambient-beam" />
        <svg
          width="100%"
          height="100%"
          viewBox="0 0 1440 900"
          preserveAspectRatio="xMidYMid slice"
          style={{ position: 'absolute', inset: 0, opacity: 0.72 }}
        >
          <circle cx="1220" cy="140" r="240" fill="none" stroke="rgba(37, 99, 235, 0.085)" strokeWidth="1" strokeDasharray="6 6" />
          <circle cx="1220" cy="140" r="360" fill="none" stroke="rgba(124, 58, 237, 0.065)" strokeWidth="1" />
          <circle cx="180" cy="760" r="280" fill="none" stroke="rgba(14, 165, 233, 0.08)" strokeWidth="1" strokeDasharray="4 8" />
          <path d="M 0 640 Q 420 520 760 660 T 1440 540" fill="none" stroke="rgba(37, 99, 235, 0.075)" strokeWidth="1.2" />
          <path d="M 0 700 Q 460 580 820 720 T 1440 600" fill="none" stroke="rgba(124, 58, 237, 0.055)" strokeWidth="1" />
        </svg>
      </div>

      {/* Left Workspace Navigation Rail */}
      <SidebarNav
        tabs={tabs}
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        isDevMockMode={isDevMockMode}
        devScenarioId={devScenarioId}
        onChangeDevScenario={handleChangeDevScenario}
        activeProjects={activeProjects}
        selectedProjectId={selectedProjectId}
        onSelectProject={handleSelectProject}
        activeIsScanning={activeIsScanning}
        backendOnline={backendOnline}
        activeScanError={activeScanError}
        analyzer={analyzer}
        onOpenHistory={() => {
          refreshHistory();
          setHistoryOpen(true);
        }}
        onOpenCommandPalette={() => setCommandOpen(true)}
      />

      {/* Right Main Workspace Column */}
      <div style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', position: 'relative', zIndex: 1 }}>
        <TopNavHeader
          projectName={currentProjectName}
          scanData={activeScanData}
          activeViewLabel={activeViewLabel}
          isDevMockMode={isDevMockMode}
          activeIsScanning={activeIsScanning}
          selectedProjectId={selectedProjectId}
          onUploadFile={handleUploadFile}
          onRunScan={() => executeScan(selectedProjectId)}
          onToggleDevMode={handleToggleDevMode}
          onOpenCommandPalette={() => setCommandOpen(true)}
          onExportReport={handleExportReport}
        />

        {!activeIsScanning && activeScanData && (analyzer || activeScanData.status === 'FAILED') && (
          <div style={{ position: 'relative', zIndex: 10 }}>
            <CoverageDiagnosticsBanner
              coverage={analyzer?.coverage}
              diagnostics={analyzer?.diagnostics || []}
              scanStatus={activeScanData?.status}
            />
          </div>
        )}

        <main style={{ flex: 1, minHeight: 0, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          {(activeScanError || activeIsScanning || !activeScanData) ? (
            <ScanStateView
              activeScanError={activeScanError}
              activeIsScanning={activeIsScanning}
              backendOnline={backendOnline}
              scanStatusText={scanStatusText}
              activeProjects={activeProjects}
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onRunScan={executeScan}
              onToggleDevMode={handleToggleDevMode}
              onRetry={bootstrapLive}
            />
          ) : (
            <>
              {activeTab === 'story' && (
                <div style={{ flex: 1, overflowY: 'auto' }}>
                  <div className="tf-fade-in" style={{ maxWidth: 1320, margin: '0 auto', padding: '22px 24px 48px', display: 'flex', flexDirection: 'column', gap: 16 }}>
                    {/* Executive Posture Header Banner */}
                    <div
                      className="tf-card"
                      style={{
                        padding: '20px 24px',
                        background: findings.length === 0
                          ? 'linear-gradient(135deg, rgba(22, 163, 74, 0.08) 0%, rgba(255, 255, 255, 0.96) 55%)'
                          : 'linear-gradient(135deg, rgba(220, 38, 38, 0.065) 0%, rgba(255, 255, 255, 0.96) 55%)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 14,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                          <div
                            style={{
                              width: 46,
                              height: 46,
                              borderRadius: 11,
                              background: findings.length === 0
                                ? 'rgba(22, 163, 74, 0.14)'
                                : 'rgba(220, 38, 38, 0.12)',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              flexShrink: 0,
                            }}
                          >
                            {findings.length === 0 ? (
                              <CheckCircle2 size={24} color="#16a34a" />
                            ) : (
                              <AlertTriangle size={24} color="#dc2626" />
                            )}
                          </div>
                          <div>
                            <div className="tf-section-label">Security Posture Verdict</div>
                            <h1 className="tabular-nums" style={{ fontSize: '1.42rem', fontWeight: 700, letterSpacing: '-0.02em', color: '#0f172a', marginTop: 2 }}>
                              {findings.length === 0
                                ? 'No Vulnerabilities Detected'
                                : `${findings.length} Security Issue${findings.length === 1 ? '' : 's'} Identified`}
                            </h1>
                            <div className="tabular-nums" style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 3, fontSize: '0.82rem', color: '#475569' }}>
                              <span>Overall Risk: <strong style={{ color: riskSummary.overallSeverity ? '#dc2626' : '#15803d' }}>{riskSummary.overallSeverity || 'None'}</strong></span>
                              <span>•</span>
                              <span>{riskSummary.attackPathCount} Exploit Path{riskSummary.attackPathCount === 1 ? '' : 's'}</span>
                              <span>•</span>
                              <span>{analyzer?.routes?.length ?? 0} Exposed Routes</span>
                            </div>
                          </div>
                        </div>

                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                          <button type="button" className="tf-btn-ghost" onClick={handleExportReport}>
                            <FileDown size={13} />
                            <span>Download Audit Report</span>
                          </button>
                          <button type="button" className="tf-btn-primary" onClick={() => setActiveTab('table')}>
                            <span>Inspect Vulnerabilities</span>
                          </button>
                        </div>
                      </div>

                      {findings.length > 0 && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 12, borderTop: '1px solid rgba(15, 23, 42, 0.07)' }}>
                          <div style={{ display: 'flex', height: 6, borderRadius: 999, overflow: 'hidden', background: 'rgba(15, 23, 42, 0.06)', gap: 2 }}>
                            {severityDistribution.filter((s) => s.count > 0).map((s) => (
                              <div
                                key={s.key}
                                title={`${s.label}: ${s.count}`}
                                style={{
                                  width: `${s.pct}%`,
                                  background: s.color,
                                  borderRadius: 999,
                                  transition: 'width 0.4s cubic-bezier(0.22, 1, 0.36, 1)',
                                }}
                              />
                            ))}
                          </div>
                          <div className="tabular-nums" style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: '0.75rem', color: '#475569' }}>
                            {severityDistribution.filter((s) => s.count > 0).map((s) => (
                              <span key={s.key} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                                <span style={{ width: 7, height: 7, borderRadius: '50%', background: s.color }} />
                                <span>{s.label}: <strong style={{ color: '#0f172a' }}>{s.count}</strong></span>
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>

                    <SecurityBentoWidgets
                      analyzer={analyzer}
                      graph={graph}
                      findings={findings}
                      onOpenTab={setActiveTab}
                    />

                    <RoutePostureMatrix
                      analyzer={analyzer}
                      findings={findings}
                      attackPaths={enrichedPaths}
                      onSelectPath={openPathInGraph}
                      onSelectTab={setActiveTab}
                    />

                    <div>
                      <div className="tf-section-label" style={{ marginBottom: 10 }}>
                        Exploit Chains & Standalone Findings
                      </div>
                      <AttackStoryFlow
                        attackPaths={enrichedPaths}
                        standaloneFindings={standaloneFindings}
                        unresolvedFindings={unresolvedFindings}
                        activePathId={activePathId}
                        onSelectPath={openPathInGraph}
                        chokepoints={chokepoints}
                        graph={graph}
                        analyzer={analyzer}
                        aiOutput={activeAiOutput}
                        onOpenAiTab={() => setActiveTab('ai')}
                      />
                    </div>
                  </div>
                </div>
              )}

              {activeTab === 'graph' && (
                <div style={{ flex: 1, height: '100%', minHeight: 0, display: 'flex', position: 'relative', overflow: 'hidden' }}>
                  <div style={{ flex: 1, position: 'relative', height: '100%', minWidth: 0, minHeight: 0, borderRight: '1px solid rgba(15, 23, 42, 0.08)' }}>
                    <AttackGraphCanvas
                      graph={graph}
                      analyzer={analyzer}
                      activePathId={activePathId}
                      onSelectNode={setSelectedNode}
                    />
                    <NodeDetailsDrawer
                      node={selectedNode}
                      onClose={() => setSelectedNode(null)}
                      onSelectPath={setActivePathId}
                    />
                  </div>

                  <div
                    style={{
                      width: 318,
                      flexShrink: 0,
                      height: '100%',
                      overflowY: 'auto',
                      padding: 14,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 14,
                      background: 'rgba(255, 255, 255, 0.65)',
                      backdropFilter: 'blur(20px) saturate(170%)',
                      WebkitBackdropFilter: 'blur(20px) saturate(170%)',
                    }}
                  >
                    {chokepoints.length > 0 && (
                      <ChokepointPanel
                        chokepoints={chokepoints}
                        graph={graph}
                        analyzer={analyzer}
                        onSelectPath={setActivePathId}
                      />
                    )}
                    <AttackPathsPanel
                      attackPaths={enrichedPaths}
                      standaloneFindings={standaloneFindings}
                      unresolvedFindings={unresolvedFindings}
                      activePathId={activePathId}
                      onSelectPath={setActivePathId}
                    />
                  </div>
                </div>
              )}

              {activeTab === 'table' && (
                <div style={{ flex: 1, overflowY: 'auto' }}>
                  <div style={{ maxWidth: 1380, margin: '0 auto' }}>
                    <FindingsTableView
                      findings={findings}
                      standaloneFindingIds={graph?.standaloneFindingIds || []}
                      unresolvedFindingIds={graph?.unresolvedFindingIds || []}
                      attackPaths={enrichedPaths}
                      selectedFindingId={selectedFindingId}
                      onSelectFindingId={setSelectedFindingId}
                      onSelectPath={openPathInGraph}
                      onOpenAiTab={() => setActiveTab('ai')}
                      coverage={analyzer?.coverage}
                      diagnostics={analyzer?.diagnostics || []}
                    />
                  </div>
                </div>
              )}

              {activeTab === 'ai' && (
                <div style={{ flex: 1, overflowY: 'auto' }}>
                  <div className="tf-fade-in" style={{ maxWidth: 1180, margin: '0 auto' }}>
                    <AiInsightsView
                      scan={activeScanData}
                      aiOutput={activeAiOutput}
                      isGeneratingAi={isGeneratingAi}
                      aiRequestError={aiRequestError}
                      onTriggerAi={handleTriggerAi}
                      onSelectPath={openPathInGraph}
                      isDevMockMode={isDevMockMode}
                    />
                  </div>
                </div>
              )}
            </>
          )}
        </main>
      </div>

      <ScanHistoryDrawer
        isOpen={historyOpen}
        onClose={() => setHistoryOpen(false)}
        scans={activeScanHistory}
        activeScanId={activeScanData?.id}
        onSelectScan={loadScanById}
        onRefresh={refreshHistory}
        isLoading={isRefreshingHistory}
      />

      {commandOpen && (
        <CommandPalette
          onClose={() => setCommandOpen(false)}
          onSelectTab={setActiveTab}
          onSelectFinding={openFindingInTable}
          onSelectPath={openPathInGraph}
          onRunScan={() => executeScan(selectedProjectId)}
          onOpenHistory={() => {
            refreshHistory();
            setHistoryOpen(true);
          }}
          onExportMarkdown={activeScanData?.status === 'COMPLETED' ? handleExportReport : null}
          findings={findings}
          attackPaths={enrichedPaths}
          isDevMockMode={isDevMockMode}
        />
      )}

      {toastMessage && (
        <div
          className="tf-fade-in"
          style={{
            position: 'fixed',
            bottom: 20,
            right: 20,
            zIndex: 130,
            background: '#0f172a',
            color: '#ffffff',
            padding: '10px 16px',
            borderRadius: 10,
            fontSize: '0.8rem',
            fontWeight: 600,
            boxShadow: '0 12px 28px rgba(15, 23, 42, 0.25)',
            display: 'flex',
            alignItems: 'center',
            gap: 8,
          }}
        >
          <CheckCircle2 size={15} color="#4ade80" />
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
}

export default App;
