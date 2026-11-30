import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import {
  Shield,
  Activity,
  LayoutGrid,
  GitFork,
  Sparkles,
  List,
  Play,
  Upload,
  AlertCircle,
  RotateCcw,
  History,
  FlaskConical,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import {
  checkBackendHealth,
  listProjects,
  uploadProject,
  createScan,
  listScans,
  getScan,
  pollScanUntilTerminal,
  triggerAiAnalysis,
  getAiAnalysis,
  pollAiAnalysisUntilTerminal,
  getBackendProtocol,
} from './services/api';
import {
  DEV_FIXTURE_SCENARIOS,
  getDevFixtureBundle,
} from './services/devFixtures';
import { enrichAttackPaths } from './services/scanUtils';
import { AttackGraphCanvas } from './components/AttackGraphCanvas';
import { AttackStoryFlow } from './components/AttackStoryFlow';
import { AttackPathsPanel } from './components/AttackPathsPanel';
import { ChokepointPanel } from './components/ChokepointPanel';
import { AiInsightsView } from './components/AiInsightsView';
import { FindingsTableView } from './components/FindingsTableView';
import { NodeDetailsDrawer } from './components/NodeDetailsDrawer';
import { ScanHistoryDrawer } from './components/ScanHistoryDrawer';
import { CoverageDiagnosticsBanner } from './components/CoverageDiagnosticsBanner';

export function App() {
  const [activeTab, setActiveTab] = useState('story');
  const [isDevMockMode, setIsDevMockMode] = useState(false);
  const [devScenarioId, setDevScenarioId] = useState('fixture-mixed');

  const [projects, setProjects] = useState([]);
  const [selectedProjectId, setSelectedProjectId] = useState('');
  const [scanHistory, setScanHistory] = useState([]);
  const [scanData, setScanData] = useState(null);
  const [scanStatusText, setScanStatusText] = useState('');
  const [scanError, setScanError] = useState(null);
  const [isScanning, setIsScanning] = useState(false);

  const [aiOutput, setAiOutput] = useState(null);
  const [isGeneratingAi, setIsGeneratingAi] = useState(false);
  const [aiRequestError, setAiRequestError] = useState(null);

  const [activePathId, setActivePathId] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [backendOnline, setBackendOnline] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [isRefreshingHistory, setIsRefreshingHistory] = useState(false);

  const fileInputRef = useRef(null);
  const scanAbortRef = useRef(null);
  const aiAbortRef = useRef(null);

  const cancelActivePolling = useCallback(() => {
    scanAbortRef.current?.abort();
    aiAbortRef.current?.abort();
  }, []);

  const applyCompletedScan = useCallback((scan) => {
    setScanData(scan);
    setSelectedNode(null);
    const paths = scan?.graph?.attackPaths || [];
    setActivePathId(paths.length > 0 ? paths[0].id : null);
  }, []);

  const loadAiForScan = useCallback(async (scanId, signal) => {
    setAiRequestError(null);
    try {
      const existing = await getAiAnalysis(scanId, { signal });
      setAiOutput(existing);
      if (existing && (existing.status === 'QUEUED' || existing.status === 'RUNNING')) {
        setIsGeneratingAi(true);
        const terminal = await pollAiAnalysisUntilTerminal(scanId, {
          signal,
          onStatus: (update) => setAiOutput(update),
        });
        setAiOutput(terminal);
        setIsGeneratingAi(false);
      }
    } catch (err) {
      if (err?.code === 'REQUEST_ABORTED') return;
      setAiRequestError(err.message || 'Could not load AI analysis.');
    }
  }, []);

  const loadScanById = useCallback(
    async (scanId) => {
      if (isDevMockMode) return;
      cancelActivePolling();
      const scanController = new AbortController();
      scanAbortRef.current = scanController;

      setIsScanning(true);
      setScanError(null);
      setAiOutput(null);
      setAiRequestError(null);
      setScanStatusText('Loading scan...');

      try {
        const scan = await getScan(scanId, { signal: scanController.signal });
        if (scan.status === 'QUEUED' || scan.status === 'RUNNING') {
          setScanStatusText(`Scanning (${scan.status.toLowerCase()})...`);
          const terminalScan = await pollScanUntilTerminal(scanId, {
            signal: scanController.signal,
            onStatus: (s) => setScanStatusText(`Scanning (${s.status.toLowerCase()})...`),
          });
          if (terminalScan.status === 'FAILED') {
            setScanData(terminalScan);
            setScanError(terminalScan.error?.message || 'Scan failed.');
            return;
          }
          applyCompletedScan(terminalScan);
          const aiController = new AbortController();
          aiAbortRef.current = aiController;
          await loadAiForScan(terminalScan.id, aiController.signal);
        } else if (scan.status === 'FAILED') {
          setScanData(scan);
          setScanError(scan.error?.message || 'Scan failed.');
        } else {
          applyCompletedScan(scan);
          const aiController = new AbortController();
          aiAbortRef.current = aiController;
          await loadAiForScan(scan.id, aiController.signal);
        }
      } catch (err) {
        if (err?.code === 'REQUEST_ABORTED') return;
        setScanError(err.message || 'Failed to load scan.');
        setScanData(null);
      } finally {
        setIsScanning(false);
        setScanStatusText('');
      }
    },
    [isDevMockMode, cancelActivePolling, applyCompletedScan, loadAiForScan]
  );

  const bootstrapLive = useCallback(async () => {
    cancelActivePolling();
    setScanError(null);
    setAiOutput(null);
    setAiRequestError(null);

    const online = await checkBackendHealth();
    setBackendOnline(online);
    if (!online) {
      setScanError('Backend server is offline.');
      setProjects([]);
      setScanHistory([]);
      setScanData(null);
      return;
    }

    try {
      const [projList, scansList] = await Promise.all([listProjects(), listScans()]);
      setProjects(projList);
      setScanHistory(scansList);

      if (projList.length > 0) {
        setSelectedProjectId((prev) => (projList.some((p) => p.id === prev) ? prev : projList[0].id));
      }

      if (scansList.length > 0) {
        await loadScanById(scansList[0].id);
      } else if (projList.length > 0 && getBackendProtocol() === 'v1-legacy') {
        const created = await createScan(projList[0].id);
        const terminalScan = await pollScanUntilTerminal(created.scanId);
        const updatedScans = await listScans();
        setScanHistory(updatedScans);
        applyCompletedScan(terminalScan);
      } else {
        setScanData(null);
      }
    } catch (err) {
      setScanError(err.message || 'Failed to load projects.');
    }
  }, [cancelActivePolling, loadScanById, applyCompletedScan]);

  const handleToggleDevMode = useCallback(() => {
    const next = !isDevMockMode;
    setIsDevMockMode(next);
    if (next) {
      cancelActivePolling();
      const bundle = getDevFixtureBundle(devScenarioId);
      const firstPath = bundle.scan?.graph?.attackPaths?.[0]?.id || null;
      setActivePathId(firstPath);
      setSelectedNode(null);
    } else {
      bootstrapLive();
    }
  }, [isDevMockMode, cancelActivePolling, devScenarioId, bootstrapLive]);

  const handleChangeDevScenario = useCallback((nextScenarioId) => {
    setDevScenarioId(nextScenarioId);
    const bundle = getDevFixtureBundle(nextScenarioId);
    const firstPath = bundle.scan?.graph?.attackPaths?.[0]?.id || null;
    setActivePathId(firstPath);
    setSelectedNode(null);
  }, []);

  useEffect(() => {
    let active = true;
    const init = async () => {
      const online = await checkBackendHealth();
      if (!active) return;
      setBackendOnline(online);
      if (!online) {
        setScanError('Backend server is offline.');
        return;
      }

      try {
        const [projList, scansList] = await Promise.all([listProjects(), listScans()]);
        if (!active) return;
        setProjects(projList);
        setScanHistory(scansList);
        if (projList.length > 0) {
          setSelectedProjectId((prev) => (projList.some((p) => p.id === prev) ? prev : projList[0].id));
        }
        if (scansList.length > 0) {
          await loadScanById(scansList[0].id);
        } else if (projList.length > 0 && getBackendProtocol() === 'v1-legacy') {
          setIsScanning(true);
          setScanStatusText('Scanning project...');
          const created = await createScan(projList[0].id);
          if (!active) return;
          const terminalScan = await pollScanUntilTerminal(created.scanId);
          if (!active) return;
          const updatedScans = await listScans();
          if (!active) return;
          setScanHistory(updatedScans);
          applyCompletedScan(terminalScan);
          setIsScanning(false);
          setScanStatusText('');
        }
      } catch (err) {
        if (!active) return;
        setIsScanning(false);
        setScanStatusText('');
        setScanError(err.message || 'Failed to load projects.');
      }
    };

    init();
    return () => {
      active = false;
      cancelActivePolling();
    };
  }, [loadScanById, cancelActivePolling, applyCompletedScan]);

  const refreshHistory = useCallback(async () => {
    if (isDevMockMode) return;
    setIsRefreshingHistory(true);
    try {
      const scansList = await listScans();
      setScanHistory(scansList);
    } catch {
      // Keep existing history
    } finally {
      setIsRefreshingHistory(false);
    }
  }, [isDevMockMode]);

  const executeScan = useCallback(
    async (projectId) => {
      if (isDevMockMode || !projectId) return;
      cancelActivePolling();
      const controller = new AbortController();
      scanAbortRef.current = controller;

      setIsScanning(true);
      setScanError(null);
      setAiOutput(null);
      setAiRequestError(null);
      setScanStatusText('Scanning project...');

      try {
        const online = await checkBackendHealth();
        setBackendOnline(online);

        const created = await createScan(projectId);
        const scanId = created.scanId;

        const terminalScan = await pollScanUntilTerminal(scanId, {
          signal: controller.signal,
          onStatus: (s) => setScanStatusText(`Scanning (${s.status.toLowerCase()})...`),
        });

        await refreshHistory();

        if (terminalScan.status === 'FAILED') {
          setScanData(terminalScan);
          setScanError(terminalScan.error?.message || 'Scan failed.');
          return;
        }

        applyCompletedScan(terminalScan);
      } catch (err) {
        if (err?.code === 'REQUEST_ABORTED') return;
        setScanError(err.message || 'Scan failed.');
        setScanData(null);
        setActivePathId(null);
      } finally {
        setIsScanning(false);
        setScanStatusText('');
      }
    },
    [isDevMockMode, cancelActivePolling, refreshHistory, applyCompletedScan]
  );

  const handleUploadFile = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || isDevMockMode) return;

    setIsScanning(true);
    setScanError(null);
    setScanStatusText(`Uploading ${file.name}...`);

    try {
      const uploaded = await uploadProject(file);
      const projList = await listProjects();
      setProjects(projList);
      setSelectedProjectId(uploaded.id);
      if (uploaded._immediateScan) {
        await refreshHistory();
        applyCompletedScan(uploaded._immediateScan);
        setIsScanning(false);
        setScanStatusText('');
      } else {
        await executeScan(uploaded.id);
      }
    } catch (err) {
      setScanError(err.message || 'Upload failed.');
      setIsScanning(false);
      setScanStatusText('');
    }
  };

  const handleTriggerAi = useCallback(async () => {
    if (!scanData?.id || scanData.status !== 'COMPLETED' || isDevMockMode) return;
    aiAbortRef.current?.abort();
    const controller = new AbortController();
    aiAbortRef.current = controller;

    setIsGeneratingAi(true);
    setAiRequestError(null);

    try {
      const initial = await triggerAiAnalysis(scanData.id);
      setAiOutput(initial);
      if (initial.status === 'COMPLETED' || initial.status === 'FAILED') {
        setIsGeneratingAi(false);
        return;
      }

      const terminal = await pollAiAnalysisUntilTerminal(scanData.id, {
        signal: controller.signal,
        onStatus: (update) => setAiOutput(update),
      });
      setAiOutput(terminal);
    } catch (err) {
      if (err?.code === 'REQUEST_ABORTED') return;
      setAiRequestError(err.message || 'Could not generate AI report.');
    } finally {
      setIsGeneratingAi(false);
    }
  }, [scanData, isDevMockMode]);

  const devBundle = useMemo(
    () => (isDevMockMode ? getDevFixtureBundle(devScenarioId) : null),
    [isDevMockMode, devScenarioId]
  );

  const activeProjects = isDevMockMode ? devBundle.projects : projects;
  const activeScanHistory = isDevMockMode ? devBundle.scans : scanHistory;
  const activeScanData = isDevMockMode ? devBundle.scan : scanData;
  const activeAiOutput = isDevMockMode ? devBundle.ai : aiOutput;
  const activeScanError = isDevMockMode ? null : scanError;
  const activeIsScanning = isDevMockMode ? false : isScanning;

  const analyzer = activeScanData?.analyzer || null;
  const graph = activeScanData?.graph || null;
  const findings = useMemo(() => analyzer?.findings || [], [analyzer]);
  const riskSummary = graph?.riskSummary || {
    severityCounts: { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
    overallSeverity: null,
    findingCount: findings.length,
    attackPathCount: 0,
  };

  const enrichedPaths = useMemo(() => enrichAttackPaths(graph, analyzer), [graph, analyzer]);

  const standaloneFindings = useMemo(() => {
    const ids = new Set(graph?.standaloneFindingIds || []);
    return findings.filter((f) => ids.has(f.id));
  }, [findings, graph]);

  const unresolvedFindings = useMemo(() => {
    const ids = new Set(graph?.unresolvedFindingIds || []);
    return findings.filter((f) => ids.has(f.id));
  }, [findings, graph]);

  const chokepoints = graph?.chokepoints || [];

  const tabs = [
    { id: 'story', icon: LayoutGrid, label: 'Summary' },
    { id: 'graph', icon: GitFork, label: 'Flow Map' },
    { id: 'table', icon: List, label: `Issues (${findings.length})` },
    { id: 'ai', icon: Sparkles, label: 'AI Fix' },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100vh', width: '100vw', background: '#f5f5f7', color: '#1d1d1f', overflow: 'hidden' }}>
      {/* Apple Frosted Top Navigation */}
      <header
        style={{
          height: 62,
          flexShrink: 0,
          padding: '0 28px',
          borderBottom: '1px solid rgba(0, 0, 0, 0.08)',
          background: 'rgba(255, 255, 255, 0.82)',
          backdropFilter: 'blur(20px)',
          WebkitBackdropFilter: 'blur(20px)',
          display: 'grid',
          gridTemplateColumns: '1fr auto 1fr',
          alignItems: 'center',
          gap: 16,
          zIndex: 20,
        }}
      >
        {/* Left: Apple-clean Brand */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div
            style={{
              width: 32,
              height: 32,
              borderRadius: 9,
              background: 'linear-gradient(180deg, #0a84ff, #0071e3)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 2px 8px rgba(0, 113, 227, 0.25)',
            }}
          >
            <Shield size={17} color="#ffffff" strokeWidth={2.2} />
          </div>
          <span style={{ fontWeight: 700, fontSize: '1.02rem', letterSpacing: '-0.02em', color: '#1d1d1f' }}>
            ThreatFlow
          </span>
          {!isDevMockMode && (
            <span
              title={backendOnline ? 'Backend Connected' : 'Backend Offline'}
              style={{
                width: 8,
                height: 8,
                borderRadius: '50%',
                background: activeScanError ? '#ff3b30' : backendOnline ? '#28cd41' : '#ff9500',
              }}
            />
          )}
        </div>

        {/* Center: Apple Segmented Control */}
        <nav
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 2,
            background: 'rgba(0, 0, 0, 0.05)',
            padding: 3,
            borderRadius: 999,
          }}
        >
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6,
                  padding: '6px 15px',
                  borderRadius: 999,
                  border: 'none',
                  cursor: 'pointer',
                  fontSize: '0.83rem',
                  fontWeight: active ? 600 : 500,
                  background: active ? '#ffffff' : 'transparent',
                  color: active ? '#1d1d1f' : '#6e6e73',
                  boxShadow: active ? '0 1px 4px rgba(0, 0, 0, 0.1)' : 'none',
                  transition: 'all 0.16s ease',
                }}
              >
                <Icon size={14} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Right: Clean Actions */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 8 }}>
          {!isDevMockMode && (
            <>
              <button
                className="tf-btn-ghost"
                onClick={() => {
                  refreshHistory();
                  setHistoryOpen(true);
                }}
                style={{ padding: '7px 12px', fontSize: '0.8rem' }}
              >
                <History size={14} />
                <span>History</span>
              </button>

              <button
                className="tf-btn-ghost"
                onClick={() => fileInputRef.current?.click()}
                disabled={activeIsScanning}
                style={{ padding: '7px 12px', fontSize: '0.8rem' }}
              >
                <Upload size={14} />
                <span>Upload ZIP</span>
              </button>
              <input
                type="file"
                ref={fileInputRef}
                onChange={handleUploadFile}
                accept=".zip"
                style={{ display: 'none' }}
              />

              <button
                className="tf-btn-primary"
                disabled={activeIsScanning || !selectedProjectId}
                onClick={() => executeScan(selectedProjectId)}
                style={{ padding: '7px 16px', fontSize: '0.82rem' }}
              >
                {activeIsScanning ? <Activity size={14} className="pulse-dot" /> : <Play size={14} />}
                <span>{activeIsScanning ? 'Scanning' : 'Scan'}</span>
              </button>
            </>
          )}

          <button
            className="tf-btn-ghost"
            onClick={handleToggleDevMode}
            style={{
              padding: '7px 12px',
              fontSize: '0.8rem',
              background: isDevMockMode ? 'rgba(0, 113, 227, 0.1)' : undefined,
              color: isDevMockMode ? '#0071e3' : '#6e6e73',
              borderColor: isDevMockMode ? 'rgba(0, 113, 227, 0.25)' : undefined,
            }}
          >
            <FlaskConical size={14} />
            <span>{isDevMockMode ? 'Sample Mode' : 'Demo'}</span>
          </button>
        </div>
      </header>

      {/* Partial Coverage Warning */}
      {!activeScanError && !activeIsScanning && analyzer && (
        <CoverageDiagnosticsBanner coverage={analyzer.coverage} diagnostics={analyzer.diagnostics} />
      )}

      {/* Main Content */}
      <main style={{ flex: 1, minHeight: 0, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
        {activeScanError && !activeIsScanning && (
          <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
            <div className="tf-card" style={{ maxWidth: 420, width: '100%', padding: 32, textAlign: 'center' }}>
              <AlertCircle size={34} color="#ff3b30" style={{ margin: '0 auto 12px' }} />
              <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#1d1d1f' }}>Server Offline</h2>
              <p style={{ fontSize: '0.88rem', color: '#6e6e73', marginTop: 6 }}>
                Start the backend server or open Sample Mode to preview.
              </p>
              <div style={{ display: 'flex', justifyContent: 'center', gap: 10, marginTop: 22 }}>
                <button className="tf-btn-primary" onClick={handleToggleDevMode}>
                  <FlaskConical size={14} />
                  <span>Open Sample</span>
                </button>
                <button className="tf-btn-ghost" onClick={bootstrapLive}>
                  <RotateCcw size={14} />
                  <span>Retry</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {activeIsScanning && (
          <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 12 }}>
            <Activity size={28} color="#0071e3" className="pulse-dot" />
            <div style={{ fontSize: '0.96rem', fontWeight: 600, color: '#1d1d1f' }}>{scanStatusText || 'Scanning...'}</div>
          </div>
        )}

        {!activeScanError && !activeIsScanning && !activeScanData && (
          <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
            <div style={{ textAlign: 'center', maxWidth: 380 }}>
              <Shield size={36} color="#0071e3" style={{ margin: '0 auto 12px' }} />
              <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#1d1d1f' }}>No Scan Yet</h2>
              <p style={{ fontSize: '0.88rem', color: '#6e6e73', marginTop: 6 }}>
                Click Scan or Upload ZIP above to check a project.
              </p>
            </div>
          </div>
        )}

        {!activeScanError && !activeIsScanning && activeScanData && (
          <>
            {activeTab === 'story' && (
              <div style={{ flex: 1, overflowY: 'auto' }}>
                <div style={{ maxWidth: 960, margin: '0 auto', padding: '28px 24px 48px', display: 'flex', flexDirection: 'column', gap: 20 }}>
                  {/* Apple Clean Hero Card */}
                  <div
                    className="tf-card"
                    style={{
                      padding: '24px 28px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexWrap: 'wrap',
                      gap: 20,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                      <div
                        style={{
                          width: 48,
                          height: 48,
                          borderRadius: 14,
                          background: findings.length === 0 ? 'rgba(40, 205, 65, 0.14)' : 'rgba(255, 59, 48, 0.12)',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          flexShrink: 0,
                        }}
                      >
                        {findings.length === 0 ? (
                          <CheckCircle2 size={24} color="#28cd41" />
                        ) : (
                          <AlertTriangle size={24} color="#ff3b30" />
                        )}
                      </div>
                      <div>
                        <h1 style={{ fontSize: '1.5rem', fontWeight: 700, letterSpacing: '-0.025em', color: '#1d1d1f' }}>
                          {findings.length === 0
                            ? 'Everything Looks Safe'
                            : `${findings.length} Security Risk${findings.length === 1 ? '' : 's'} Found`}
                        </h1>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 4, fontSize: '0.86rem', color: '#6e6e73' }}>
                          <span>Risk: <strong style={{ color: riskSummary.overallSeverity ? '#ff9500' : '#28cd41' }}>{riskSummary.overallSeverity || 'None'}</strong></span>
                          <span>•</span>
                          <span>{riskSummary.attackPathCount} Flow Path{riskSummary.attackPathCount === 1 ? '' : 's'}</span>
                          <span>•</span>
                          <span>{analyzer?.routes?.length ?? 0} URLs</span>
                        </div>
                      </div>
                    </div>

                    {/* Apple Pill Project Picker */}
                    <div>
                      {isDevMockMode ? (
                        <select
                          value={devScenarioId}
                          onChange={(e) => handleChangeDevScenario(e.target.value)}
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
                          {DEV_FIXTURE_SCENARIOS.map((sc) => (
                            <option key={sc.id} value={sc.id}>
                              {sc.label}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <select
                          value={selectedProjectId}
                          onChange={(e) => {
                            const nextId = e.target.value;
                            setSelectedProjectId(nextId);
                            executeScan(nextId);
                          }}
                          disabled={activeProjects.length === 0 || activeIsScanning}
                          style={{
                            padding: '8px 14px',
                            background: '#f2f2f7',
                            border: '1px solid rgba(0, 0, 0, 0.08)',
                            borderRadius: 999,
                            color: '#1d1d1f',
                            fontSize: '0.84rem',
                            fontWeight: 500,
                            outline: 'none',
                            minWidth: 230,
                          }}
                        >
                          {activeProjects.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                        </select>
                      )}
                    </div>
                  </div>

                  {/* Clean Expandable Issue Cards */}
                  <AttackStoryFlow
                    attackPaths={enrichedPaths}
                    standaloneFindings={standaloneFindings}
                    unresolvedFindings={unresolvedFindings}
                    activePathId={activePathId}
                    onSelectPath={(pathId) => {
                      setActivePathId(pathId);
                      setActiveTab('graph');
                    }}
                    chokepoints={chokepoints}
                    graph={graph}
                    analyzer={analyzer}
                    aiOutput={activeAiOutput}
                    onOpenAiTab={() => setActiveTab('ai')}
                  />
                </div>
              </div>
            )}

            {activeTab === 'graph' && (
              <div style={{ flex: 1, height: '100%', minHeight: 0, display: 'flex', position: 'relative', overflow: 'hidden' }}>
                <div style={{ flex: 1, position: 'relative', height: '100%', minWidth: 0, minHeight: 0, borderRight: '1px solid rgba(0, 0, 0, 0.08)' }}>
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

                <div style={{ width: 310, flexShrink: 0, height: '100%', overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 14, background: '#f5f5f7' }}>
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
                <div style={{ maxWidth: 960, margin: '0 auto' }}>
                  <FindingsTableView
                    findings={findings}
                    standaloneFindingIds={graph?.standaloneFindingIds || []}
                    unresolvedFindingIds={graph?.unresolvedFindingIds || []}
                    coverage={analyzer?.coverage}
                    diagnostics={analyzer?.diagnostics || []}
                  />
                </div>
              </div>
            )}

            {activeTab === 'ai' && (
              <div style={{ flex: 1, overflowY: 'auto' }}>
                <div style={{ maxWidth: 900, margin: '0 auto' }}>
                  <AiInsightsView
                    scan={activeScanData}
                    aiOutput={activeAiOutput}
                    isGeneratingAi={isGeneratingAi}
                    aiRequestError={aiRequestError}
                    onTriggerAi={handleTriggerAi}
                    onSelectPath={(pathId) => {
                      setActivePathId(pathId);
                      setActiveTab('graph');
                    }}
                    isDevMockMode={isDevMockMode}
                    onPreviewSample={() => {
                      setIsDevMockMode(true);
                      setDevScenarioId('fixture-mixed');
                    }}
                  />
                </div>
              </div>
            )}
          </>
        )}
      </main>

      <ScanHistoryDrawer
        isOpen={historyOpen}
        onClose={() => setHistoryOpen(false)}
        scans={activeScanHistory}
        activeScanId={activeScanData?.id}
        onSelectScan={(scanId) => loadScanById(scanId)}
        onRefresh={refreshHistory}
        isLoading={isRefreshingHistory}
      />
    </div>
  );
}

export default App;
