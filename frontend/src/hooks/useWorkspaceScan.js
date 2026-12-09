import { useState, useEffect, useCallback, useRef, useMemo } from 'react';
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
} from '../services/api';
import { getDevFixtureBundle } from '../services/devFixtures';
import { enrichAttackPaths, SEVERITY_ORDER } from '../services/scanUtils';

export function useWorkspaceScan() {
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
  const [selectedFindingId, setSelectedFindingId] = useState(null);
  const [backendOnline, setBackendOnline] = useState(false);
  const [isRefreshingHistory, setIsRefreshingHistory] = useState(false);
  const [liveReloadCount, setLiveReloadCount] = useState(0);

  const scanAbortRef = useRef(null);
  const aiAbortRef = useRef(null);

  const cancelActivePolling = useCallback(() => {
    scanAbortRef.current?.abort();
    aiAbortRef.current?.abort();
  }, []);

  const applyCompletedScan = useCallback((scan) => {
    setScanData(scan);
    setSelectedNode(null);
    setSelectedFindingId(null);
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

  const bootstrapLive = useCallback(() => {
    cancelActivePolling();
    setScanError(null);
    setAiOutput(null);
    setAiRequestError(null);
    setLiveReloadCount((c) => c + 1);
  }, [cancelActivePolling]);

  const handleToggleDevMode = useCallback(() => {
    const next = !isDevMockMode;
    setIsDevMockMode(next);
    if (next) {
      cancelActivePolling();
      const bundle = getDevFixtureBundle(devScenarioId);
      const firstPath = bundle.scan?.graph?.attackPaths?.[0]?.id || null;
      setActivePathId(firstPath);
      setSelectedNode(null);
      setSelectedFindingId(null);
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
    setSelectedFindingId(null);
  }, []);

  useEffect(() => {
    let active = true;
    const syncWorkspace = async () => {
      const online = await checkBackendHealth();
      if (!active) return;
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
        if (!active) return;
        setProjects(projList);
        setScanHistory(scansList);

        if (projList.length > 0) {
          setSelectedProjectId((prev) => (projList.some((p) => p.id === prev) ? prev : projList[0].id));
        }

        if (scansList.length > 0) {
          await loadScanById(scansList[0].id);
        } else {
          setScanData(null);
        }
      } catch (err) {
        if (!active) return;
        setScanError(err.message || 'Failed to load projects.');
      }
    };

    syncWorkspace();
    return () => {
      active = false;
      cancelActivePolling();
    };
  }, [liveReloadCount, loadScanById, cancelActivePolling]);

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

  const handleUploadFile = useCallback(
    async (e) => {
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
        await executeScan(uploaded.id);
      } catch (err) {
        setScanError(err.message || 'Upload failed.');
        setIsScanning(false);
        setScanStatusText('');
      }
    },
    [isDevMockMode, executeScan]
  );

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
  const riskSummary = useMemo(
    () =>
      graph?.riskSummary || {
        severityCounts: { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
        overallSeverity: null,
        findingCount: findings.length,
        attackPathCount: 0,
      },
    [graph, findings]
  );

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

  const severityDistribution = useMemo(() => {
    const counts = riskSummary.severityCounts || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    const total = (counts.CRITICAL || 0) + (counts.HIGH || 0) + (counts.MEDIUM || 0) + (counts.LOW || 0);
    return SEVERITY_ORDER.map((item) => {
      const count = counts[item.key] || 0;
      return {
        key: item.key,
        label: item.label,
        count,
        color: item.dot,
        pct: total > 0 ? Math.round((count / total) * 100) : 0,
      };
    });
  }, [riskSummary]);

  return {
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
  };
}
