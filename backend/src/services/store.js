const state = {
  projects: [],
  scans: [],
  findings: [],
};

let idCounter = 0;

const makeId = (prefix) => {
  idCounter += 1;
  return `${prefix}_${String(idCounter).padStart(6, '0')}`;
};

function createProject({ name, uploadPath = null, source = 'upload' }) {
  const existing = state.projects.find((project) => project.name === name && project.uploadPath === uploadPath);
  if (existing) return existing;

  const project = {
    id: makeId('project'),
    name,
    uploadPath,
    source,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  state.projects.push(project);
  return project;
}

function registerBuiltInProjects(projects) {
  projects.forEach((project) => {
    createProject({ name: project.name, uploadPath: project.uploadPath, source: 'builtin' });
  });
}

function getProjectById(projectId) {
  return state.projects.find((project) => project.id === projectId) || null;
}

function listProjects() {
  return state.projects.map(({ id, name, source, createdAt }) => ({ id, name, source, createdAt }));
}

function createScan({ projectId, status = 'QUEUED', summary = null }) {
  const now = new Date().toISOString();
  const scan = {
    id: makeId('scan'),
    projectId,
    status,
    summary,
    createdAt: now,
    completedAt: null,
    analyzer: null,
    graph: null,
    attackPaths: null,
    riskSummary: null,
    chokepoints: null,
    diagnostics: null,
    error: null,
    updatedAt: now,
  };

  state.scans.push(scan);
  return scan;
}

function updateScan(scanId, changes) {
  const scan = getScanById(scanId);
  if (!scan) return null;

  Object.assign(scan, changes, { updatedAt: new Date().toISOString() });
  return scan;
}

function completeScan(scanId, { analyzer, graph, summary = null }) {
  const now = new Date().toISOString();
  const scan = updateScan(scanId, {
    status: 'COMPLETED',
    summary,
    analyzer,
    graph,
    attackPaths: graph?.attackPaths || [],
    riskSummary: graph?.riskSummary || null,
    chokepoints: graph?.chokepoints || null,
    diagnostics: analyzer?.diagnostics || null,
    completedAt: now,
    error: null,
  });

  if (!scan) return null;

  state.findings = state.findings.filter((finding) => finding.scanId !== scanId);
  (analyzer?.findings || []).forEach((finding) => {
    state.findings.push({
      id: finding.id,
      scanId,
      type: finding.type,
      severity: finding.severity,
      file: finding.file,
      line: finding.line,
      source: finding.source ?? null,
      sink: finding.sink ?? null,
      route: finding.route ?? null,
      evidence: finding.evidence ?? null,
      title: finding.title ?? null,
      createdAt: now,
    });
  });

  return scan;
}

function failScan(scanId, error) {
  return updateScan(scanId, {
    status: 'FAILED',
    completedAt: new Date().toISOString(),
    analyzer: null,
    graph: null,
    attackPaths: null,
    riskSummary: null,
    chokepoints: null,
    diagnostics: null,
    error: {
      code: 'SCAN_FAILED',
      message: error instanceof Error ? error.message : String(error),
    },
  });
}

function markScanRunning(scanId) {
  return updateScan(scanId, { status: 'RUNNING', error: null });
}

function createFinding({ scanId, type, severity, file, line, source, sink, route = null, evidence = null, title = null }) {
  const finding = {
    id: makeId('finding'),
    scanId,
    type,
    severity,
    file,
    line,
    source,
    sink,
    route,
    evidence,
    title,
    createdAt: new Date().toISOString(),
  };

  state.findings.push(finding);
  return finding;
}

function getScanById(scanId) {
  return state.scans.find((scan) => scan.id === scanId) || null;
}

function listScans() {
  return state.scans
    .slice()
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .map(({ id, status, createdAt, completedAt, projectId }) => ({ id, status, createdAt, completedAt, projectId }));
}

function listFindingsByScanId(scanId) {
  return state.findings.filter((finding) => finding.scanId === scanId);
}

module.exports = {
  state,
  createProject,
  registerBuiltInProjects,
  getProjectById,
  listProjects,
  createScan,
  updateScan,
  completeScan,
  failScan,
  markScanRunning,
  createFinding,
  getScanById,
  listScans,
  listFindingsByScanId,
};
