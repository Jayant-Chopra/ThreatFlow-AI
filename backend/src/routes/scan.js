const express = require('express');
const multer = require('multer');
const path = require('node:path');

const { analyzeProject, analyzeAttackGraph, buildGraphFromFindings } = require('../services/mockAnalyzer');
const {
  createProject,
  registerBuiltInProjects,
  getProjectById,
  listProjects,
  createScan,
  completeScan,
  failScan,
  markScanRunning,
  getScanById,
  listScans,
  listFindingsByScanId,
} = require('../services/store');
const { getUploadRoot, extractUploadedProject } = require('../services/uploadService');

const router = express.Router();
const upload = multer({
  dest: getUploadRoot(),
  limits: { fileSize: 50 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ext === '.zip' || ext === '.js' || ext === '.json') {
      cb(null, true);
    } else {
      cb(new Error('Unsupported file type. Please upload a ZIP archive or JavaScript project file.'));
    }
  },
});

const builtInProjects = [
  { name: 'Express AST Test Suite', projectName: 'test-project', uploadPath: path.resolve(__dirname, '../../../analyzer/test-project') },
  { name: 'Demo Vulnerable App', projectName: 'demo-vuln-app', uploadPath: path.resolve(__dirname, '../../demo-vuln-app') },
  { name: 'Safe Clean Pipeline', projectName: 'pipeline-safe', uploadPath: path.resolve(__dirname, '../../../analyzer/test-project/safe') },
];
registerBuiltInProjects(builtInProjects);

function sendError(res, status, code, message, details = null) {
  return res.status(status).json({
    error: {
      code,
      message,
      ...(details ? { details } : {}),
    },
  });
}

function toClientScan(scan) {
  if (!scan) return null;
  return {
    id: scan.id,
    status: scan.status,
    createdAt: scan.createdAt,
    completedAt: scan.completedAt,
    analyzer: scan.status === 'COMPLETED' ? scan.analyzer : null,
    graph: scan.status === 'COMPLETED' ? scan.graph : null,
    error: scan.error,
  };
}

function executeScan(scanId, project) {
  setImmediate(() => {
    try {
      markScanRunning(scanId);
      const projectName = project.name;
      const analyzerOutput = analyzeProject({ projectName, projectPath: project.uploadPath });
      if (!analyzerOutput || analyzerOutput.schemaVersion !== '2.0' || !Array.isArray(analyzerOutput.findings)) {
        throw new Error('Analyzer returned an incompatible or malformed output payload.');
      }

      const graph = analyzeAttackGraph(analyzerOutput);
      completeScan(scanId, {
        analyzer: analyzerOutput,
        graph,
        summary: `Scan completed for ${projectName}`,
      });
    } catch (error) {
      failScan(scanId, error);
    }
  });
}

function executeScanSynchronously(project) {
  const analyzerOutput = analyzeProject({ projectName: project.name, projectPath: project.uploadPath });
  if (!analyzerOutput || analyzerOutput.schemaVersion !== '2.0' || !Array.isArray(analyzerOutput.findings)) {
    throw new Error('Analyzer returned an incompatible or malformed output payload.');
  }

  const graph = analyzeAttackGraph(analyzerOutput);
  const scan = createScan({ projectId: project.id, status: 'COMPLETED' });
  completeScan(scan.id, {
    analyzer: analyzerOutput,
    graph,
    summary: `Scan completed for ${project.name}`,
  });
  return getScanById(scan.id);
}

router.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'ThreatFlow AI backend' });
});

router.get('/projects', (req, res) => {
  res.json({ projects: listProjects() });
});

router.post('/projects/upload', upload.single('file'), (req, res) => {
  try {
    if (!req.file) return sendError(res, 400, 'INVALID_UPLOAD', 'No project file uploaded.');

    const projectName = req.body?.name || req.body?.projectName || path.basename(req.file.originalname, path.extname(req.file.originalname));
    const extracted = extractUploadedProject(req.file, projectName);
    const project = createProject({
      name: projectName,
      uploadPath: extracted.projectPath,
      source: 'upload',
    });

    res.status(201).json({ id: project.id, name: project.name });
  } catch (error) {
    sendError(res, 500, 'UPLOAD_FAILED', 'Project upload failed.', error.message);
  }
});

router.post('/scan', (req, res) => {
  const project = getProjectById(req.body?.projectId);

  if (!project) {
    if (req.body?.projectPath || req.body?.projectName) {
      const projectName = req.body.projectName || 'demo-project';
      const projectPath = req.body.projectPath;
      const legacyProject = createProject({ name: projectName, uploadPath: projectPath, source: 'legacy-request' });
      const legacyScan = executeScanSynchronously(legacyProject);

      return res.status(201).json({
        id: legacyScan.id,
        projectId: legacyProject.id,
        status: legacyScan.status,
        summary: legacyScan.summary,
        findings: legacyScan.analyzer?.findings || [],
        graph: legacyScan.graph,
        attackPaths: legacyScan.graph?.attackPaths || [],
        riskSummary: legacyScan.graph?.riskSummary || null,
        chokepoints: legacyScan.graph?.chokepoints || [],
        diagnostics: legacyScan.analyzer?.diagnostics || [],
      });
    }

    return sendError(res, 404, 'PROJECT_NOT_FOUND', 'Project not found.');
  }

  const scan = createScan({ projectId: project.id });
  executeScan(scan.id, project);
  return res.status(202).json({ scanId: scan.id, status: 'QUEUED' });
});

router.get('/scans', (req, res) => {
  res.json({ scans: listScans() });
});

router.get('/scans/:id', (req, res) => {
  const scan = getScanById(req.params.id);
  if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
  return res.json(toClientScan(scan));
});

router.get('/scans/:id/findings', (req, res) => {
  const scan = getScanById(req.params.id);
  if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
  if (scan.status !== 'COMPLETED') {
    return sendError(res, 409, 'SCAN_NOT_READY', 'Findings are unavailable until the scan completes.', { status: scan.status });
  }

  return res.json({
    scanId: scan.id,
    findings: scan.analyzer?.findings || [],
  });
});

router.get('/scans/:id/graph', (req, res) => {
  const scan = getScanById(req.params.id);
  if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
  if (scan.status !== 'COMPLETED') {
    return sendError(res, 409, 'SCAN_NOT_READY', 'Graph data is unavailable until the scan completes.', { status: scan.status });
  }

  return res.json(scan.graph || { schemaVersion: '2.0', nodes: [], edges: [], attackPaths: [], standaloneFindingIds: [], unresolvedFindingIds: [], riskSummary: null, chokepoints: [] });
});

// Legacy compatibility endpoints
router.post('/upload', upload.single('project'), (req, res) => {
  try {
    if (!req.file) return sendError(res, 400, 'INVALID_UPLOAD', 'No project file uploaded.');

    const projectName = req.body?.projectName || path.basename(req.file.originalname, path.extname(req.file.originalname));
    const extracted = extractUploadedProject(req.file, projectName);
    const project = createProject({ name: projectName, uploadPath: extracted.projectPath, source: 'legacy-upload' });
    const scan = executeScanSynchronously(project);

    return res.status(201).json({
      projectId: project.id,
      projectName,
      projectPath: extracted.projectPath,
      scanId: scan.id,
      findings: scan.analyzer?.findings || [],
      graph: scan.graph,
      attackPaths: scan.graph?.attackPaths || [],
      riskSummary: scan.graph?.riskSummary || null,
      chokepoints: scan.graph?.chokepoints || [],
      diagnostics: scan.analyzer?.diagnostics || [],
    });
  } catch (error) {
    return sendError(res, 500, 'UPLOAD_FAILED', 'Project upload and scan failed.', error.message);
  }
});

router.post('/scan/legacy', (req, res) => {
  const projectName = req.body?.projectName || 'demo-project';
  const projectPath = req.body?.projectPath;
  if (!projectPath) return sendError(res, 400, 'PROJECT_PATH_REQUIRED', 'projectPath is required by the legacy endpoint.');

  const project = createProject({ name: projectName, uploadPath: projectPath, source: 'legacy-request' });
  const scan = createScan({ projectId: project.id });
  const result = executeScanSynchronously(project);
  res.status(200).json(toClientScan(result));
});

module.exports = router;
