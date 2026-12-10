const express = require('express');
const multer = require('multer');
const path = require('node:path');

const { analyzeProjectWithEvidence, analyzeAttackGraph } = require('../services/mockAnalyzer');
const { buildAiInput } = require('../services/aiContracts');
const {
  createProject,
  getProjectById,
  listProjects,
  createScan,
  completeScan,
  failScan,
  markScanRunning,
  getScanById,
  listScans,
  enqueueAiAnalysis,
  getAiAnalysis,
  setScanAiInput,
} = require('../services/store');
const { getUploadRoot, extractUploadedProject } = require('../services/uploadService');
const { builtInProjects, repositoryRoot } = require('../services/projectCatalog');
const { wakeScanWorker } = require('../services/scanWorker');
const { wakeAiWorker } = require('../services/aiWorker');

const router = express.Router();
const upload = multer({
  dest: getUploadRoot(),
  limits: { fileSize: 50 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ext === '.zip' || ext === '.js' || ext === '.json') {
      cb(null, true);
    } else {
      const error = new Error('Unsupported file type. Please upload a ZIP archive or JavaScript project file.');
      error.status = 400;
      cb(error);
    }
  },
});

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

async function executeScanSynchronously(project) {
  const scan = await createScan({ projectId: project.id });
  await markScanRunning(scan.id);
  try {
    const evidenceResult = analyzeProjectWithEvidence({ projectName: project.name, projectPath: project.uploadPath });
    const analyzerOutput = evidenceResult.output;
    if (!analyzerOutput || analyzerOutput.schemaVersion !== '2.0' || !Array.isArray(analyzerOutput.findings)) {
      throw new Error('Analyzer returned an incompatible or malformed output payload.');
    }

    const graph = analyzeAttackGraph(analyzerOutput);
    const aiInput = buildAiInput(scan.id, analyzerOutput, graph, evidenceResult.evidenceByFinding);
    await completeScan(scan.id, {
      analyzer: analyzerOutput,
      graph,
      aiInput,
      summary: `Scan completed for ${project.name}`,
    });
  } catch (error) {
    await failScan(scan.id, error);
    throw error;
  }
  return getScanById(scan.id);
}

function resolveBuiltInProject(projectPath, projectName) {
  const namedProject = builtInProjects.find((project) => project.projectName === projectName);
  if (namedProject) return namedProject;
  if (typeof projectPath !== 'string' || !projectPath.trim()) return null;

  const candidates = [
    path.resolve(process.cwd(), projectPath),
    path.resolve(repositoryRoot, projectPath),
    path.resolve(repositoryRoot, 'backend', projectPath),
  ];
  return builtInProjects.find((project) => candidates.includes(path.resolve(project.uploadPath))) || null;
}

router.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'ThreatFlow AI backend' });
});

router.get('/projects', async (req, res, next) => {
  try {
    res.json({ projects: await listProjects() });
  } catch (error) {
    next(error);
  }
});

router.post('/projects/upload', upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return sendError(res, 400, 'INVALID_UPLOAD', 'No project file uploaded.');

    const projectName = req.body?.name || req.body?.projectName || path.basename(req.file.originalname, path.extname(req.file.originalname));
    const extracted = extractUploadedProject(req.file, projectName);
    const project = await createProject({
      name: projectName,
      uploadPath: extracted.projectPath,
      source: 'upload',
    });

    res.status(201).json({ id: project.id, name: project.name });
  } catch (error) {
    next(error);
  }
});

router.post('/scan', async (req, res, next) => {
  try {
  const project = await getProjectById(req.body?.projectId);

  if (!project) {
    if (req.body?.projectPath || req.body?.projectName) {
      const catalogProject = resolveBuiltInProject(req.body.projectPath, req.body.projectName);
      if (!catalogProject) return sendError(res, 400, 'UNSUPPORTED_PROJECT_PATH', 'Only registered demo projects can be scanned by path.');
      const legacyProject = await createProject({ name: catalogProject.name, uploadPath: catalogProject.uploadPath, source: 'builtin' });
      const legacyScan = await executeScanSynchronously(legacyProject);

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

  const scan = await createScan({ projectId: project.id });
  wakeScanWorker();
  return res.status(202).json({ scanId: scan.id, status: 'QUEUED' });
  } catch (error) {
    return next(error);
  }
});

router.get('/scans', async (req, res, next) => {
  try {
    res.json({ scans: await listScans() });
  } catch (error) {
    next(error);
  }
});

router.get('/scans/:id', async (req, res, next) => {
  let scan;
  try {
    scan = await getScanById(req.params.id);
  } catch (error) {
    return next(error);
  }
  if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
  return res.json(toClientScan(scan));
});

router.get('/scans/:id/findings', async (req, res, next) => {
  let scan;
  try {
    scan = await getScanById(req.params.id);
  } catch (error) {
    return next(error);
  }
  if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
  if (scan.status !== 'COMPLETED') {
    return sendError(res, 409, 'SCAN_NOT_READY', 'Findings are unavailable until the scan completes.', { status: scan.status });
  }

  return res.json({
    scanId: scan.id,
    findings: scan.analyzer?.findings || [],
  });
});

router.get('/scans/:id/graph', async (req, res, next) => {
  let scan;
  try {
    scan = await getScanById(req.params.id);
  } catch (error) {
    return next(error);
  }
  if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
  if (scan.status !== 'COMPLETED') {
    return sendError(res, 409, 'SCAN_NOT_READY', 'Graph data is unavailable until the scan completes.', { status: scan.status });
  }

  return res.json(scan.graph || { schemaVersion: '2.0', nodes: [], edges: [], attackPaths: [], standaloneFindingIds: [], unresolvedFindingIds: [], riskSummary: null, chokepoints: [] });
});

router.post('/scans/:id/ai-analysis', async (req, res, next) => {
  try {
    const scan = await getScanById(req.params.id);
    if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
    if (scan.status !== 'COMPLETED') {
      return sendError(res, 409, 'SCAN_NOT_READY', 'AI analysis requires a completed scan.', { status: scan.status });
    }

    let aiInput = scan.aiInput;
    if (!aiInput) {
      aiInput = buildAiInput(scan.id, scan.analyzer, scan.graph, {});
      await setScanAiInput(scan.id, aiInput);
    }

    const output = await enqueueAiAnalysis(scan.id);
    if (output.status === 'QUEUED') wakeAiWorker();
    return res.status(output.status === 'COMPLETED' ? 200 : 202).json(output);
  } catch (error) {
    return next(error);
  }
});

router.get('/scans/:id/ai-analysis', async (req, res, next) => {
  try {
    const scan = await getScanById(req.params.id);
    if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
    const output = await getAiAnalysis(scan.id);
    if (!output) return sendError(res, 404, 'AI_NOT_REQUESTED', 'AI analysis has not been requested for this scan.');
    return res.json(output);
  } catch (error) {
    return next(error);
  }
});

router.get('/scans/:id/ai-report', async (req, res, next) => {
  try {
    const scan = await getScanById(req.params.id);
    if (!scan) return sendError(res, 404, 'SCAN_NOT_FOUND', 'Scan not found.');
    const output = await getAiAnalysis(scan.id);
    if (!output) return sendError(res, 404, 'AI_NOT_REQUESTED', 'AI analysis has not been requested for this scan.');
    if (output.status !== 'COMPLETED' || !output.report) {
      return sendError(res, 409, 'AI_NOT_READY', 'The AI report is not ready yet.', { status: output.status });
    }
    return res.json({ scanId: scan.id, report: output.report });
  } catch (error) {
    return next(error);
  }
});

// Legacy compatibility endpoints
router.post('/upload', upload.single('project'), async (req, res, next) => {
  try {
    if (!req.file) return sendError(res, 400, 'INVALID_UPLOAD', 'No project file uploaded.');

    const projectName = req.body?.projectName || path.basename(req.file.originalname, path.extname(req.file.originalname));
    const extracted = extractUploadedProject(req.file, projectName);
    const project = await createProject({ name: projectName, uploadPath: extracted.projectPath, source: 'legacy-upload' });
    const scan = await executeScanSynchronously(project);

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
    return next(error);
  }
});

router.post('/scan/legacy', async (req, res, next) => {
  try {
    const catalogProject = resolveBuiltInProject(req.body?.projectPath, req.body?.projectName);
    if (!catalogProject) return sendError(res, 400, 'UNSUPPORTED_PROJECT_PATH', 'Only registered demo projects can be scanned by path.');
    const project = await createProject({ name: catalogProject.name, uploadPath: catalogProject.uploadPath, source: 'builtin' });
    const result = await executeScanSynchronously(project);
    return res.status(200).json(toClientScan(result));
  } catch (error) {
    return next(error);
  }
});

module.exports = router;
