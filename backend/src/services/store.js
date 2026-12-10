const { PrismaClient, Prisma } = require('@prisma/client');
const { randomUUID } = require('node:crypto');

const memory = { projects: [], scans: [], findings: [], aiAnalyses: [] };
let prisma = null;
let idCounter = 0;

const memoryId = (prefix) => {
  idCounter += 1;
  return `${prefix}_${String(idCounter).padStart(6, '0')}`;
};

const toIso = (value) => value instanceof Date ? value.toISOString() : value;

function normalizeProject(project) {
  if (!project) return null;
  return { ...project, createdAt: toIso(project.createdAt), updatedAt: toIso(project.updatedAt) };
}

function normalizeScan(scan) {
  if (!scan) return null;
  return {
    ...scan,
    createdAt: toIso(scan.createdAt),
    updatedAt: toIso(scan.updatedAt),
    completedAt: toIso(scan.completedAt),
  };
}

async function initializeStore(builtInProjects = []) {
  const memoryMode = process.env.USE_IN_MEMORY_DB === 'true' || process.env.NODE_ENV === 'test';
  if (process.env.DATABASE_URL && !memoryMode) {
    prisma = new PrismaClient();
    await prisma.$connect();
  }
  await registerBuiltInProjects(builtInProjects);
  await failInterruptedScans();
  return { persistence: prisma ? 'postgresql' : 'memory' };
}

async function disconnectStore() {
  if (prisma) {
    await prisma.$disconnect();
    prisma = null;
  }
}

async function createProject({ name, uploadPath = null, source = 'upload' }) {
  if (prisma) {
    const existing = await prisma.project.findFirst({ where: { name, uploadPath } });
    if (existing) return normalizeProject(existing);
    return normalizeProject(await prisma.project.create({ data: { name, uploadPath, source } }));
  }

  const existing = memory.projects.find((project) => project.name === name && project.uploadPath === uploadPath);
  if (existing) return existing;
  const now = new Date().toISOString();
  const project = { id: memoryId('project'), name, uploadPath, source, createdAt: now, updatedAt: now };
  memory.projects.push(project);
  return project;
}

async function registerBuiltInProjects(projects) {
  for (const project of projects) {
    await createProject({ name: project.name, uploadPath: project.uploadPath, source: 'builtin' });
  }
}

async function getProjectById(projectId) {
  if (prisma) return normalizeProject(await prisma.project.findUnique({ where: { id: projectId } }));
  return memory.projects.find((project) => project.id === projectId) || null;
}

async function listProjects() {
  if (prisma) {
    const projects = await prisma.project.findMany({ orderBy: { createdAt: 'asc' } });
    return projects.map(({ id, name, source, createdAt }) => ({ id, name, source, createdAt: toIso(createdAt) }));
  }
  return memory.projects.map(({ id, name, source, createdAt }) => ({ id, name, source, createdAt }));
}

async function createScan({ projectId, status = 'QUEUED', summary = null }) {
  if (prisma) {
    return normalizeScan(await prisma.scan.create({ data: { projectId, status, summary } }));
  }
  const now = new Date().toISOString();
  const scan = {
    id: memoryId('scan'), projectId, status, summary, createdAt: now, updatedAt: now,
    completedAt: null, analyzer: null, graph: null, error: null,
  };
  memory.scans.push(scan);
  return scan;
}

async function updateScan(scanId, changes) {
  if (prisma) {
    const data = { ...changes };
    for (const field of ['analyzer', 'graph', 'error']) {
      if (Object.hasOwn(data, field) && data[field] === null) data[field] = Prisma.DbNull;
    }
    try {
      return normalizeScan(await prisma.scan.update({ where: { id: scanId }, data }));
    } catch (error) {
      if (error.code === 'P2025') return null;
      throw error;
    }
  }
  const scan = memory.scans.find((item) => item.id === scanId);
  if (!scan) return null;
  Object.assign(scan, changes, { updatedAt: new Date().toISOString() });
  return scan;
}

async function completeScan(scanId, { analyzer, graph, aiInput = null, summary = null }) {
  const completedAt = new Date();
  if (prisma) {
    return prisma.$transaction(async (tx) => {
      const scan = await tx.scan.update({
        where: { id: scanId },
        data: {
          status: 'COMPLETED', summary, analyzer, graph,
          aiInput: aiInput ?? Prisma.DbNull,
          completedAt, error: Prisma.DbNull,
        },
      });
      await tx.finding.deleteMany({ where: { scanId } });
      if (Array.isArray(analyzer?.findings) && analyzer.findings.length > 0) {
        await tx.finding.createMany({
          data: analyzer.findings.map((finding) => ({
            id: randomUUID(),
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
          })),
        });
      }
      return normalizeScan(scan);
    });
  }

  const scan = await updateScan(scanId, {
    status: 'COMPLETED', summary, analyzer, graph, aiInput,
    completedAt: completedAt.toISOString(), error: null,
  });
  if (!scan) return null;
  memory.findings = memory.findings.filter((finding) => finding.scanId !== scanId);
  for (const finding of analyzer?.findings || []) {
    memory.findings.push({
      id: finding.id || memoryId('finding'), scanId, type: finding.type, severity: finding.severity,
      file: finding.file, line: finding.line, source: finding.source ?? null, sink: finding.sink ?? null,
      route: finding.route ?? null, evidence: finding.evidence ?? null, title: finding.title ?? null,
      createdAt: completedAt.toISOString(),
    });
  }
  return scan;
}

async function failScan(scanId, error) {
  return updateScan(scanId, {
    status: 'FAILED',
    completedAt: new Date(),
    analyzer: null,
    graph: null,
    error: { code: 'SCAN_FAILED', message: error instanceof Error ? error.message : String(error) },
  });
}

async function markScanRunning(scanId) {
  return updateScan(scanId, { status: 'RUNNING', error: null });
}

async function claimNextQueuedScan(projectId = null) {
  if (prisma) {
    return prisma.$transaction(async (tx) => {
      const rows = projectId
        ? await tx.$queryRaw`
            SELECT "id"
            FROM "Scan"
            WHERE "status" = 'QUEUED' AND "projectId" = ${projectId}
            ORDER BY "createdAt" ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
          `
        : await tx.$queryRaw`
            SELECT "id"
            FROM "Scan"
            WHERE "status" = 'QUEUED'
            ORDER BY "createdAt" ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
          `;
      if (rows.length === 0) return null;

      const scan = await tx.scan.update({
        where: { id: rows[0].id },
        data: { status: 'RUNNING', error: Prisma.DbNull },
        include: { project: true },
      });
      return { scan: normalizeScan(scan), project: normalizeProject(scan.project) };
    });
  }

  const scan = memory.scans.find((item) => item.status === 'QUEUED' && (!projectId || item.projectId === projectId));
  if (!scan) return null;
  const project = memory.projects.find((item) => item.id === scan.projectId);
  if (!project) {
    await failScan(scan.id, new Error('Project record for queued scan was not found.'));
    return null;
  }
  scan.status = 'RUNNING';
  scan.updatedAt = new Date().toISOString();
  return { scan, project };
}

function makeAiOutput(scanId, status, { provider = null, model = null, insights = [], report = null, error = null } = {}) {
  return {
    schemaVersion: '1.0',
    scanId,
    status,
    provider,
    model,
    promptVersion: 'v1',
    insights,
    report,
    error,
  };
}

function aiRecordOutput(record) {
  return record?.output ?? null;
}

async function enqueueAiAnalysis(scanId) {
  const queuedOutput = makeAiOutput(scanId, 'QUEUED');
  if (prisma) {
    return prisma.$transaction(async (tx) => {
      const current = await tx.aiAnalysis.findUnique({ where: { scanId } });
      if (current && current.status !== 'FAILED') return aiRecordOutput(current);
      const record = await tx.aiAnalysis.upsert({
        where: { scanId },
        create: { scanId, status: 'QUEUED', promptVersion: 'v1', output: queuedOutput },
        update: { status: 'QUEUED', provider: null, model: null, promptVersion: 'v1', output: queuedOutput },
      });
      return aiRecordOutput(record);
    });
  }

  const current = memory.aiAnalyses.find((item) => item.scanId === scanId);
  if (current && current.status !== 'FAILED') return current.output;
  if (current) {
    Object.assign(current, { status: 'QUEUED', provider: null, model: null, output: queuedOutput, updatedAt: new Date().toISOString() });
    return current.output;
  }
  memory.aiAnalyses.push({
    id: memoryId('ai'), scanId, status: 'QUEUED', provider: null, model: null,
    promptVersion: 'v1', output: queuedOutput, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  });
  return queuedOutput;
}

async function getAiAnalysis(scanId) {
  if (prisma) return aiRecordOutput(await prisma.aiAnalysis.findUnique({ where: { scanId } }));
  return memory.aiAnalyses.find((item) => item.scanId === scanId)?.output ?? null;
}

async function updateAiAnalysis(scanId, output) {
  if (prisma) {
    try {
      return await prisma.aiAnalysis.update({
        where: { scanId },
        data: {
          status: output.status,
          provider: output.provider,
          model: output.model,
          promptVersion: output.promptVersion,
          output,
        },
      });
    } catch (error) {
      if (error.code === 'P2025') return null;
      throw error;
    }
  }
  const record = memory.aiAnalyses.find((item) => item.scanId === scanId);
  if (!record) return null;
  Object.assign(record, {
    status: output.status, provider: output.provider, model: output.model,
    promptVersion: output.promptVersion, output, updatedAt: new Date().toISOString(),
  });
  return record;
}

async function claimNextQueuedAiAnalysis(scanId = null) {
  if (prisma) {
    return prisma.$transaction(async (tx) => {
      const rows = scanId
        ? await tx.$queryRaw`
            SELECT "id", "scanId"
            FROM "AiAnalysis"
            WHERE "status" = 'QUEUED' AND "scanId" = ${scanId}
            ORDER BY "createdAt" ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
          `
        : await tx.$queryRaw`
            SELECT "id", "scanId"
            FROM "AiAnalysis"
            WHERE "status" = 'QUEUED'
            ORDER BY "createdAt" ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
          `;
      if (rows.length === 0) return null;
      const record = await tx.aiAnalysis.update({
        where: { id: rows[0].id },
        data: {
          status: 'RUNNING',
          output: makeAiOutput(rows[0].scanId, 'RUNNING'),
        },
      });
      const scan = await tx.scan.findUnique({ where: { id: record.scanId }, select: { aiInput: true } });
      return { scanId: record.scanId, output: record.output, input: scan?.aiInput };
    });
  }

  const record = memory.aiAnalyses.find((item) => item.status === 'QUEUED' && (!scanId || item.scanId === scanId));
  if (!record) return null;
  const scan = memory.scans.find((item) => item.id === record.scanId);
  record.status = 'RUNNING';
  record.output = makeAiOutput(record.scanId, 'RUNNING');
  record.updatedAt = new Date().toISOString();
  return { scanId: record.scanId, output: record.output, input: scan?.aiInput };
}

async function recoverInterruptedAiAnalyses() {
  if (prisma) {
    const records = await prisma.aiAnalysis.findMany({ where: { status: 'RUNNING' } });
    for (const record of records) {
      await prisma.aiAnalysis.update({
        where: { id: record.id },
        data: { status: 'QUEUED', output: makeAiOutput(record.scanId, 'QUEUED') },
      });
    }
    return;
  }
  for (const record of memory.aiAnalyses) {
    if (record.status === 'RUNNING') {
      record.status = 'QUEUED';
      record.output = makeAiOutput(record.scanId, 'QUEUED');
      record.updatedAt = new Date().toISOString();
    }
  }
}

async function failInterruptedScans() {
  await recoverInterruptedAiAnalyses();
  if (prisma) {
    await prisma.scan.updateMany({
      where: { status: 'RUNNING' },
      data: { status: 'QUEUED', completedAt: null, error: Prisma.DbNull },
    });
    return;
  }
  for (const scan of memory.scans) {
    if (scan.status === 'RUNNING') {
      Object.assign(scan, { status: 'QUEUED', completedAt: null, error: null, updatedAt: new Date().toISOString() });
    }
  }
}

async function getScanById(scanId) {
  if (prisma) return normalizeScan(await prisma.scan.findUnique({ where: { id: scanId } }));
  return memory.scans.find((scan) => scan.id === scanId) || null;
}

async function setScanAiInput(scanId, aiInput) {
  return updateScan(scanId, { aiInput });
}

async function listScans() {
  if (prisma) {
    const scans = await prisma.scan.findMany({ orderBy: { createdAt: 'desc' }, select: { id: true, status: true, createdAt: true, completedAt: true, projectId: true } });
    return scans.map((scan) => ({ ...scan, createdAt: toIso(scan.createdAt), completedAt: toIso(scan.completedAt) }));
  }
  return memory.scans.slice().sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .map(({ id, status, createdAt, completedAt, projectId }) => ({ id, status, createdAt, completedAt, projectId }));
}

async function listFindingsByScanId(scanId) {
  if (prisma) return prisma.finding.findMany({ where: { scanId }, orderBy: { createdAt: 'asc' } });
  return memory.findings.filter((finding) => finding.scanId === scanId);
}

function getPersistenceMode() {
  return prisma ? 'postgresql' : 'memory';
}

module.exports = {
  initializeStore,
  disconnectStore,
  getPersistenceMode,
  createProject,
  registerBuiltInProjects,
  getProjectById,
  listProjects,
  createScan,
  updateScan,
  completeScan,
  failScan,
  markScanRunning,
  claimNextQueuedScan,
  enqueueAiAnalysis,
  getAiAnalysis,
  updateAiAnalysis,
  claimNextQueuedAiAnalysis,
  failInterruptedScans,
  getScanById,
  setScanAiInput,
  listScans,
  listFindingsByScanId,
};