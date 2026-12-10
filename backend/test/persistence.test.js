const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { PrismaClient } = require('@prisma/client');

const store = require('../src/services/store');

const databaseTestEnabled = Boolean(
  process.env.DATABASE_URL && process.env.NODE_ENV !== 'test' && process.env.USE_IN_MEMORY_DB !== 'true'
);

async function cleanOldPersistenceFixtures(prisma) {
  const projects = await prisma.project.findMany({
    where: { name: { startsWith: 'persistence-test-' } },
    select: { id: true, scans: { select: { id: true } } },
  });
  const scanIds = projects.flatMap(({ scans }) => scans.map(({ id }) => id));
  if (scanIds.length === 0) return;
  await prisma.aiAnalysis.deleteMany({ where: { scanId: { in: scanIds } } });
  await prisma.finding.deleteMany({ where: { scanId: { in: scanIds } } });
  await prisma.scan.deleteMany({ where: { id: { in: scanIds } } });
  await prisma.project.deleteMany({ where: { id: { in: projects.map(({ id }) => id) } } });
}

test('PostgreSQL retains completed scans and findings across reconnects', { skip: !databaseTestEnabled }, async () => {
  const projectName = `persistence-test-${randomUUID()}`;
  let project;
  let scan;
  let parallelScan;
  let interruptedScan;

  try {
    const cleanupClient = new PrismaClient();
    await cleanOldPersistenceFixtures(cleanupClient);
    await cleanupClient.$disconnect();
    await store.initializeStore();
    assert.equal(store.getPersistenceMode(), 'postgresql');
    project = await store.createProject({ name: projectName, source: 'test' });
    scan = await store.createScan({ projectId: project.id });
    parallelScan = await store.createScan({ projectId: project.id });
    const claims = await Promise.all([
      store.claimNextQueuedScan(project.id),
      store.claimNextQueuedScan(project.id),
    ]);
    assert.equal(claims.length, 2);
    assert.ok(claims.every(Boolean));
    assert.equal(new Set(claims.map(({ scan: claimedScan }) => claimedScan.id)).size, 2);
    assert.ok(claims.some(({ scan: claimedScan }) => claimedScan.id === scan.id));
    await store.completeScan(parallelScan.id, {
      analyzer: { schemaVersion: '2.0', findings: [] },
      graph: { schemaVersion: '2.0', nodes: [], edges: [], attackPaths: [] },
      summary: 'Parallel claim test',
    });

    const analyzer = {
      schemaVersion: '2.0',
      findings: [{
        id: 'finding_test',
        type: 'SQL_INJECTION',
        severity: 'HIGH',
        file: 'routes/users.js',
        line: 12,
        source: 'req.query.id',
        sink: 'db.query',
        route: 'GET /users',
        evidence: 'Test evidence',
      }],
    };
    const graph = { schemaVersion: '2.0', nodes: [], edges: [], attackPaths: [] };
    const aiInput = {
      schemaVersion: '1.0',
      scanId: scan.id,
      coverage: { status: 'COMPLETE', enabledRuleIds: [] },
      riskSummary: {
        severityCounts: { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
        overallSeverity: null,
        findingCount: 0,
        attackPathCount: 0,
      },
      findings: [],
    };
    await store.completeScan(scan.id, { analyzer, graph, aiInput, summary: 'Persistence test' });
    await store.enqueueAiAnalysis(scan.id);
    const aiClaim = await store.claimNextQueuedAiAnalysis(scan.id);
    assert.equal(aiClaim.scanId, scan.id);
    assert.deepEqual(aiClaim.input, aiInput);
    const aiCompleted = {
      schemaVersion: '1.0', scanId: scan.id, status: 'COMPLETED', provider: null,
      model: null, promptVersion: 'v1', insights: [],
      report: { executiveSummary: 'No findings were reported.', prioritizedFindingIds: [], limitations: ['Static analysis is limited.'] },
      error: null,
    };
    await store.updateAiAnalysis(scan.id, aiCompleted);
    interruptedScan = await store.createScan({ projectId: project.id });
    await store.claimNextQueuedScan(project.id);
    await store.disconnectStore();

    await store.initializeStore();
    const persistedProject = await store.getProjectById(project.id);
    const persistedScan = await store.getScanById(scan.id);
    const persistedFindings = await store.listFindingsByScanId(scan.id);
    const persistedAi = await store.getAiAnalysis(scan.id);
    const recoveredScan = await store.getScanById(interruptedScan.id);

    assert.equal(persistedProject.name, projectName);
    assert.equal(persistedScan.status, 'COMPLETED');
    assert.deepEqual(persistedScan.analyzer, analyzer);
    assert.deepEqual(persistedScan.graph, graph);
    assert.equal(persistedFindings.length, 1);
    assert.equal(persistedFindings[0].type, 'SQL_INJECTION');
    assert.deepEqual(persistedAi, aiCompleted);
    assert.equal(recoveredScan.status, 'QUEUED');
    const recoveredClaim = await store.claimNextQueuedScan(project.id);
    assert.equal(recoveredClaim.scan.id, interruptedScan.id);
  } finally {
    await store.disconnectStore();
    if (project?.id) {
      const prisma = new PrismaClient();
      const scanIds = [scan?.id, parallelScan?.id, interruptedScan?.id].filter(Boolean);
      await prisma.aiAnalysis.deleteMany({ where: { scanId: { in: scanIds } } });
      await prisma.finding.deleteMany({ where: { scanId: { in: scanIds } } });
      await prisma.scan.deleteMany({ where: { id: { in: scanIds } } });
      await prisma.project.deleteMany({ where: { id: project.id } });
      await prisma.$disconnect();
    }
  }
});