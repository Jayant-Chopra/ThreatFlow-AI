import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  ApiError,
  listProjects,
  uploadProject,
  createScan,
  pollScanUntilTerminal,
  getAiAnalysis,
  pollAiAnalysisUntilTerminal,
  getBackendProtocol,
  resetApiStateForTests,
} from '../src/services/api.js';
import {
  enrichAttackPaths,
  buildGraphHighlights,
} from '../src/services/scanUtils.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const readFixture = (name) =>
  JSON.parse(fs.readFileSync(path.join(__dirname, '../src/fixtures/contracts', name), 'utf8'));

test('enrichAttackPaths & buildGraphHighlights accurately process mixed v2.0 scan', () => {
  const scan = readFixture('scan-completed.json');
  const enriched = enrichAttackPaths(scan.graph, scan.analyzer);

  assert.equal(enriched.length, 1);
  assert.equal(enriched[0].id, 'path_001');
  assert.equal(enriched[0].findingId, 'finding_001');
  assert.equal(enriched[0].route.method, 'GET');
  assert.equal(enriched[0].route.path, '/users');
  assert.equal(enriched[0].steps.length, 7);
  assert.equal(enriched[0].steps[0].nodeId, 'route_001');
  assert.equal(enriched[0].steps[6].nodeId, 'finding_001');

  const highlights = buildGraphHighlights(scan.graph, scan.analyzer);
  assert.equal(highlights.standaloneSet.has('finding_002'), true);
  assert.equal(highlights.standaloneSet.has('finding_001'), false);
  assert.deepEqual(highlights.nodePathIds.get('source_001'), ['path_001']);
  assert.equal(highlights.nodePathIds.has('finding_002'), false);
});

test('enrichAttackPaths handles safe v2.0 scan with zero paths and null overallSeverity', () => {
  const scan = readFixture('scan-safe.json');
  const enriched = enrichAttackPaths(scan.graph, scan.analyzer);

  assert.deepEqual(enriched, []);
  assert.equal(scan.graph.riskSummary.overallSeverity, null);
  assert.equal(scan.graph.riskSummary.findingCount, 0);
});

test('API client polls scan until terminal COMPLETED and stops polling', async () => {
  resetApiStateForTests();
  const scanCompleted = readFixture('scan-completed.json');
  let calls = 0;
  const originalFetch = globalThis.fetch;

  globalThis.fetch = async (url, opts) => {
    calls += 1;
    if (url.endsWith('/api/scan') && opts?.method === 'POST') {
      assert.deepEqual(JSON.parse(opts.body), { projectId: 'project_001' });
      return new Response(JSON.stringify({ scanId: 'scan_001', status: 'QUEUED' }), { status: 202 });
    }
    if (url.endsWith('/api/scans/scan_001')) {
      const status = calls === 2 ? 'QUEUED' : calls === 3 ? 'RUNNING' : 'COMPLETED';
      const payload =
        status === 'COMPLETED'
          ? scanCompleted
          : { id: 'scan_001', status, createdAt: '2026-11-30T06:00:00Z', completedAt: null, analyzer: null, graph: null, error: null };
      return new Response(JSON.stringify(payload), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  try {
    const created = await createScan('project_001');
    assert.equal(created.scanId, 'scan_001');

    const observed = [];
    const terminal = await pollScanUntilTerminal('scan_001', {
      initialDelayMs: 5,
      maxDelayMs: 10,
      onStatus: (s) => observed.push(s.status),
    });
    assert.equal(terminal.status, 'COMPLETED');
    assert.deepEqual(observed, ['QUEUED', 'RUNNING', 'COMPLETED']);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('API client parses error schema, handles AI 404, and uploads ZIP using field "file"', async () => {
  resetApiStateForTests();
  const errorPayload = readFixture('error.json');
  const aiFailed = readFixture('ai-failed.json');
  const originalFetch = globalThis.fetch;

  globalThis.fetch = async (url, opts) => {
    if (url.endsWith('/api/projects')) {
      return new Response(JSON.stringify({ projects: [{ id: 'project_001', name: 'demo' }] }), { status: 200 });
    }
    if (url.endsWith('/api/projects/upload')) {
      assert.ok(opts.body instanceof FormData);
      assert.ok(opts.body.get('file'));
      return new Response(JSON.stringify({ id: 'project_009', name: 'uploaded' }), { status: 201 });
    }
    if (url.endsWith('/api/scans/scan_001/ai-analysis')) {
      return new Response(JSON.stringify({ error: { code: 'AI_NOT_REQUESTED', message: 'Not requested' } }), { status: 404 });
    }
    if (url.endsWith('/api/scans/scan_fail/ai-analysis')) {
      return new Response(JSON.stringify(aiFailed), { status: 200 });
    }
    return new Response(JSON.stringify(errorPayload), { status: 400 });
  };

  try {
    const projects = await listProjects();
    assert.equal(projects.length, 1);

    const blob = new Blob(['zip'], { type: 'application/zip' });
    const uploaded = await uploadProject(blob);
    assert.equal(uploaded.id, 'project_009');

    const notRequested = await getAiAnalysis('scan_001');
    assert.equal(notRequested, null);

    const failedAi = await pollAiAnalysisUntilTerminal('scan_fail', { initialDelayMs: 5 });
    assert.equal(failedAi.status, 'FAILED');
    assert.equal(failedAi.error.code, 'AI_UNAVAILABLE');

    await assert.rejects(
      () => createScan('bad'),
      (err) => err instanceof ApiError && err.code === 'INVALID_ANALYZER_OUTPUT' && err.status === 400
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('adaptLegacyScanResponse transforms v1 backend payload into v2.0 scan shape', async () => {
  resetApiStateForTests();
  const originalFetch = globalThis.fetch;

  const v1ScanResponse = {
    id: 'scan_legacy_1',
    status: 'completed',
    findings: [
      {
        id: 'finding_001',
        type: 'SQL_INJECTION',
        severity: 'HIGH',
        file: 'controllers/userController.js',
        line: 14,
        source: 'req.query.id',
        sink: 'db.query',
        route: 'GET /users',
        evidence: 'Unsanitized query string',
      },
    ],
    graph: {
      nodes: [
        { id: 'route_001', type: 'routeNode', position: { x: 0, y: 0 }, data: { label: 'GET /users', category: 'ROUTE', file: 'routes.js', line: 10, entity: { id: 'route_001', method: 'GET', path: '/users', file: 'routes.js', line: 10 } } },
        { id: 'source_001', type: 'sourceNode', position: { x: 100, y: 0 }, data: { label: 'req.query.id', category: 'SOURCE', file: 'controllers/userController.js', line: 12 } },
        { id: 'sink_001', type: 'sinkNode', position: { x: 200, y: 0 }, data: { label: 'db.query', category: 'SINK', file: 'controllers/userController.js', line: 14 } },
      ],
      edges: [
        { id: 'e1', source: 'route_001', target: 'source_001', data: { relationshipType: 'ROUTE_TO_FUNCTION' } },
        { id: 'e2', source: 'source_001', target: 'sink_001', data: { relationshipType: 'DATA_FLOW' } },
      ],
    },
    attackPaths: [
      {
        id: 'PATH-001',
        findingId: 'finding_001',
        riskLevel: 'HIGH',
        nodeIds: ['route_001', 'source_001', 'sink_001'],
      },
    ],
    chokepoints: { candidates: [{ nodeId: 'sink_001', pathIds: ['PATH-001'], pathsCovered: 1 }] },
    diagnostics: [],
  };

  globalThis.fetch = async (url, opts) => {
    if (url.endsWith('/api/projects')) {
      return new Response(JSON.stringify({ error: 'Not Found' }), { status: 404 });
    }
    if (url.endsWith('/api/scan') && opts?.method === 'POST') {
      const body = JSON.parse(opts.body);
      assert.ok(body.projectPath);
      return new Response(JSON.stringify(v1ScanResponse), { status: 201 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  try {
    const projects = await listProjects();
    assert.equal(getBackendProtocol(), 'v1-legacy');
    assert.equal(projects.length, 3);

    const created = await createScan(projects[0].id);
    const adapted = await pollScanUntilTerminal(created.scanId);
    assert.equal(adapted.status, 'COMPLETED');
    assert.equal(adapted.analyzer.schemaVersion, '2.0');
    assert.equal(adapted.graph.schemaVersion, '2.0');
    assert.equal(adapted.graph.nodes[0].type, 'route');
    assert.equal(adapted.graph.attackPaths[0].edgeIds.length, 2);
    assert.equal(adapted.graph.riskSummary.overallSeverity, 'HIGH');
    assert.equal(adapted.graph.chokepoints.length, 0); // single-path node is not a shared chokepoint
  } finally {
    globalThis.fetch = originalFetch;
  }
});
