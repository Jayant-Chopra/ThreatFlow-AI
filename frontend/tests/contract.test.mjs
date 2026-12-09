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
} from '../src/services/api.js';
import {
  enrichAttackPaths,
  buildGraphHighlights,
  computeCleanPositions,
  getCoverageBannerState,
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

test('computeCleanPositions places standalone findings in the final Finding column, not Route column 0', () => {
  const graph = readFixture('graph-mixed.json');
  const positions = computeCleanPositions(graph.nodes, graph.edges);

  const routePos = positions.get('route_001');
  const connectedFindingPos = positions.get('finding_001');
  const standaloneFindingPos = positions.get('finding_002');

  assert.ok(routePos.x < connectedFindingPos.x);
  assert.equal(standaloneFindingPos.x, connectedFindingPos.x);
  assert.notEqual(standaloneFindingPos.x, routePos.x);
});

test('enrichAttackPaths handles safe v2.0 scan with zero paths and null overallSeverity', () => {
  const scan = readFixture('scan-safe.json');
  const enriched = enrichAttackPaths(scan.graph, scan.analyzer);

  assert.deepEqual(enriched, []);
  assert.equal(scan.graph.riskSummary.overallSeverity, null);
  assert.equal(scan.graph.riskSummary.findingCount, 0);
});

test('API client polls scan until terminal COMPLETED and stops polling', async () => {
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

test('getCoverageBannerState distinguishes PARSE_ERROR, analysis limits, FAILED, and COMPLETE while preserving coverage status', () => {
  const partialFixture = readFixture('analyzer-partial.json');

  const parseState = getCoverageBannerState({
    coverage: partialFixture.coverage,
    diagnostics: partialFixture.diagnostics,
    scanStatus: 'COMPLETED',
  });
  assert.equal(parseState.kind, 'PARSE_ERROR');
  assert.equal(parseState.heading, 'Some source files could not be parsed.');
  assert.equal(parseState.coverageStatus, 'PARTIAL');
  assert.equal(parseState.diagnostics.length, 1);

  const limitsOnly = [
    { file: 'app.js', code: 'CALL_ANALYSIS_LIMIT', message: 'Call depth reached limit' },
    { file: 'routes.js', code: 'RULE_INCOMPLETE', message: 'Rule exploration bounded' },
  ];
  const limitState = getCoverageBannerState({
    coverage: { status: 'COMPLETE', enabledRuleIds: ['SQL_INJECTION'] },
    diagnostics: limitsOnly,
    scanStatus: 'COMPLETED',
  });
  assert.equal(limitState.kind, 'LIMITATION');
  assert.equal(limitState.heading, 'Scan completed with analysis limitations.');
  assert.equal(limitState.coverageStatus, 'COMPLETE');
  assert.equal(limitState.diagnostics.length, 2);

  const failedState = getCoverageBannerState({
    coverage: { status: 'PARTIAL', enabledRuleIds: [] },
    diagnostics: limitsOnly,
    scanStatus: 'FAILED',
  });
  assert.equal(failedState.kind, 'FAILED');
  assert.equal(failedState.heading, 'Scan failed.');
  assert.equal(failedState.coverageStatus, 'PARTIAL');
  assert.equal(failedState.diagnostics.length, 2);

  const completeState = getCoverageBannerState({
    coverage: { status: 'COMPLETE', enabledRuleIds: ['SQL_INJECTION'] },
    diagnostics: [],
    scanStatus: 'COMPLETED',
  });
  assert.equal(completeState.kind, 'COMPLETE');
  assert.equal(completeState.heading, 'Scan completed successfully.');
  assert.equal(completeState.coverageStatus, 'COMPLETE');
  assert.equal(completeState.diagnostics.length, 0);

  const partialWithoutDiagnostics = getCoverageBannerState({
    coverage: { status: 'PARTIAL', enabledRuleIds: ['SQL_INJECTION'] },
    diagnostics: [],
    scanStatus: 'COMPLETED',
  });
  assert.equal(partialWithoutDiagnostics.kind, 'PARTIAL');
  assert.equal(partialWithoutDiagnostics.heading, 'Scan completed with partial coverage.');
  assert.equal(partialWithoutDiagnostics.coverageStatus, 'PARTIAL');
});
