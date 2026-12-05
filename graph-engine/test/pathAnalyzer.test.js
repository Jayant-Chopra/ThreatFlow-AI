'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { buildGraphModel } = require('../src/graphBuilder');
const { extractAttackPaths } = require('../src/pathAnalyzer');
const { makeOutput, singleSqlInjection } = require('./helpers');

function run(output) {
  return extractAttackPaths(buildGraphModel(output));
}

test('builds route -> handler -> source -> variable -> sink -> finding for a finding', () => {
  const model = buildGraphModel(singleSqlInjection());
  const { paths, unresolvedFindingIds, standaloneFindingIds } = extractAttackPaths(model);
  assert.equal(unresolvedFindingIds.length, 0);
  assert.equal(standaloneFindingIds.length, 0);
  assert.equal(paths.length, 1);
  assert.deepEqual(paths[0].nodeIds, ['r1', 'f1', 's1', 'v1', 'k1', 'finding_001']);
  assert.equal(paths[0].findingId, 'finding_001');
  assert.equal(paths[0].routeId, 'r1');
  assert.equal(paths[0].edgeIds.length, paths[0].nodeIds.length - 1);

  const edgeById = new Map(model.edges.map((e) => [e.id, e]));
  for (let i = 0; i < paths[0].edgeIds.length; i += 1) {
    const edge = edgeById.get(paths[0].edgeIds[i]);
    assert.ok(edge, `edge ${paths[0].edgeIds[i]} must exist`);
    assert.equal(edge.source, paths[0].nodeIds[i]);
    assert.equal(edge.target, paths[0].nodeIds[i + 1]);
  }
});

test('a data flow without a finding (e.g. parameterized query) is not an attack path', () => {
  const { paths } = run(singleSqlInjection({ findings: [] }));
  assert.equal(paths.length, 0);
});

test('supports multiple validated routes for one finding without inventing links', () => {
  const base = singleSqlInjection();
  const output = {
    ...base,
    routes: [
      ...base.routes,
      { id: 'r2', method: 'POST', path: '/users', file: 'app.js', line: 15, handler: 'getUser' }
    ],
    relationships: [
      ...base.relationships,
      { from: 'r2', to: 'f1', type: 'ROUTE_TO_FUNCTION' }
    ],
    findings: [{ ...base.findings[0], route: null, routeIds: ['r1', 'r2'] }]
  };
  const { paths } = run(output);
  assert.equal(paths.length, 2);
  assert.deepEqual(paths.map((p) => p.routeId), ['r1', 'r2']);
  assert.deepEqual(paths[0].nodeIds, ['r1', 'f1', 's1', 'v1', 'k1', 'finding_001']);
  assert.deepEqual(paths[1].nodeIds, ['r2', 'f1', 's1', 'v1', 'k1', 'finding_001']);
});

test('unknown route (routeIds: []) keeps routeId null and starts at flow sourceId', () => {
  const base = singleSqlInjection();
  const { paths } = run({ ...base, findings: [{ ...base.findings[0], route: null, routeIds: [] }] });
  assert.equal(paths.length, 1);
  assert.equal(paths[0].routeId, null);
  assert.deepEqual(paths[0].nodeIds, ['s1', 'v1', 'k1', 'finding_001']);
  assert.equal(paths[0].edgeIds.length, 3);
});

test('does not invent route link by file/line proximity when FUNCTION_TO_SOURCE edge is absent', () => {
  const base = singleSqlInjection();
  const output = {
    ...base,
    relationships: base.relationships.filter((r) => r.type !== 'FUNCTION_TO_SOURCE')
  };
  const { paths, unresolvedFindingIds } = run(output);
  assert.equal(unresolvedFindingIds.length, 0);
  assert.equal(paths.length, 1);
  // Route is not grounded via ROUTE_TO_FUNCTION -> FUNCTION_TO_SOURCE, so routeId stays null
  assert.equal(paths[0].routeId, null);
  assert.deepEqual(paths[0].nodeIds, ['s1', 'v1', 'k1', 'finding_001']);
});

test('standalone configuration/pattern findings go to standaloneFindingIds without invented paths', () => {
  const output = makeOutput({
    findings: [{
      id: 'finding_cfg',
      type: 'DISABLED_TLS_VERIFICATION',
      title: 'TLS certificate verification disabled',
      severity: 'HIGH',
      confidence: 'HIGH',
      cweIds: ['CWE-295'],
      detectionMethod: 'CONFIGURATION',
      file: 'config.js',
      line: 1,
      source: null,
      sink: null,
      route: null,
      routeIds: [],
      flow: null,
      evidence: 'rejectUnauthorized: false'
    }]
  });
  const { paths, standaloneFindingIds, unresolvedFindingIds } = run(output);
  assert.equal(paths.length, 0);
  assert.deepEqual(standaloneFindingIds, ['finding_cfg']);
  assert.deepEqual(unresolvedFindingIds, []);
});

test('broken flow or missing TAINT flow goes to unresolvedFindingIds, never guessed', () => {
  const base = singleSqlInjection();
  // Missing flow on a TAINT finding
  const missingFlow = run({ ...base, findings: [{ ...base.findings[0], flow: null }] });
  assert.equal(missingFlow.paths.length, 0);
  assert.deepEqual(missingFlow.unresolvedFindingIds, ['finding_001']);
  assert.deepEqual(missingFlow.standaloneFindingIds, []);

  // Broken edge in flow.nodeIds (v1 -> k1 edge removed)
  const brokenEdge = run({
    ...base,
    relationships: base.relationships.filter((r) => !(r.from === 'v1' && r.to === 'k1'))
  });
  assert.equal(brokenEdge.paths.length, 0);
  assert.deepEqual(brokenEdge.unresolvedFindingIds, ['finding_001']);

  // Dangling routeId in finding.routeIds
  const danglingRoute = run({
    ...base,
    findings: [{ ...base.findings[0], routeIds: ['route_missing'] }]
  });
  assert.equal(danglingRoute.paths.length, 0);
  assert.deepEqual(danglingRoute.unresolvedFindingIds, ['finding_001']);
});

test('cyclic flow.nodeIds is rejected as invalid instead of looping', () => {
  const base = singleSqlInjection();
  const cyclic = run({
    ...base,
    findings: [{
      ...base.findings[0],
      flow: { sourceId: 's1', sinkId: 'k1', nodeIds: ['s1', 'v1', 's1', 'k1'] }
    }]
  });
  assert.equal(cyclic.paths.length, 0);
  assert.deepEqual(cyclic.unresolvedFindingIds, ['finding_001']);
});

test('supports direct source-to-sink DATA_FLOW with no intermediate variables', () => {
  const base = singleSqlInjection();
  const output = {
    ...base,
    variables: [],
    relationships: [
      { from: 'r1', to: 'f1', type: 'ROUTE_TO_FUNCTION' },
      { from: 'f1', to: 's1', type: 'FUNCTION_TO_SOURCE' },
      { from: 's1', to: 'k1', type: 'DATA_FLOW' }
    ],
    findings: [{
      ...base.findings[0],
      flow: { sourceId: 's1', sinkId: 'k1', nodeIds: ['s1', 'k1'] }
    }]
  };
  const { paths, unresolvedFindingIds } = run(output);
  assert.deepEqual(unresolvedFindingIds, []);
  assert.equal(paths.length, 1);
  assert.deepEqual(paths[0].nodeIds, ['r1', 'f1', 's1', 'k1', 'finding_001']);
  assert.equal(paths[0].edgeIds.length, 4);
});

test('ADVANCED findings support either standalone (flow: null) or flow-backed attack paths', () => {
  const base = singleSqlInjection();
  const output = {
    ...base,
    findings: [
      {
        ...base.findings[0],
        id: 'finding_adv_flow',
        type: 'PROTOTYPE_POLLUTION',
        detectionMethod: 'ADVANCED'
      },
      {
        id: 'finding_adv_standalone',
        type: 'REDOS',
        title: 'Potential ReDoS',
        severity: 'MEDIUM',
        confidence: 'MEDIUM',
        cweIds: ['CWE-1333'],
        detectionMethod: 'ADVANCED',
        file: 'app.js',
        line: 12,
        source: null,
        sink: null,
        route: null,
        routeIds: [],
        flow: null,
        evidence: 'Nested quantifier regex'
      }
    ]
  };
  const { paths, standaloneFindingIds, unresolvedFindingIds } = run(output);
  assert.equal(paths.length, 1);
  assert.equal(paths[0].findingId, 'finding_adv_flow');
  assert.deepEqual(standaloneFindingIds, ['finding_adv_standalone']);
  assert.deepEqual(unresolvedFindingIds, []);
});

test('rejects flow whose sourceId/sinkId types or boundaries do not match entities', () => {
  const base = singleSqlInjection();
  // sourceId points to variable v1 instead of a SOURCE entity
  const badSource = run({
    ...base,
    findings: [{ ...base.findings[0], flow: { sourceId: 'v1', sinkId: 'k1', nodeIds: ['v1', 'k1'] } }]
  });
  assert.equal(badSource.paths.length, 0);
  assert.deepEqual(badSource.unresolvedFindingIds, ['finding_001']);

  // nodeIds does not start with flow.sourceId
  const mismatchStart = run({
    ...base,
    findings: [{ ...base.findings[0], flow: { sourceId: 's1', sinkId: 'k1', nodeIds: ['v1', 'k1'] } }]
  });
  assert.equal(mismatchStart.paths.length, 0);
  assert.deepEqual(mismatchStart.unresolvedFindingIds, ['finding_001']);
});

test('mixed routeIds keep only grounded routes and skip unlinked routes', () => {
  const base = singleSqlInjection();
  const output = {
    ...base,
    routes: [
      ...base.routes,
      { id: 'r2', method: 'POST', path: '/other', file: 'app.js', line: 20, handler: 'otherHandler' }
    ],
    functions: [
      ...base.functions,
      { id: 'f2', name: 'otherHandler', file: 'app.js', line: 25 }
    ],
    relationships: [
      ...base.relationships,
      { from: 'r2', to: 'f2', type: 'ROUTE_TO_FUNCTION' }
      // note: no FUNCTION_TO_SOURCE from f2 -> s1
    ],
    findings: [{ ...base.findings[0], routeIds: ['r1', 'r2'] }]
  };
  const { paths } = run(output);
  assert.equal(paths.length, 1);
  assert.equal(paths[0].routeId, 'r1');
});

test('flow finding with invalid severity goes to unresolvedFindingIds instead of emitting invalid schema', () => {
  const base = singleSqlInjection();
  const { paths, unresolvedFindingIds } = run({
    ...base,
    findings: [{ ...base.findings[0], severity: 'UNKNOWN' }]
  });
  assert.equal(paths.length, 0);
  assert.deepEqual(unresolvedFindingIds, ['finding_001']);
});
