'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { analyzeAttackGraph } = require('../src');
const { makeOutput } = require('./helpers');

/**
 * One input (req.query.id -> id) feeding two sinks: a SQL query and a shell command.
 */
function sharedInput() {
  return makeOutput({
    routes: [{ id: 'r1', method: 'GET', path: '/x', file: 'app.js', line: 20, handler: 'h' }],
    functions: [{ id: 'f1', name: 'h', file: 'app.js', line: 1 }],
    sources: [{ id: 's1', type: 'HTTP_INPUT', expression: 'req.query.id', file: 'app.js', line: 2, functionId: 'f1' }],
    variables: [{ id: 'v1', name: 'id', file: 'app.js', line: 2 }],
    sinks: [
      { id: 'k1', type: 'DATABASE', name: 'db.query', file: 'app.js', line: 3, functionId: 'f1' },
      { id: 'k2', type: 'COMMAND_EXECUTION', name: 'exec', file: 'app.js', line: 4, functionId: 'f1' }
    ],
    relationships: [
      { from: 'r1', to: 'f1', type: 'ROUTE_TO_FUNCTION' },
      { from: 'f1', to: 's1', type: 'FUNCTION_TO_SOURCE' },
      { from: 'f1', to: 'k1', type: 'FUNCTION_TO_SINK' },
      { from: 'f1', to: 'k2', type: 'FUNCTION_TO_SINK' },
      { from: 's1', to: 'v1', type: 'ASSIGNMENT' },
      { from: 'v1', to: 'k1', type: 'DATA_FLOW' },
      { from: 'v1', to: 'k2', type: 'DATA_FLOW' }
    ],
    findings: [
      {
        id: 'finding_001',
        type: 'SQL_INJECTION',
        severity: 'HIGH',
        confidence: 'HIGH',
        cweIds: ['CWE-89'],
        detectionMethod: 'TAINT',
        title: 'SQLi',
        file: 'app.js',
        line: 3,
        source: 'req.query.id',
        sink: 'db.query',
        route: 'GET /x',
        routeIds: ['r1'],
        flow: { sourceId: 's1', sinkId: 'k1', nodeIds: ['s1', 'v1', 'k1'] },
        evidence: 'e'
      },
      {
        id: 'finding_002',
        type: 'COMMAND_INJECTION',
        severity: 'HIGH',
        confidence: 'HIGH',
        cweIds: ['CWE-78'],
        detectionMethod: 'TAINT',
        title: 'CMDi',
        file: 'app.js',
        line: 4,
        source: 'req.query.id',
        sink: 'exec',
        route: 'GET /x',
        routeIds: ['r1'],
        flow: { sourceId: 's1', sinkId: 'k2', nodeIds: ['s1', 'v1', 'k2'] },
        evidence: 'e'
      }
    ]
  });
}

test('shared internal nodes across >= 2 distinct paths are identified as chokepoints', () => {
  const { chokepoints } = analyzeAttackGraph(sharedInput());
  assert.ok(Array.isArray(chokepoints));
  const ids = chokepoints.map((c) => c.nodeId).sort();
  assert.deepEqual(ids, ['f1', 's1', 'v1']);
  for (const cp of chokepoints) {
    assert.equal(cp.pathCount, 2);
    assert.deepEqual(cp.attackPathIds, ['path_001', 'path_002']);
  }
});

test('route entry and finding endpoints are never returned as chokepoints', () => {
  const { chokepoints } = analyzeAttackGraph(sharedInput());
  const excluded = new Set(['r1', 'finding_001', 'finding_002']);
  for (const cp of chokepoints) {
    assert.ok(!excluded.has(cp.nodeId), `${cp.nodeId} must not be a chokepoint`);
  }
});

test('single attack path produces no chokepoints', () => {
  const output = sharedInput();
  output.findings = [output.findings[0]];
  const { chokepoints } = analyzeAttackGraph(output);
  assert.deepEqual(chokepoints, []);
});

test('no attack paths means no chokepoints', () => {
  const { chokepoints } = analyzeAttackGraph(makeOutput());
  assert.deepEqual(chokepoints, []);
});

test('multi-route paths for the same finding detect shared internal nodes as chokepoints', () => {
  const output = sharedInput();
  output.findings = [output.findings[0]];
  output.routes.push({ id: 'r2', method: 'POST', path: '/x', file: 'app.js', line: 25, handler: 'h' });
  output.relationships.push({ from: 'r2', to: 'f1', type: 'ROUTE_TO_FUNCTION' });
  output.findings[0] = { ...output.findings[0], route: null, routeIds: ['r1', 'r2'] };

  const { attackPaths, chokepoints } = analyzeAttackGraph(output);
  assert.equal(attackPaths.length, 2);
  assert.deepEqual(chokepoints.map((c) => c.nodeId).sort(), ['f1', 'k1', 's1', 'v1']);
  for (const cp of chokepoints) {
    assert.equal(cp.pathCount, 2);
    assert.deepEqual(cp.attackPathIds, ['path_001', 'path_002']);
  }
});
