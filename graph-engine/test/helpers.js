'use strict';

/**
 * Small builder for hand-written analyzer 2.0 outputs used in unit tests.
 * Real/contract outputs are tested separately in integration.test.js.
 */
function makeOutput(partial = {}) {
  return {
    schemaVersion: '2.0',
    project: { name: 'unit' },
    files: [],
    routes: [],
    functions: [],
    sources: [],
    sinks: [],
    variables: [],
    relationships: [],
    findings: [],
    diagnostics: [],
    coverage: { status: 'COMPLETE', enabledRuleIds: ['SQL_INJECTION'] },
    summary: {},
    ...partial
  };
}

/**
 * One route -> handler -> source -> variable -> sink chain in app.js, plus its finding (schema 2.0).
 */
function singleSqlInjection(overrides = {}) {
  return makeOutput({
    routes: [{ id: 'r1', method: 'GET', path: '/users', file: 'app.js', line: 10, handler: 'getUser' }],
    functions: [{ id: 'f1', name: 'getUser', file: 'app.js', line: 1 }],
    sources: [{ id: 's1', type: 'HTTP_INPUT', expression: 'req.query.id', file: 'app.js', line: 2, functionId: 'f1' }],
    variables: [{ id: 'v1', name: 'id', file: 'app.js', line: 2 }],
    sinks: [{ id: 'k1', type: 'DATABASE', name: 'db.query', file: 'app.js', line: 3, functionId: 'f1' }],
    relationships: [
      { from: 'r1', to: 'f1', type: 'ROUTE_TO_FUNCTION' },
      { from: 'f1', to: 's1', type: 'FUNCTION_TO_SOURCE' },
      { from: 'f1', to: 'k1', type: 'FUNCTION_TO_SINK' },
      { from: 's1', to: 'v1', type: 'ASSIGNMENT' },
      { from: 'v1', to: 'k1', type: 'DATA_FLOW' }
    ],
    findings: [{
      id: 'finding_001',
      type: 'SQL_INJECTION',
      severity: 'HIGH',
      confidence: 'HIGH',
      cweIds: ['CWE-89'],
      detectionMethod: 'TAINT',
      title: 'Potential SQL Injection',
      file: 'app.js',
      line: 3,
      source: 'req.query.id',
      sink: 'db.query',
      route: 'GET /users',
      routeIds: ['r1'],
      flow: {
        sourceId: 's1',
        sinkId: 'k1',
        nodeIds: ['s1', 'v1', 'k1']
      },
      evidence: 'test'
    }],
    ...overrides
  });
}

module.exports = { makeOutput, singleSqlInjection };
