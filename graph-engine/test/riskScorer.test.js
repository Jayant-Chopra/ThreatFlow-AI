'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { scoreAllPaths } = require('../src/riskScorer');

test('paths are sorted deterministically by severity then ID, and findings counted once', () => {
  const paths = [
    { id: 'path_002', findingId: 'f2', routeId: null, nodeIds: ['s1', 'k1', 'f2'], edgeIds: ['e1', 'e2'], severity: 'HIGH' },
    { id: 'path_003', findingId: 'f3', routeId: null, nodeIds: ['s1', 'k2', 'f3'], edgeIds: ['e3', 'e4'], severity: 'CRITICAL' },
    { id: 'path_001', findingId: 'f1', routeId: null, nodeIds: ['s1', 'k3', 'f1'], edgeIds: ['e5', 'e6'], severity: 'HIGH' }
  ];
  const allFindings = [
    { id: 'f1', severity: 'HIGH' },
    { id: 'f2', severity: 'HIGH' },
    { id: 'f3', severity: 'CRITICAL' },
    { id: 'f4', severity: 'LOW' } // e.g. standalone finding with no attack path
  ];

  const { sortedPaths, summary } = scoreAllPaths(paths, allFindings);
  assert.deepEqual(sortedPaths.map((p) => p.id), ['path_003', 'path_001', 'path_002']);
  assert.deepEqual(summary, {
    severityCounts: { LOW: 1, MEDIUM: 0, HIGH: 2, CRITICAL: 1 },
    overallSeverity: 'CRITICAL',
    findingCount: 4,
    attackPathCount: 3
  });
});

test('multiple paths for one finding count finding once in riskSummary', () => {
  const paths = [
    { id: 'path_001', findingId: 'f1', routeId: 'r1', nodeIds: ['r1', 'f1'], edgeIds: ['e1'], severity: 'HIGH' },
    { id: 'path_002', findingId: 'f1', routeId: 'r2', nodeIds: ['r2', 'f1'], edgeIds: ['e2'], severity: 'HIGH' }
  ];
  const { summary } = scoreAllPaths(paths, [{ id: 'f1', severity: 'HIGH' }]);
  assert.equal(summary.findingCount, 1);
  assert.equal(summary.attackPathCount, 2);
  assert.equal(summary.severityCounts.HIGH, 1);
  assert.equal(summary.overallSeverity, 'HIGH');
});

test('zero findings produces null overallSeverity and zero counts', () => {
  const { sortedPaths, summary } = scoreAllPaths([], []);
  assert.deepEqual(sortedPaths, []);
  assert.deepEqual(summary, {
    severityCounts: { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
    overallSeverity: null,
    findingCount: 0,
    attackPathCount: 0
  });
});
