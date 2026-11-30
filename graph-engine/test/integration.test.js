'use strict';

/**
 * Integration & Contract tests for @threatflow/graph-engine (schema 2.0):
 * - Validates strict conformance to graph.schema.json (including additionalProperties: false)
 * - Tests against Lakshay's contract pack fixtures (analyzer-mixed, analyzer-safe, analyzer-partial)
 * - Tests against transformed test-project-output.json (multi-file routes -> controllers -> safe examples)
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const { analyzeAttackGraph, buildAiPathContext } = require('../src');

const analyzerMixed = require('./fixtures/contracts/analyzer-mixed.json');
const analyzerSafe = require('./fixtures/contracts/analyzer-safe.json');
const analyzerPartial = require('./fixtures/contracts/analyzer-partial.json');
const expectedGraphSafe = require('./fixtures/contracts/graph-safe.json');
const testProject = require('./fixtures/test-project-output.json');

/**
 * Strict contract verifier matching schemas/graph.schema.json (Draft 2020-12).
 */
function assertStrictGraphSchema2(result, analyzerInput) {
  assert.deepEqual(
    Object.keys(result).sort(),
    ['attackPaths', 'chokepoints', 'edges', 'nodes', 'riskSummary', 'schemaVersion', 'standaloneFindingIds', 'unresolvedFindingIds']
  );
  assert.equal(result.schemaVersion, '2.0');

  const validNodeTypes = new Set(['route', 'function', 'source', 'variable', 'sink', 'finding']);
  const validSeverities = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
  const nodeIds = new Set();

  for (const n of result.nodes) {
    assert.deepEqual(Object.keys(n).sort(), ['data', 'id', 'position', 'type']);
    assert.ok(typeof n.id === 'string' && n.id.length > 0);
    assert.ok(!nodeIds.has(n.id), `duplicate node id: ${n.id}`);
    nodeIds.add(n.id);
    assert.ok(validNodeTypes.has(n.type), `invalid node type: ${n.type}`);
    assert.deepEqual(Object.keys(n.data).sort(), ['entityId', 'label', 'severity']);
    assert.ok(typeof n.data.label === 'string' && n.data.label.length > 0);
    assert.ok(typeof n.data.entityId === 'string' && n.data.entityId.length > 0);
    assert.ok(n.data.severity === null || validSeverities.has(n.data.severity));
    assert.deepEqual(Object.keys(n.position).sort(), ['x', 'y']);
    assert.equal(typeof n.position.x, 'number');
    assert.equal(typeof n.position.y, 'number');
  }

  const edgeById = new Map();
  for (const e of result.edges) {
    assert.deepEqual(Object.keys(e).sort(), ['data', 'id', 'source', 'target', 'type']);
    assert.ok(!edgeById.has(e.id), `duplicate edge id: ${e.id}`);
    assert.ok(nodeIds.has(e.source), `missing edge source ${e.source}`);
    assert.ok(nodeIds.has(e.target), `missing edge target ${e.target}`);
    assert.equal(e.type, 'default');
    assert.deepEqual(Object.keys(e.data), ['relationshipType']);
    assert.ok(typeof e.data.relationshipType === 'string' && e.data.relationshipType.length > 0);
    edgeById.set(e.id, e);
  }

  const pathIds = new Set();
  const pathFindingIds = new Set();
  for (const p of result.attackPaths) {
    assert.deepEqual(Object.keys(p).sort(), ['edgeIds', 'findingId', 'id', 'nodeIds', 'routeId', 'severity']);
    assert.ok(!pathIds.has(p.id), `duplicate path id ${p.id}`);
    pathIds.add(p.id);
    pathFindingIds.add(p.findingId);
    assert.ok(p.routeId === null || nodeIds.has(p.routeId));
    assert.ok(validSeverities.has(p.severity));
    assert.equal(p.edgeIds.length, p.nodeIds.length - 1, `${p.id}: edgeIds length must equal nodeIds.length - 1`);
    for (let i = 0; i < p.edgeIds.length; i += 1) {
      const edge = edgeById.get(p.edgeIds[i]);
      assert.ok(edge, `${p.id}: edge ${p.edgeIds[i]} must exist`);
      assert.equal(edge.source, p.nodeIds[i], `${p.id}: edge ${edge.id} source mismatch`);
      assert.equal(edge.target, p.nodeIds[i + 1], `${p.id}: edge ${edge.id} target mismatch`);
    }
  }

  // Disjointness and completeness across all findings
  const standaloneSet = new Set(result.standaloneFindingIds);
  const unresolvedSet = new Set(result.unresolvedFindingIds);
  for (const f of analyzerInput.findings) {
    const count = Number(pathFindingIds.has(f.id)) + Number(standaloneSet.has(f.id)) + Number(unresolvedSet.has(f.id));
    assert.equal(count, 1, `finding ${f.id} must appear in exactly one of attackPaths/standalone/unresolved`);
  }

  // riskSummary
  assert.deepEqual(Object.keys(result.riskSummary).sort(), ['attackPathCount', 'findingCount', 'overallSeverity', 'severityCounts']);
  assert.deepEqual(Object.keys(result.riskSummary.severityCounts).sort(), ['CRITICAL', 'HIGH', 'LOW', 'MEDIUM']);
  assert.equal(result.riskSummary.findingCount, analyzerInput.findings.length);
  assert.equal(result.riskSummary.attackPathCount, result.attackPaths.length);

  // chokepoints
  for (const cp of result.chokepoints) {
    assert.deepEqual(Object.keys(cp).sort(), ['attackPathIds', 'nodeId', 'pathCount']);
    assert.ok(nodeIds.has(cp.nodeId));
    assert.ok(cp.pathCount >= 2);
    assert.equal(cp.pathCount, cp.attackPathIds.length);
    for (const pid of cp.attackPathIds) assert.ok(pathIds.has(pid));
  }
}

test('contract: analyzer-mixed.json produces strict graph.schema.json 2.0 output', () => {
  const result = analyzeAttackGraph(analyzerMixed);
  assertStrictGraphSchema2(result, analyzerMixed);

  assert.equal(result.nodes.length, 8);
  assert.equal(result.edges.length, 7);
  assert.equal(result.attackPaths.length, 1);
  assert.deepEqual(result.attackPaths[0].nodeIds, [
    'route_001', 'func_001', 'source_001', 'var_001', 'var_002', 'sink_001', 'finding_001'
  ]);
  assert.equal(result.attackPaths[0].routeId, 'route_001');
  assert.deepEqual(result.standaloneFindingIds, ['finding_002']);
  assert.deepEqual(result.unresolvedFindingIds, []);
  assert.deepEqual(result.riskSummary, {
    severityCounts: { LOW: 0, MEDIUM: 0, HIGH: 2, CRITICAL: 0 },
    overallSeverity: 'HIGH',
    findingCount: 2,
    attackPathCount: 1
  });
  assert.deepEqual(result.chokepoints, []);
});

test('contract: analyzer-safe.json matches graph-safe.json structure exactly', () => {
  const result = analyzeAttackGraph(analyzerSafe);
  assertStrictGraphSchema2(result, analyzerSafe);
  assert.deepEqual(result, expectedGraphSafe);
});

test('contract: analyzer-partial.json produces valid empty graph without crashing', () => {
  const result = analyzeAttackGraph(analyzerPartial);
  assertStrictGraphSchema2(result, analyzerPartial);
  assert.deepEqual(result, expectedGraphSafe);
});

test('test-project (Schema 2.0): exact paths, safe exclusions, non-overlapping layout', () => {
  const result = analyzeAttackGraph(testProject);
  assertStrictGraphSchema2(result, testProject);

  assert.equal(result.attackPaths.length, 3);
  assert.deepEqual(result.attackPaths.map((p) => p.findingId).sort(), ['finding_001', 'finding_002', 'finding_003']);
  assert.deepEqual(result.standaloneFindingIds, []);
  assert.deepEqual(result.unresolvedFindingIds, []);

  const byFinding = new Map(result.attackPaths.map((p) => [p.findingId, p]));
  assert.deepEqual(byFinding.get('finding_001').nodeIds, ['route_001', 'func_005', 'source_001', 'var_004', 'var_005', 'sink_001', 'finding_001']);
  assert.deepEqual(byFinding.get('finding_002').nodeIds, ['route_002', 'func_006', 'source_002', 'var_006', 'var_007', 'sink_002', 'finding_002']);
  assert.deepEqual(byFinding.get('finding_003').nodeIds, ['route_003', 'func_007', 'source_003', 'var_008', 'sink_003', 'finding_003']);

  // Safe sinks must not be on any attack path
  for (const p of result.attackPaths) {
    assert.ok(!p.nodeIds.includes('sink_004'));
    assert.ok(!p.nodeIds.includes('sink_005'));
  }

  // Non-overlapping coordinates
  const seen = new Set();
  for (const n of result.nodes) {
    const key = `${n.position.x},${n.position.y}`;
    assert.ok(!seen.has(key), `overlap at ${key} for node ${n.id}`);
    seen.add(key);
  }
});

test('analyzer input is not mutated', () => {
  const copy = JSON.parse(JSON.stringify(analyzerMixed));
  analyzeAttackGraph(analyzerMixed);
  assert.deepEqual(analyzerMixed, copy);
});

test('buildAiPathContext returns finding-linked paths and riskSummary for taint and standalone findings', () => {
  const graphOutput = analyzeAttackGraph(analyzerMixed);

  const taintCtx = buildAiPathContext(graphOutput, 'finding_001');
  assert.equal(taintCtx.attackPaths.length, 1);
  assert.equal(taintCtx.attackPaths[0].findingId, 'finding_001');
  assert.deepEqual(taintCtx.riskSummary, graphOutput.riskSummary);

  const standaloneCtx = buildAiPathContext(graphOutput, 'finding_002');
  assert.deepEqual(standaloneCtx.attackPaths, []);
  assert.deepEqual(standaloneCtx.riskSummary, graphOutput.riskSummary);
});
