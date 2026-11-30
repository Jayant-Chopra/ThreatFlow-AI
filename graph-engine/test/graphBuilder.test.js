'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { validateSchema, buildGraphModel } = require('../src/graphBuilder');
const { makeOutput, singleSqlInjection } = require('./helpers');

test('validateSchema accepts schema 2.0', () => {
  assert.equal(validateSchema(makeOutput()), true);
});

test('validateSchema rejects wrong version, non-objects and missing arrays', () => {
  assert.throws(() => validateSchema(makeOutput({ schemaVersion: '1.0' })), /Unsupported schema version/);
  assert.throws(() => validateSchema(null), /expected a JSON object/);
  assert.throws(() => validateSchema([]), /expected a JSON object/);
  const missing = makeOutput();
  delete missing.sinks;
  assert.throws(() => validateSchema(missing), /"sinks"/);
});

test('duplicate entity IDs and colliding finding IDs are rejected instead of silently merged', () => {
  const dupEntity = makeOutput({
    sources: [{ id: 'x1', type: 'HTTP_INPUT', expression: 'req.query.a', file: 'a.js', line: 1, functionId: null }],
    sinks: [{ id: 'x1', type: 'DATABASE', name: 'db.query', file: 'a.js', line: 2, functionId: null }]
  });
  assert.throws(() => buildGraphModel(dupEntity), /Duplicate entity id "x1"/);

  const dupFinding = singleSqlInjection();
  dupFinding.findings.push({ ...dupFinding.findings[0], id: 'r1' });
  assert.throws(() => buildGraphModel(dupFinding), /Duplicate finding id "r1"/);
});

test('one node per entity + finding, one edge per valid relationship + SINK_TO_FINDING', () => {
  const model = buildGraphModel(singleSqlInjection());
  // 5 entity nodes + 1 finding node = 6
  assert.equal(model.nodes.length, 6);
  // 5 analyzer relationship edges + 1 SINK_TO_FINDING = 6
  assert.equal(model.edges.length, 6);
  const findingEdge = model.edges.find((e) => e.data.relationshipType === 'SINK_TO_FINDING');
  assert.ok(findingEdge, 'SINK_TO_FINDING edge must exist');
  assert.equal(findingEdge.source, 'k1');
  assert.equal(findingEdge.target, 'finding_001');
  assert.equal(findingEdge.type, 'default');
  assert.deepEqual(Object.keys(findingEdge.data), ['relationshipType']);
});

test('dangling and duplicate relationships are dropped and counted', () => {
  const base = singleSqlInjection();
  const model = buildGraphModel({
    ...base,
    relationships: [...base.relationships, { from: 'v1', to: 'k1', type: 'DATA_FLOW' }, { from: 'v1', to: 'missing', type: 'DATA_FLOW' }]
  });
  // 5 valid entity edges + 1 SINK_TO_FINDING = 6; duplicate+dangling dropped
  assert.equal(model.edges.length, 6);
  assert.equal(model.diagnostics.droppedRelationships, 1);
});

test('a dynamic route path stays null — node label shows (dynamic path)', () => {
  const model = buildGraphModel(makeOutput({
    routes: [{ id: 'r1', method: 'POST', path: null, file: 'app.js', line: 4, handler: null }]
  }));
  const node = model.nodes.find((n) => n.id === 'r1');
  assert.equal(node.data.label, 'POST (dynamic path)');
  assert.equal(node.data.entityId, 'r1');
});

test('nodes carry strict schema 2.0 shape: label, entityId, severity only', () => {
  const model = buildGraphModel(singleSqlInjection());
  const sink = model.nodes.find((n) => n.id === 'k1');
  assert.equal(sink.type, 'sink');
  assert.deepEqual(Object.keys(sink).sort(), ['data', 'id', 'position', 'type']);
  assert.deepEqual(Object.keys(sink.data).sort(), ['entityId', 'label', 'severity']);
  assert.equal(sink.data.label, 'db.query');
  assert.equal(sink.data.entityId, 'k1');
  assert.equal(sink.data.severity, null);

  const findingNode = model.nodes.find((n) => n.id === 'finding_001');
  assert.equal(findingNode.type, 'finding');
  assert.equal(findingNode.data.severity, 'HIGH');
  assert.equal(findingNode.data.entityId, 'finding_001');
});
