const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { readContractJson } = require('../contracts/sharedContract');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseDiscoveredFiles, parseSource } = require('../parser');
const { scanProject } = require('../scanner');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

function withFindings(model) {
  model.findings = buildInternalFindings(model, collectFindingCandidates(model, analyzeTaint(model)));
  return model;
}

test('preserves lexical owners and emits all proven routes in version 2.0', () => {
  const model = withFindings(buildProgramModel([parseSource('app.js', `
    function handler(req) { const id = req.query.id; db.query('SELECT ' + id); }
    app.get('/one', handler);
    app.post('/two', handler);
    app.get('/unresolved', unknownHandler);
    const top = req.query.other;
    db.query('SELECT ' + top);
  `)]));
  const [owner] = model.functions;
  const [source, topSource] = model.sources;
  const [sink, topSink] = model.sinks;
  assert.equal(source.functionId, owner.id);
  assert.equal(sink.functionId, owner.id);
  assert.equal(topSource.functionId, null);
  assert.equal(topSink.functionId, null);
  assert.deepEqual(model.relationships.filter(({ type }) => type.startsWith('FUNCTION_TO')), [
    { from: owner.id, to: source.id, type: 'FUNCTION_TO_SOURCE' },
    { from: owner.id, to: sink.id, type: 'FUNCTION_TO_SINK' }
  ]);
  assert.deepEqual(model.relationships.filter(({ type }) => type === 'ROUTE_TO_FUNCTION'),
    model.routes.slice(0, 2).map(({ id }) => ({ from: id, to: owner.id, type: 'ROUTE_TO_FUNCTION' })));
  assert.deepEqual(model.findings[0].routeIds, model.routes.slice(0, 2).map(({ id }) => id));
  assert.equal(model.findings[0].route, null);
  assert.deepEqual(model.findings[1].routeIds, []);
  assert.equal(model.findings[0].functionId, owner.id);
  assert.deepEqual(model.findings[0].flow.nodeIds, [source.id, model.variables[0].id, sink.id]);
  const output = model.toOutput(IMPLEMENTED_RULE_IDS);
  assert.equal(output.findings[0].route, null);
  assert.deepEqual(output.findings[0].routeIds, model.findings[0].routeIds);
  assert.equal(Object.hasOwn(output.findings[0], 'functionId'), false);
  assert.equal(Object.hasOwn(output.findings[0], 'legacyRoute'), false);
  assert.deepEqual(output.sources.map(({ functionId }) => functionId), [owner.id, null]);
  assert.deepEqual(output.relationships, model.relationships);
});

test('keeps entity and finding IDs deterministic across repeated fixture scans', () => {
  const capture = (name) => {
    const projectPath = path.join(__dirname, 'fixtures', name);
    return withFindings(buildProgramModel(parseDiscoveredFiles(scanProject(projectPath))));
  };
  const model = capture('pipeline-vulnerable');
  const repeated = capture('pipeline-vulnerable');
  const collections = ['files', 'functions', 'routes', 'variables', 'sources', 'sinks', 'relationships', 'findings'];
  for (const collection of collections) {
    assert.deepEqual(model[collection], repeated[collection]);
  }
  const ids = collections.flatMap((collection) => model[collection].flatMap(({ id }) => id ? [id] : []));
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(model.findings.length, 3);
  assert.deepEqual(capture('pipeline-safe').findings, []);
});

test('accepts the authoritative mixed references including a standalone finding', () => {
  const fixture = readContractJson('fixtures/analyzer-mixed.json');
  assert.equal(fixture.findings[1].flow, null);
  assert.deepEqual(fixture.findings[1].routeIds, []);
  assert.deepEqual(validateAnalyzerOutput(fixture), { valid: true, errors: [] });
});

test('rejects duplicate IDs and dangling or mis-typed references after shape validation', () => {
  const fixture = readContractJson('fixtures/analyzer-mixed.json');
  fixture.findings[1].id = fixture.routes[0].id;
  fixture.findings[1].file = 'missing.js';
  fixture.relationships[0].to = fixture.sources[0].id;
  fixture.findings[0].routeIds.push('route_missing');
  fixture.findings[0].flow.sinkId = 'sink_missing';
  const result = validateAnalyzerOutput(fixture);
  assert.equal(result.valid, false);
  for (const [instancePath, keyword] of [
    ['/findings/1/id', 'duplicateId'],
    ['/findings/1/file', 'fileReference'],
    ['/relationships/0/to', 'relationshipReference'],
    ['/findings/0/routeIds', 'routeReference'],
    ['/findings/0/flow', 'flowReference']
  ]) {
    assert.ok(result.errors.some((error) => error.instancePath === instancePath && error.keyword === keyword));
  }
});

test('rejects inconsistent ownership and unsupported flow adjacency', () => {
  const fixture = readContractJson('fixtures/analyzer-mixed.json');
  fixture.relationships = fixture.relationships.filter(({ type }) =>
    type !== 'ROUTE_TO_FUNCTION' && type !== 'FUNCTION_TO_SINK');
  const [{ flow }] = fixture.findings;
  flow.nodeIds = [flow.sourceId, flow.sinkId];
  const result = validateAnalyzerOutput(fixture);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some(({ instancePath, keyword }) =>
    instancePath === '/sinks/0/functionId' && keyword === 'functionOwnership'));
  assert.ok(result.errors.some(({ instancePath, keyword }) =>
    instancePath === '/findings/0/routeIds' && keyword === 'routeOwnership'));
  assert.ok(result.errors.some(({ instancePath, keyword }) =>
    instancePath === '/findings/0/flow/nodeIds' && keyword === 'flowReference'));
});

test('rejects misleading flow display and locations and a flow attached to a standalone finding', () => {
  const fixture = readContractJson('fixtures/analyzer-mixed.json');
  const [taint, standalone] = fixture.findings;
  taint.line += 1;
  taint.source = 'wrong source';
  taint.sink = 'wrong sink';
  standalone.flow = structuredClone(taint.flow);
  const result = validateAnalyzerOutput(fixture);
  assert.equal(result.valid, false);
  for (const [instancePath, keyword] of [
    ['/findings/0', 'flowLocation'],
    ['/findings/0/source', 'flowDisplay'],
    ['/findings/0/sink', 'flowDisplay'],
    ['/findings/1/flow', 'flowReference']
  ]) {
    assert.ok(result.errors.some((error) => error.instancePath === instancePath && error.keyword === keyword));
  }
});

test('serializes a synthetic standalone candidate without adding entities or attack links', () => {
  const model = buildProgramModel([parseSource('settings.js', 'const settings = {};')]);
  const candidate = {
    type: 'DISABLED_TLS_VERIFICATION',
    title: 'Synthetic configuration candidate',
    file: 'settings.js',
    line: 1,
    severity: 'HIGH',
    confidence: 'MEDIUM',
    evidence: 'Synthetic evidence for the standalone contract boundary.'
  };
  model.findings = buildInternalFindings(model, [candidate, { ...candidate }]);
  const output = model.toOutput([candidate.type]);
  assert.equal(output.findings.length, 1);
  assert.equal(output.findings[0].id, 'finding_001');
  assert.equal(output.findings[0].flow, null);
  assert.equal(output.findings[0].source, null);
  assert.equal(output.findings[0].sink, null);
  assert.deepEqual(output.findings[0].routeIds, []);
  for (const key of ['routes', 'sources', 'sinks', 'relationships']) {
    assert.deepEqual(output[key], []);
  }
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
});
