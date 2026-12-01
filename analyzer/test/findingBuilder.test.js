const assert = require('node:assert/strict');
const test = require('node:test');

const { parseSource } = require('../parser');
const { buildProgramModel } = require('../model/programModel');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { buildFindings, buildInternalFindings } = require('../output/findingBuilder');
const { collectSqlInjectionCandidates } = require('../rules/sqlInjection');
const { collectCommandInjectionCandidates } = require('../rules/commandInjection');
const { collectCodeExecutionCandidates } = require('../rules/codeExecution');

function buildRuleModel() {
  return buildProgramModel([parseSource(
    'controllers/handler.js',
    "const { exec } = require('node:child_process'); function handler(req) { const id = req.query.id; db.query('SELECT ' + id); exec(id); eval(id); } app.get('/users', handler);"
  )]);
}

test('normalizes candidates from all rules into one external finding shape', () => {
  const model = buildRuleModel();
  const taint = analyzeTaint(model);
  const candidates = [
    ...collectSqlInjectionCandidates(model, taint),
    ...collectCommandInjectionCandidates(model, taint),
    ...collectCodeExecutionCandidates(model, taint)
  ];
  const findings = buildFindings(model, candidates);
  assert.deepEqual(findings.map((finding) => finding.id), ['finding_001', 'finding_002', 'finding_003']);
  assert.deepEqual(findings.map((finding) => finding.type), [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION'
  ]);
  assert.ok(findings.every((finding) => (
    finding.severity === 'HIGH' && finding.file === 'controllers/handler.js' && finding.line === 1 &&
    finding.source === 'req.query.id' && typeof finding.sink === 'string' && finding.route === 'GET /users' &&
    typeof finding.evidence === 'string' && finding.evidence.length > 0
  )));
});

test('deduplicates identical vulnerabilities and keeps IDs unique within one build', () => {
  const model = buildRuleModel();
  const candidate = collectSqlInjectionCandidates(model, analyzeTaint(model))[0];
  const findings = buildFindings(model, [candidate, candidate]);
  assert.deepEqual(findings.map((finding) => finding.id), ['finding_001']);
});

test('normalizes aliases and severity while resolving source, sink, and known route display values', () => {
  const model = buildRuleModel();
  const findings = buildFindings(model, [{
    type: 'DANGEROUS_CODE_EXECUTION',
    severity: 'high',
    sourceId: model.sources[0].id,
    sinkId: model.sinks.find((sink) => sink.name === 'eval').id,
    routeId: model.routes[0].id,
    evidence: '  Tainted source reaches eval.  '
  }]);
  assert.deepEqual(findings[0], {
    id: 'finding_001',
    type: 'CODE_EXECUTION',
    severity: 'HIGH',
    title: 'Potential Dangerous Code Execution',
    file: 'controllers/handler.js',
    line: 1,
    source: 'req.query.id',
    sink: 'eval',
    route: 'GET /users',
    evidence: 'Tainted source reaches eval.'
  });
});

test('rejects malformed candidates and unknown entity references', () => {
  const model = buildRuleModel();
  assert.throws(() => buildFindings(model, [{ type: 'SQL_INJECTION' }]), /requires sourceId, sinkId, and non-empty evidence/);
  assert.throws(() => buildFindings(model, [{
    type: 'SQL_INJECTION',
    sourceId: 'source_unknown',
    sinkId: model.sinks[0].id,
    evidence: 'Observed flow.'
  }]), /must reference Program Model entities/);
});

function standaloneCandidate(overrides = {}) {
  return {
    type: 'DISABLED_TLS_VERIFICATION',
    title: 'Synthetic configuration finding',
    file: 'controllers/handler.js',
    line: 1,
    severity: 'high',
    confidence: 'MEDIUM',
    evidence: '  Synthetic candidate evidence.  ',
    ...overrides
  };
}

test('normalizes standalone configuration, pattern, and advanced candidates using registry metadata', () => {
  const model = buildRuleModel();
  const candidates = [
    standaloneCandidate(),
    standaloneCandidate({ type: 'HARDCODED_CREDENTIALS', functionId: model.functions[0].id }),
    standaloneCandidate({ type: 'REDOS', routeIds: [model.routes[0].id, model.routes[0].id] })
  ];
  const findings = buildInternalFindings(model, candidates);
  assert.deepEqual(findings.map((finding) => finding.detectionMethod), ['CONFIGURATION', 'PATTERN', 'ADVANCED']);
  assert.deepEqual(findings.map((finding) => finding.cweIds), [['CWE-295'], ['CWE-798'], ['CWE-1333']]);
  for (const finding of findings) {
    assert.equal(finding.source, null);
    assert.equal(finding.sink, null);
    assert.equal(finding.flow, null);
    assert.equal(finding.file, candidates[0].file);
    assert.equal(finding.line, 1);
    assert.equal(finding.severity, 'HIGH');
    assert.equal(finding.confidence, 'MEDIUM');
    assert.equal(finding.evidence, 'Synthetic candidate evidence.');
  }
  assert.deepEqual(findings[0].routeIds, []);
  assert.equal(findings[0].route, null);
  assert.equal(findings[0].functionId, null);
  assert.equal(findings[1].functionId, model.functions[0].id);
  assert.deepEqual(findings[2].routeIds, [model.routes[0].id]);
  assert.equal(findings[2].route, 'GET /users');
});

test('keeps deterministic scan-local IDs across mixed flow and standalone candidates', () => {
  const model = buildRuleModel();
  const flow = collectSqlInjectionCandidates(model, analyzeTaint(model))[0];
  const standalone = standaloneCandidate();
  const candidates = [flow, standalone, { ...standalone, evidence: 'Duplicate.' }, flow];
  const findings = buildInternalFindings(model, candidates, 7);
  assert.deepEqual(findings.map(({ id }) => id), ['finding_007', 'finding_008']);
  assert.deepEqual(findings[0].flow, { sourceId: flow.sourceId, sinkId: flow.sinkId, nodeIds: flow.nodeIds });
  assert.equal(findings[1].evidence, 'Synthetic candidate evidence.');
  assert.deepEqual(buildInternalFindings(model, candidates, 7), findings);
});

test('rejects malformed standalone metadata, locations and references', () => {
  const model = buildRuleModel();
  for (const [overrides, expectedError] of [
    [{ file: 'missing.js' }, /location/],
    [{ line: 0 }, /positive line/],
    [{ confidence: 'CRITICAL' }, /confidence/],
    [{ severity: 3 }, /severity/],
    [{ evidence: ' ' }, /evidence/],
    [{ detectionMethod: 'PATTERN' }, /shared rule registry/],
    [{ routeIds: ['route_missing'] }, /unknown route/],
    [{ functionId: 'func_missing' }, /unknown function/],
    [{ sourceId: model.sources[0].id }, /must reference Program Model entities/]
  ]) {
    assert.throws(() => buildInternalFindings(model, [standaloneCandidate(overrides)]), expectedError);
  }
});

test('checks flow adjacency and allows advanced candidates with verified flows', () => {
  const model = buildRuleModel();
  const flow = collectSqlInjectionCandidates(model, analyzeTaint(model))[0];
  assert.throws(() => buildInternalFindings(model, [{
    ...flow, nodeIds: [flow.sourceId, flow.sinkId]
  }]), /verified ordered data-flow path/);
  const [advanced] = buildInternalFindings(model, [{
    ...flow, type: 'UNSAFE_DESERIALIZATION', title: 'Synthetic advanced finding', confidence: 'LOW'
  }]);
  assert.equal(advanced.detectionMethod, 'ADVANCED');
  assert.deepEqual(advanced.flow.nodeIds, flow.nodeIds);
});
