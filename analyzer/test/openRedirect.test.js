const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { scanProject } = require('../scanner');
const { parseDiscoveredFiles } = require('../parser');
const { buildProgramModel } = require('../model/programModel');
const { createAnalysisContext } = require('../model/analysisContext');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

function inspectFixture(name) {
  const parsedFiles = parseDiscoveredFiles(scanProject(path.join(__dirname, 'fixtures', name)));
  assert.ok(parsedFiles.every(({ ast }) => ast));
  const programModel = buildProgramModel(parsedFiles);
  const taintResult = analyzeTaint(programModel);
  const context = createAnalysisContext({ parsedFiles, programModel, taintResult });
  const roles = context.programModel.sinks.filter(({ type }) => type === 'HTTP_REDIRECT')
    .map(({ id, functionId }) => ({
      functionId,
      signature: context.getSinkDetails(id).signature,
      flow: context.getSinkTaint(id).roles.find(({ role }) => role === 'redirect-destination')
    }));
  return { context, roles };
}

test('models both redirect destination positions and retains taint through an alias and local helper', () => {
  const { context, roles } = inspectFixture('open-redirect-vulnerable');
  assert.deepEqual(roles, inspectFixture('open-redirect-vulnerable').roles);
  assert.deepEqual(roles.map(({ flow }) => flow.index), [0, 1, 0]);
  assert.deepEqual(roles.map(({ flow }) => flow.paths.length), [1, 1, 2]);
  for (const { functionId, signature, flow } of roles) {
    assert.equal(signature.api.module, 'express');
    assert.ok(functionId);
    assert.equal(context.getEntity(flow.paths[0].sourceId).expression, 'request.query.next');
    assert.ok(flow.paths[0].relationships.some(({ to }) =>
      context.getBindingDetails(to)?.file === 'destination.js'));
    assert.equal(flow.safety, undefined);
  }
});

test('production redirect findings use registry metadata and deduplicate verified paths per sink', () => {
  const scan = (name) => analyzeProject(path.join(__dirname, 'fixtures', name));
  const vulnerable = scan('open-redirect-vulnerable');
  const safe = scan('open-redirect-safe');
  assert.deepEqual(vulnerable, scan('open-redirect-vulnerable'));
  assert.deepEqual(vulnerable.coverage.enabledRuleIds,
    ['SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL', 'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD']);
  assert.deepEqual(safe.findings, []);
  assert.equal(vulnerable.findings.length, 3);
  assert.equal(new Set(vulnerable.findings.map(({ flow }) => flow.sinkId)).size, 3);
  for (const finding of vulnerable.findings) {
    assert.equal(finding.type, 'OPEN_REDIRECT');
    assert.equal(finding.severity, getImplementedRuleMetadata('OPEN_REDIRECT').severity);
    assert.equal(finding.detectionMethod, 'TAINT');
    assert.deepEqual(finding.cweIds, ['CWE-601']);
    assert.deepEqual(finding.routeIds, [vulnerable.routes[0].id]);
    const sink = vulnerable.sinks.find(({ id }) => id === finding.flow.sinkId);
    assert.deepEqual([finding.file, finding.line], [sink.file, sink.line]);
    assert.equal(sink.functionId, vulnerable.routes[0].functionId ?? vulnerable.functions[0].id);
  }
  for (const output of [vulnerable, safe]) {
    assert.equal(output.coverage.status, 'COMPLETE');
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  }
});

test('distinguishes guarded and fixed destinations and excludes unrelated or shadowed receivers', () => {
  const { roles } = inspectFixture('open-redirect-safe');
  assert.equal(roles.length, 2);
  assert.equal(roles[0].flow.isTainted, true);
  assert.deepEqual(roles[0].flow.safety, [{
    kind: 'validation', context: 'redirect-destination', guarantee: 'exact-relative-literal'
  }]);
  assert.equal(roles[1].flow.isTainted, false);
});
