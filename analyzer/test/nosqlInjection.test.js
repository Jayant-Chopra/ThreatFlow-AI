const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

const scan = (name) => analyzeProject(path.join(__dirname, 'fixtures', name));

test('reports structured filters, computed keys and interpreted fields from verified database calls', () => {
  const output = scan('nosql-vulnerable');
  assert.deepEqual(output, scan('nosql-vulnerable'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL', 'SSRF', 'XSS',
    'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  assert.deepEqual(output.findings.map(({ sink, source }) => [sink, source]), [
    ['collection.findOne', 'request.body.filter'],
    ['model.find', 'request.body.value'],
    ['model.find', 'request.body.other'],
    ['collection.findOne', 'request.body.property'],
    ['model.deleteOne', 'request.body.property'],
    ['model.find', 'request.body.other']
  ]);
  for (const finding of output.findings) {
    assert.equal(finding.type, 'NOSQL_INJECTION');
    assert.equal(finding.severity, getImplementedRuleMetadata('NOSQL_INJECTION').severity);
    assert.equal(finding.detectionMethod, 'TAINT');
    assert.deepEqual(finding.cweIds, ['CWE-943']);
    assert.deepEqual(finding.routeIds, [output.routes[0].id]);
  }
  assert.ok(output.variables.some(({ id, file }) =>
    file === 'filter.js' && output.findings[1].flow.nodeIds.includes(id)));
});

test('keeps fixed shapes and update payloads out of NoSQL findings while reporting Mass Assignment separately', () => {
  const output = scan('nosql-safe');
  assert.deepEqual(output, scan('nosql-safe'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.sinks.map(({ name }) => name),
    ['collection.findOne', 'model.updateOne', 'collection.findOne', 'model.find']);
  assert.deepEqual(output.findings.map(({ type, source, sink }) => [type, source, sink]),
    [['MASS_ASSIGNMENT', 'request.body.update', 'model.updateOne']]);
});
