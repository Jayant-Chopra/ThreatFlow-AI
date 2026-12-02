const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

const run = (fixture) => analyzeProject(path.join(__dirname, 'fixtures', fixture));

test('reports distinct verified file path sinks and deduplicates converging helper flow', () => {
  const output = run('path-traversal-vulnerable');
  assert.deepEqual(output, run('path-traversal-vulnerable'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.coverage.enabledRuleIds,
    ['SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL', 'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD']);
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.findings.map(({ type, sink, source }) => [type, sink, source]), [
    ['PATH_TRAVERSAL', 'read', 'request.query.name'],
    ['PATH_TRAVERSAL', 'read', 'request.query.name'],
    ['PATH_TRAVERSAL', 'rename', 'request.query.name'],
    ['PATH_TRAVERSAL', 'response.sendFile', 'request.query.name'],
    ['PATH_TRAVERSAL', 'response.download', 'request.query.root']
  ]);
  const severity = getImplementedRuleMetadata('PATH_TRAVERSAL').severity;
  for (const finding of output.findings) {
    assert.deepEqual(finding.cweIds, ['CWE-22']);
    assert.equal(finding.severity, severity);
    assert.equal(finding.detectionMethod, 'TAINT');
    assert.deepEqual(finding.routeIds, [output.routes[0].id]);
  }
  const rename = output.findings.find(({ sink }) => sink === 'rename');
  assert.ok(output.variables.some(({ id, file }) => file === 'filePath.js' && rename.flow.nodeIds.includes(id)));
});

test('allows fixed selections and a scoped Linux lexical guard while excluding unrelated calls and non-path roles', () => {
  const output = run('path-traversal-safe');
  assert.deepEqual(output, run('path-traversal-safe'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.sinks.map(({ name }) => name), ['response.download', 'writeFile', 'readFile']);
  assert.deepEqual(output.findings, []);
});
