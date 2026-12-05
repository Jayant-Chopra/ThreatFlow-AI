const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

const scan = (name) => analyzeProject(path.join(__dirname, 'fixtures', name));

test('reports outbound destination roles through aliases, config objects, helpers and URL parsing', () => {
  const output = scan('ssrf-vulnerable');
  assert.deepEqual(output, scan('ssrf-vulnerable'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.coverage.enabledRuleIds,
    ['SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL', 'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD']);
  assert.deepEqual(output.findings.map(({ type, sink, source }) => [type, sink, source]), [
    ['SSRF', 'fetch', 'incoming.query.destination'],
    ['SSRF', 'send', 'incoming.query.host'],
    ['SSRF', 'axios.post', 'incoming.query.base'],
    ['SSRF', 'request', 'incoming.query.destination'],
    ['SSRF', 'fetch', 'incoming.query.destination']
  ]);
  const metadata = getImplementedRuleMetadata('SSRF');
  for (const finding of output.findings) {
    assert.deepEqual(finding.cweIds, ['CWE-918']);
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'TAINT');
    assert.deepEqual(finding.routeIds, [output.routes[0].id]);
  }
  assert.ok(output.variables.some(({ id, file }) =>
    file === 'destination.js' && output.findings[0].flow.nodeIds.includes(id)));
});

test('accepts fixed endpoint selections and excludes non-destination fields and client lookalikes', () => {
  const output = scan('ssrf-safe');
  assert.deepEqual(output, scan('ssrf-safe'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.sinks.map(({ name }) => name), ['axios.request', 'fetch', 'request']);
  assert.deepEqual(output.findings, []);
});
