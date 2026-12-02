const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

function scan(fixture) {
  const run = () => spawnSync(process.execPath, [path.join(__dirname, '../scanner.js'),
    path.join(__dirname, 'fixtures', fixture), '--verbose'], { encoding: 'utf8' });
  const result = run();
  assert.equal(result.status, 0);
  assert.equal(result.stdout === run().stdout, true);
  assert.equal(/fixture-only-internal-error|\/srv\/fixture\/fake/.test(result.stdout + result.stderr), false);
  const output = JSON.parse(result.stdout);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  return output;
}

test('reports verified catch and middleware detail responses without fabricating taint paths', () => {
  const output = scan('errors-vulnerable');
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
    'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY',
    'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  assert.deepEqual(output.findings.map(({ line }) => line), [8, 11, 14, 21]);
  assert.equal(new Set(output.findings.map(({ id }) => id)).size, 4);
  assert.deepEqual(output.sources.map(({ expression }) => expression), ['request.query["[REDACTED]"]']);
  assert.deepEqual(output.sinks, []);
  const metadata = getImplementedRuleMetadata('ERROR_INFORMATION_EXPOSURE');
  for (const finding of output.findings) {
    assert.equal(finding.type, metadata.type);
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'PATTERN');
    assert.deepEqual(finding.cweIds, ['CWE-209']);
    assert.deepEqual([finding.source, finding.sink, finding.flow], [null, null, null]);
  }
  const evidence = output.findings.map(({ evidence }) => evidence);
  assert.match(evidence[0], /stack/);
  assert.match(evidence[1], /message/);
  assert.match(evidence[2], /message/);
  assert.match(evidence[3], /code, sqlMessage/);
});

test('excludes server logging, generic and public responses, raw errors and explicit development guards', () => {
  assert.deepEqual(scan('errors-safe').findings, []);
});
