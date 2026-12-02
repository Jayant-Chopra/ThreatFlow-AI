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
  assert.equal(/fixture-only-(?:jwt-marker|signing-material)/.test(result.stdout + result.stderr), false);
  const output = JSON.parse(result.stdout);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  return output;
}

test('detects decoded identity assignment, a decoded role gate, and explicit unsigned verification', () => {
  const output = scan('jwt-vulnerable');
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
    'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY',
    'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  const findings = output.findings.filter(({ type }) => type === 'INSECURE_JWT_VERIFICATION');
  assert.deepEqual(findings.map(({ line }) => line), [9, 10, 16]);
  assert.deepEqual(output.findings.filter(({ type }) => type !== 'INSECURE_JWT_VERIFICATION').map(({ type }) => type),
    ['HARDCODED_CREDENTIALS']);
  assert.equal(new Set(findings.map(({ id }) => id)).size, 3);
  const metadata = getImplementedRuleMetadata('INSECURE_JWT_VERIFICATION');
  for (const finding of findings) {
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'PATTERN');
    assert.deepEqual(finding.cweIds, ['CWE-347']);
    assert.deepEqual([finding.source, finding.sink, finding.flow], [null, null, null]);
  }
  assert.match(findings[0].evidence, /identity field/);
  assert.match(findings[1].evidence, /continuation/);
  assert.match(findings[2].evidence, /explicitly permits unsigned/);
  assert.equal(output.sources.filter(({ expression }) => expression.includes('[REDACTED]')).length, 2);
});

test('excludes informational decode, verified claims, signing, opaque options, and local lookalikes', () => {
  assert.deepEqual(scan('jwt-safe').findings, []);
});
