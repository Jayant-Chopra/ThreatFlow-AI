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
  assert.equal(/fixture-only-(?:cookie|session)-value/.test(result.stdout + result.stderr), false);
  const output = JSON.parse(result.stdout);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  return output;
}

test('the CLI reports one standalone finding per insecure session or authentication cookie site', () => {
  const output = scan('cookies-vulnerable');
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
    'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  assert.deepEqual(output.findings.map(({ line }) => line), [7, 8, 12, 13]);
  assert.equal(new Set(output.findings.map(({ id }) => id)).size, 4);
  const metadata = getImplementedRuleMetadata('INSECURE_COOKIE_CONFIGURATION');
  for (const finding of output.findings) {
    assert.equal(finding.type, metadata.type);
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'CONFIGURATION');
    assert.deepEqual(finding.cweIds, ['CWE-614', 'CWE-1004']);
    assert.deepEqual([finding.source, finding.sink, finding.flow], [null, null, null]);
  }
  const [explicit, defaults, sensitive, httpOnly] = output.findings.map(({ evidence }) => evidence);
  assert.match(explicit, /Secure is explicitly disabled while SameSite=None.*HttpOnly is explicitly disabled/);
  assert.match(defaults, /Secure is omitted/);
  assert.doesNotMatch(defaults, /HttpOnly/);
  assert.match(sensitive, /Secure is omitted.*SameSite=None.*HttpOnly is omitted/);
  assert.match(httpOnly, /HttpOnly is explicitly disabled/);
  assert.equal(output.sources.filter(({ expression }) => expression.includes('[REDACTED]')).length, 2);
});

test('the CLI excludes hardened options, default session HttpOnly, unknown settings and unrelated cookies', () => {
  assert.deepEqual(scan('cookies-safe').findings, []);
});
