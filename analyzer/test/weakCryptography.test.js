const assert = require('node:assert/strict');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

function scan(fixture) {
  return execFileSync(process.execPath, [path.join(__dirname, '../scanner.js'),
    path.join(__dirname, 'fixtures', fixture), '--verbose'], { encoding: 'utf8' });
}

test('the CLI reports six manually labeled weak crypto sites with redacted standalone evidence', () => {
  const json = scan('crypto-vulnerable');
  assert.equal(json === scan('crypto-vulnerable'), true);
  assert.equal(json.includes('fixture-only-crypto-material'), false);
  const output = JSON.parse(json);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
    'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.findings.map(({ line }) => line), [7, 8, 10, 10, 11, 12]);
  assert.equal(new Set(output.findings.map(({ id }) => id)).size, 6);
  const metadata = getImplementedRuleMetadata('WEAK_CRYPTOGRAPHY');
  for (const finding of output.findings) {
    assert.equal(finding.type, metadata.type);
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'PATTERN');
    assert.deepEqual(finding.cweIds, ['CWE-327']);
    assert.deepEqual([finding.flow, finding.source, finding.sink], [null, null, null]);
  }
  assert.ok(output.sources.some(({ expression }) => expression.includes('[REDACTED]')));
});

test('the CLI excludes supported modern selections, checksums, dynamic choices and shadowed calls', () => {
  const json = scan('crypto-safe');
  const output = JSON.parse(json);
  assert.equal(json, scan('crypto-safe'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.findings, []);
});
