const assert = require('node:assert/strict');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

function scan(fixture) {
  const run = () => execFileSync(process.execPath, [path.join(__dirname, '../scanner.js'),
    path.join(__dirname, 'fixtures', fixture)], { encoding: 'utf8' });
  const json = run();
  assert.equal(json, run());
  const output = JSON.parse(json);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  return output;
}

test('reports six independently labeled security uses of Math.random', () => {
  const output = scan('randomness-vulnerable');
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
    'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY',
    'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  assert.deepEqual(output.findings.map(({ line }) => line), [9, 10, 14, 19, 22, 23]);
  assert.equal(new Set(output.findings.map(({ id }) => id)).size, 6);
  const metadata = getImplementedRuleMetadata('INSECURE_RANDOMNESS');
  for (const finding of output.findings) {
    assert.equal(finding.type, metadata.type);
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'PATTERN');
    assert.deepEqual(finding.cweIds, ['CWE-338']);
    assert.deepEqual([finding.source, finding.sink, finding.flow], [null, null, null]);
  }
  assert.match(output.findings[0].evidence, /authentication or session cookie/);
  assert.match(output.findings[4].evidence, /signing key/);
  assert.match(output.findings[5].evidence, /initialization vector/);
});

test('excludes nonsecurity names, cryptographic generators, shadowed Math and unknown provenance', () => {
  assert.deepEqual(scan('randomness-safe').findings, []);
});
