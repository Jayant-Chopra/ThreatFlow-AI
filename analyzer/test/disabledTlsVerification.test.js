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
  assert.equal(/fixture-only-(?:tls|ca)-material/.test(result.stdout + result.stderr), false);
  const output = JSON.parse(result.stdout);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  return output;
}

test('reports five distinct client and environment configurations without leaking TLS material', () => {
  const output = scan('tls-vulnerable');
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
    'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY',
    'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE',
    'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  assert.deepEqual(output.findings.map(({ line }) => line), [7, 8, 9, 11, 13]);
  assert.equal(new Set(output.findings.map(({ id }) => id)).size, 5);
  const metadata = getImplementedRuleMetadata('DISABLED_TLS_VERIFICATION');
  for (const finding of output.findings) {
    assert.equal(finding.type, metadata.type);
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'CONFIGURATION');
    assert.deepEqual(finding.cweIds, ['CWE-295']);
    assert.deepEqual([finding.source, finding.sink, finding.flow], [null, null, null]);
  }
  assert.match(output.findings[0].evidence, /HTTPS client/);
  assert.match(output.findings[1].evidence, /TLS client/);
  assert.match(output.findings[2].evidence, /Axios/);
  assert.match(output.findings[3].evidence, /Node HTTPS configuration/);
  assert.match(output.findings[4].evidence, /environment assignment.*development guard/);
  assert.deepEqual(output.sources.map(({ expression }) => expression), ['req.query["[REDACTED]"]']);
});

test('excludes secure defaults, custom CAs, opaque settings, server-side TLS and lookalikes', () => {
  const output = scan('tls-safe');
  assert.deepEqual(output.findings, []);
  assert.deepEqual(output.sources.map(({ expression }) => expression), ['req.query["[REDACTED]"]']);
});
