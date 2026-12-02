const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');

function scan(name) {
  const result = spawnSync(process.execPath, [
    path.join(__dirname, '../scanner.js'), path.join(__dirname, 'fixtures', name), '--verbose'
  ], { encoding: 'utf8' });
  assert.equal(result.status, 0);
  return result;
}

test('production detects seven manually inspected standalone credential sites without exposing their values', () => {
  const run = scan('credentials-vulnerable');
  const repeat = scan('credentials-vulnerable');
  assert.equal(run.stdout, repeat.stdout);
  assert.equal(/fixture-nonfunctional-credential-/.test(run.stdout + run.stderr), false);
  const output = JSON.parse(run.stdout);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.coverage.enabledRuleIds, [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
    'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
  ]);
  assert.deepEqual(output.findings.map(({ line }) => line), [5, 5, 6, 7, 8, 9, 10]);
  assert.equal(new Set(output.findings.map(({ id }) => id)).size, 7);
  const metadata = getImplementedRuleMetadata('HARDCODED_CREDENTIALS');
  for (const finding of output.findings) {
    assert.equal(finding.type, metadata.type);
    assert.equal(finding.severity, metadata.severity);
    assert.equal(finding.detectionMethod, 'PATTERN');
    assert.deepEqual(finding.cweIds, ['CWE-798']);
    assert.equal(finding.file, 'app.js');
    assert.deepEqual([finding.flow, finding.source, finding.sink], [null, null, null]);
    assert.match(finding.evidence, /\[REDACTED\]/);
  }
  assert.match(output.findings[4].evidence, /fallback for clientSecret/);
  assert.match(output.findings[5].evidence, /jsonwebtoken\.sign/);
  assert.deepEqual([output.sources, output.sinks, output.relationships], [[], [], []]);
});

test('production excludes dynamic credential references, placeholders, public identifiers, and lookalikes', () => {
  const run = scan('credentials-safe');
  assert.equal(run.stdout, scan('credentials-safe').stdout);
  const output = JSON.parse(run.stdout);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.findings, []);
});
