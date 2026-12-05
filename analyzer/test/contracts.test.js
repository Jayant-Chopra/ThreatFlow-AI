const assert = require('node:assert/strict');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { readContractJson, LEGACY_OUTPUT_SCHEMA_VERSION } = require('../contracts/sharedContract');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { IMPLEMENTED_RULE_IDS, getImplementedRuleMetadata, getRegisteredRuleMetadata } = require('../rules/ruleMetadata');

for (const name of ['mixed', 'safe', 'partial']) {
  test(`validates the authoritative analyzer-${name} fixture`, () => {
    const fixture = readContractJson(`fixtures/analyzer-${name}.json`);
    assert.deepEqual(validateAnalyzerOutput(fixture), { valid: true, errors: [] });
  });
}

test('reports actionable errors without mutating analyzer output', () => {
  const fixture = readContractJson('fixtures/analyzer-mixed.json');
  fixture.findings[0].severity = 'INVALID';
  delete fixture.files[0].status;
  const original = structuredClone(fixture);
  const { valid, errors } = validateAnalyzerOutput(fixture);
  assert.equal(valid, false);
  assert.ok(errors.some(({ instancePath, keyword }) =>
    instancePath === '/findings/0/severity' && keyword === 'enum'));
  assert.ok(errors.some(({ instancePath, keyword, params }) =>
    instancePath === '/files/0' && keyword === 'required' && params.missingProperty === 'status'));
  assert.deepEqual(fixture, original);
});

test('live scans validate and a legacy version label is rejected', () => {
  const output = analyzeProject(require('node:path').join(__dirname, 'fixtures/pipeline-vulnerable'));
  assert.equal(output.schemaVersion, '2.0');
  assert.deepEqual(output.findings.map(({ type }) => type), ['SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION']);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  const result = validateAnalyzerOutput({ ...output, schemaVersion: LEGACY_OUTPUT_SCHEMA_VERSION });
  assert.equal(result.valid, false);
  assert.ok(result.errors.some(({ instancePath, keyword }) =>
    instancePath === '/schemaVersion' && keyword === 'const'));
});

test('exposes shared metadata only for implemented production rules', () => {
  const expected = [
    ['SQL_INJECTION', 'CWE-89'],
    ['COMMAND_INJECTION', 'CWE-78'],
    ['CODE_EXECUTION', 'CWE-95'],
    ['OPEN_REDIRECT', 'CWE-601'],
    ['PATH_TRAVERSAL', 'CWE-22'],
    ['SSRF', 'CWE-918'],
    ['XSS', 'CWE-79'],
    ['NOSQL_INJECTION', 'CWE-943'],
    ['HARDCODED_CREDENTIALS', 'CWE-798'],
    ['WEAK_CRYPTOGRAPHY', 'CWE-327'],
    ['INSECURE_COOKIE_CONFIGURATION', 'CWE-614'],
    ['INSECURE_JWT_VERIFICATION', 'CWE-347'],
    ['ERROR_INFORMATION_EXPOSURE', 'CWE-209'],
    ['INSECURE_RANDOMNESS', 'CWE-338'],
    ['DISABLED_TLS_VERIFICATION', 'CWE-295'],
    ['PROTOTYPE_POLLUTION', 'CWE-1321'],
    ['REDOS', 'CWE-1333'],
    ['MASS_ASSIGNMENT', 'CWE-915'],
    ['UNSAFE_DESERIALIZATION', 'CWE-502'],
    ['UNRESTRICTED_FILE_UPLOAD', 'CWE-434']
  ];
  assert.deepEqual(IMPLEMENTED_RULE_IDS, expected.map(([type]) => type));
  for (const [type, cwe] of expected) {
    const metadata = getImplementedRuleMetadata(type);
    assert.equal(metadata.type, type);
    if (type === 'INSECURE_COOKIE_CONFIGURATION') {
      assert.equal(metadata.detectionMethod, 'CONFIGURATION');
      assert.deepEqual(metadata.cweIds, [cwe, 'CWE-1004']);
    } else {
      const pattern = ['HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_JWT_VERIFICATION',
        'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS'].includes(type);
      const advanced = ['PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION',
        'UNRESTRICTED_FILE_UPLOAD'].includes(type);
      const strategy = advanced ? 'ADVANCED' :
        type === 'DISABLED_TLS_VERIFICATION' ? 'CONFIGURATION' : pattern ? 'PATTERN' : 'TAINT';
      assert.equal(metadata.detectionMethod, strategy);
      assert.deepEqual(metadata.cweIds, [cwe]);
    }
  }
  assert.equal(getImplementedRuleMetadata('UNKNOWN'), null);
});

test('resolves only approved local severities and gives valid registry severity precedence', () => {
  const redirect = getImplementedRuleMetadata('OPEN_REDIRECT');
  const { severity: ignoredRedirectSeverity, ...entry } = redirect;
  assert.equal(getRegisteredRuleMetadata(entry.type, [entry]).severity, 'MEDIUM');
  assert.equal(getRegisteredRuleMetadata(entry.type, [{ ...entry, severity: 'HIGH' }]).severity, 'HIGH');
  assert.throws(() => getRegisteredRuleMetadata(entry.type, [{ ...entry, severity: null }]), /Invalid shared rule registry/);
  const { severity: ignoredPathSeverity, ...pathTraversal } = getRegisteredRuleMetadata('PATH_TRAVERSAL');
  assert.equal(getRegisteredRuleMetadata(pathTraversal.type, [pathTraversal]).severity, 'HIGH');
  assert.equal(getRegisteredRuleMetadata(pathTraversal.type, [{ ...pathTraversal, severity: 'LOW' }]).severity, 'LOW');
  const { severity: ignoredSsrfSeverity, ...ssrf } = getRegisteredRuleMetadata('SSRF');
  assert.equal(getRegisteredRuleMetadata(ssrf.type, [ssrf]).severity, 'HIGH');
  assert.equal(getRegisteredRuleMetadata(ssrf.type, [{ ...ssrf, severity: 'MEDIUM' }]).severity, 'MEDIUM');
  assert.throws(() => getRegisteredRuleMetadata(ssrf.type, [{ ...ssrf, severity: 'INVALID' }]), /Invalid shared rule registry/);
  const { severity: ignoredXssSeverity, ...xss } = getRegisteredRuleMetadata('XSS');
  assert.equal(getRegisteredRuleMetadata(xss.type, [xss]).severity, 'MEDIUM');
  assert.equal(getRegisteredRuleMetadata(xss.type, [{ ...xss, severity: 'HIGH' }]).severity, 'HIGH');
  assert.throws(() => getRegisteredRuleMetadata(xss.type, [{ ...xss, severity: null }]), /Invalid shared rule registry/);
  const { severity: ignoredNosqlSeverity, ...nosql } = getRegisteredRuleMetadata('NOSQL_INJECTION');
  assert.equal(getRegisteredRuleMetadata(nosql.type, [nosql]).severity, 'HIGH');
  assert.equal(getRegisteredRuleMetadata(nosql.type, [{ ...nosql, severity: 'MEDIUM' }]).severity, 'MEDIUM');
  assert.throws(() => getRegisteredRuleMetadata(nosql.type, [{ ...nosql, severity: null }]), /Invalid shared rule registry/);
  const { severity: ignored, ...withoutSeverity } = getRegisteredRuleMetadata('SQL_INJECTION');
  assert.equal(Object.hasOwn(getRegisteredRuleMetadata(withoutSeverity.type, [withoutSeverity]), 'severity'), false);
});
