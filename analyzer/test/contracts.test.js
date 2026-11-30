const assert = require('node:assert/strict');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { readContractJson, LEGACY_OUTPUT_SCHEMA_VERSION } = require('../contracts/sharedContract');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { IMPLEMENTED_RULE_IDS, getImplementedRuleMetadata } = require('../rules/ruleMetadata');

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
  assert.deepEqual(output.findings.map(({ type }) => type), IMPLEMENTED_RULE_IDS);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  const result = validateAnalyzerOutput({ ...output, schemaVersion: LEGACY_OUTPUT_SCHEMA_VERSION });
  assert.equal(result.valid, false);
  assert.ok(result.errors.some(({ instancePath, keyword }) =>
    instancePath === '/schemaVersion' && keyword === 'const'));
});

test('exposes shared metadata only for the three implemented baseline rules', () => {
  const expected = [
    ['SQL_INJECTION', 'CWE-89'],
    ['COMMAND_INJECTION', 'CWE-78'],
    ['CODE_EXECUTION', 'CWE-95']
  ];
  assert.deepEqual(IMPLEMENTED_RULE_IDS, expected.map(([type]) => type));
  for (const [type, cwe] of expected) {
    const metadata = getImplementedRuleMetadata(type);
    assert.equal(metadata.type, type);
    assert.equal(metadata.detectionMethod, 'TAINT');
    assert.deepEqual(metadata.cweIds, [cwe]);
  }
  assert.equal(getImplementedRuleMetadata('DISABLED_TLS_VERIFICATION'), null);
  assert.equal(getImplementedRuleMetadata('UNKNOWN'), null);
});
