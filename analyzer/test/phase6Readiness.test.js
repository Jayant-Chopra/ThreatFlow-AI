const assert = require('node:assert/strict');
const test = require('node:test');
const { readContractJson } = require('../contracts/sharedContract');
const { getImplementedRuleMetadata, getRegisteredRuleMetadata } = require('../rules/ruleMetadata');

const planned = [
  ['PROTOTYPE_POLLUTION', 'CWE-1321', 'HIGH'],
  ['REDOS', 'CWE-1333', 'MEDIUM'],
  ['MASS_ASSIGNMENT', 'CWE-915', 'HIGH'],
  ['UNSAFE_DESERIALIZATION', 'CWE-502', 'HIGH'],
  ['UNRESTRICTED_FILE_UPLOAD', 'CWE-434', 'HIGH']
];

test('resolves each approved fallback for the five implemented advanced rules', () => {
  const entries = readContractJson('rule-registry.json');
  const schema = readContractJson('schemas/analyzer.schema.json');
  const severities = schema.properties.findings.items.properties.severity.enum;
  for (const [type, cwe, fallback] of planned) {
    const entry = entries.find((record) => record.type === type);
    assert.deepEqual([entry.cweIds, entry.detectionMethod], [[cwe], 'ADVANCED'], type);
    const { severity: shared, ...withoutSeverity } = entry;
    assert.ok(severities.includes(fallback), type);
    assert.equal(getRegisteredRuleMetadata(type).severity, shared ?? fallback, type);
    assert.equal(getRegisteredRuleMetadata(type, [withoutSeverity]).severity, fallback, type);
    assert.equal(getRegisteredRuleMetadata(type, [{ ...entry, severity: 'LOW' }]).severity, 'LOW', type);
    assert.throws(() => getRegisteredRuleMetadata(type, [{ ...entry, severity: null }]),
      /Invalid shared rule registry entry/);
    assert.deepEqual(getImplementedRuleMetadata(type), getRegisteredRuleMetadata(type), type);
  }
});
