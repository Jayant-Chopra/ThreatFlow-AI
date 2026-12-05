const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const sharedContract = require('../contracts/sharedContract');

test('the production scan honors authoritative severities for baseline and Phase 5 findings', (t) => {
  const read = sharedContract.readContractJson;
  const severity = { SQL_INJECTION: 'MEDIUM', COMMAND_INJECTION: 'LOW', CODE_EXECUTION: 'CRITICAL',
    HARDCODED_CREDENTIALS: 'LOW' };
  t.mock.method(sharedContract, 'readContractJson', (file) => {
    const result = read(file);
    return file === 'rule-registry.json' ? result.map((entry) => Object.hasOwn(severity, entry.type)
      ? { ...entry, severity: severity[entry.type] } : entry) : result;
  });
  const { analyzeProject } = require('../analyzer');
  const output = analyzeProject(path.join(__dirname, 'fixtures/phase5-mixed-vulnerable'));
  for (const [rule, expected] of Object.entries(severity)) {
    assert.equal(output.findings.find(({ type }) => type === rule).severity, expected);
  }
  assert.equal(output.findings.find(({ type }) => type === 'OPEN_REDIRECT').severity, 'MEDIUM');
});
