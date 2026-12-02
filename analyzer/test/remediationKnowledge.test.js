const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject, analyzeProjectWithVulnerabilityContext } = require('../analyzer');
const { readContractJson } = require('../contracts/sharedContract');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');
const { getRemediationKnowledge, remediationRuleIds } = require('../rules/remediationKnowledge');

const fixture = (name) => path.join(__dirname, 'fixtures', name);
const sql = (result) => result.vulnerabilityContext.findings.find(({ facts }) => facts.finding.type === 'SQL_INJECTION');

test('requires an exact rule ID and has one complete entry per authoritative enabled rule', () => {
  const registry = readContractJson('rule-registry.json');
  assert.equal(remediationRuleIds.length, 20);
  assert.deepEqual([...remediationRuleIds].sort(), registry.map(({ type }) => type).sort());
  assert.deepEqual([...remediationRuleIds].sort(), [...IMPLEMENTED_RULE_IDS].sort());
  for (const id of [undefined, 'UNKNOWN', 'constructor']) {
    assert.throws(() => getRemediationKnowledge(id), /Unknown analyzer remediation rule/);
  }
  for (const id of remediationRuleIds) {
    const knowledge = getRemediationKnowledge(id);
    assert.deepEqual(Object.keys(knowledge), ['risk', 'principles', 'considerations', 'incorrectFixes', 'verification', 'variant']);
    assert.equal(knowledge.variant, null);
    assert.ok(Object.values(knowledge).slice(0, 5).every((value) => typeof value === 'string' && value.trim()));
    assert.deepEqual(knowledge, getRemediationKnowledge(id));
  }
});

test('selects SQL driver guidance from real scan provenance and uses generic fallback for a legacy call', (t) => {
  const verified = sql(analyzeProjectWithVulnerabilityContext(fixture('phase6-mixed-vulnerable')));
  assert.equal(verified.remediationKnowledge.variant.driver, 'mysql2');
  assert.match(verified.remediationKnowledge.variant.guidance, /separate values array/);

  const legacy = sql(analyzeProjectWithVulnerabilityContext(fixture('pipeline-vulnerable')));
  assert.equal(legacy.remediationKnowledge.variant, null);
  assert.match(legacy.remediationKnowledge.principles, /driver’s parameter API/);

  const root = fs.mkdtempSync(path.join(__dirname, '.remediation-'));
  const file = path.join(root, 'app.js');
  t.after(() => { fs.unlinkSync(file); fs.rmdirSync(root); });
  fs.writeFileSync(file, "const { Pool } = require('pg'); const pool = new Pool(); pool.query(req.query.sql);");
  const postgres = sql(analyzeProjectWithVulnerabilityContext(root));
  assert.equal(postgres.remediationKnowledge.variant.driver, 'pg');
  assert.match(postgres.remediationKnowledge.variant.guidance, /\$1/);
});

test('adds secret-safe guidance without changing authoritative finding or scan fields', () => {
  const root = fixture('phase6-mixed-vulnerable');
  const scan = analyzeProjectWithVulnerabilityContext(root);
  assert.deepEqual(scan, analyzeProjectWithVulnerabilityContext(root));
  assert.deepEqual(scan.output, analyzeProject(root));
  assert.deepEqual(validateAnalyzerOutput(scan.output), { valid: true, errors: [] });
  assert.deepEqual(scan.vulnerabilityContext.findings.map(({ facts }) => facts.finding), scan.output.findings);
  const all = scan.vulnerabilityContext.findings.map(({ remediationKnowledge }) => remediationKnowledge);
  assert.equal(all.length, 20);
  assert.equal(all.filter(({ variant }) => variant !== null).length, 1);
  assert.doesNotMatch(JSON.stringify(all), /fixture-only-mixed-secret|suggestedCode|confidence|severity/);
  const credentials = scan.vulnerabilityContext.findings.find(({ facts }) => facts.finding.type === 'HARDCODED_CREDENTIALS');
  assert.match(credentials.remediationKnowledge.principles, /Rotate credentials if exposure is suspected/);
  assert.doesNotMatch(JSON.stringify(credentials), /fixture-only-mixed-secret/);
});
