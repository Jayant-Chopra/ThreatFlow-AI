const assert = require('node:assert/strict');
const test = require('node:test');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { createRuleRegistry } = require('../rules/ruleRegistry');
const { RuleIncompleteError } = require('../rules/ruleErrors');

function definition(id, detectionMethod, run, requires) {
  return { id, detectionMethod, run, requires };
}

const candidate = {
  file: 'app.js', line: 1, title: 'Synthetic candidate', severity: 'LOW',
  confidence: 'LOW', evidence: 'Synthetic test evidence.'
};

function execute(definitions, parsedFiles = [parseSource('app.js', 'const fixture = {};')]) {
  const registry = createRuleRegistry(definitions);
  const programModel = buildProgramModel(parsedFiles);
  programModel.findings = registry.execute({ programModel, parsedFiles }, undefined, {
    diagnostics: programModel.diagnostics,
    buildBatch: (candidates, startIndex) => buildInternalFindings(programModel, candidates, startIndex)
  });
  return programModel.toOutput(registry.listRules().map(({ id }) => id));
}

test('continues after a file-scoped rule exception and reports partial coverage without exception details', () => {
  const rules = [
    definition('HARDCODED_CREDENTIALS', 'PATTERN', () => []),
    definition('DISABLED_TLS_VERIFICATION', 'CONFIGURATION', () => {
      const error = new RuleIncompleteError('app.js');
      error.message = 'Synthetic private content C:\\local\\private';
      throw error;
    }),
    definition('REDOS', 'ADVANCED', () => [candidate])
  ];
  const result = execute(rules);
  assert.deepEqual(result, execute(rules));
  assert.equal(result.coverage.status, 'PARTIAL');
  assert.equal(result.summary.filesAnalyzed, 1);
  assert.deepEqual(result.findings.map(({ id, type }) => [id, type]), [['finding_001', 'REDOS']]);
  assert.deepEqual(result.diagnostics, [{
    file: 'app.js', code: 'RULE_INCOMPLETE', message: 'Rule DISABLED_TLS_VERIFICATION could not complete analysis.'
  }]);
  assert.doesNotMatch(JSON.stringify(result), /Synthetic private content/);
});

test('discards a malformed rule batch and retains another rule with deterministic deduplication', () => {
  const rules = [
    definition('HARDCODED_CREDENTIALS', 'PATTERN', () => [candidate, { ...candidate, routeIds: ['missing'] }]),
    definition('DISABLED_TLS_VERIFICATION', 'CONFIGURATION', () => [
      { ...candidate, column: 1 }, { ...candidate, column: 1 }, { ...candidate, column: 9 }
    ])
  ];
  const result = execute(rules);
  assert.deepEqual(result, execute(rules));
  assert.equal(result.coverage.status, 'PARTIAL');
  assert.deepEqual(result.findings.map(({ id, type, file, line }) => [id, type, file, line]), [
    ['finding_001', 'DISABLED_TLS_VERIFICATION', 'app.js', 1],
    ['finding_002', 'DISABLED_TLS_VERIFICATION', 'app.js', 1]
  ]);
  assert.deepEqual(result.diagnostics, [{
    file: 'app.js', code: 'INVALID_RULE_CANDIDATE', message: 'Rule HARDCODED_CREDENTIALS produced an invalid finding candidate.'
  }]);
});

test('reports malformed candidate shape with an established file and preserves existing parse diagnostics', () => {
  const rules = [definition('HARDCODED_CREDENTIALS', 'PATTERN', () => [{ ...candidate, evidence: '' }])];
  const result = execute(rules, [
    parseSource('app.js', 'const fixture = {};'), parseSource('broken.js', 'const = ;')
  ]);
  assert.equal(result.coverage.status, 'PARTIAL');
  assert.deepEqual(result.diagnostics.map(({ code }) => code), ['PARSE_ERROR', 'INVALID_RULE_CANDIDATE']);
  assert.deepEqual(result.findings, []);
});

test('reports a sparse route ID list as a malformed batch before serialization', () => {
  const output = execute([
    definition('HARDCODED_CREDENTIALS', 'PATTERN', () => [{ ...candidate, routeIds: new Array(1) }]),
    definition('REDOS', 'ADVANCED', () => [candidate])
  ]);
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.deepEqual(output.diagnostics.map(({ code }) => code), ['INVALID_RULE_CANDIDATE']);
  assert.deepEqual(output.findings.map(({ id, type }) => [id, type]), [['finding_001', 'REDOS']]);
});

test('fails closed for unscoped errors, missing rule inputs and invalid diagnostic references', () => {
  for (const rule of [
    definition('REDOS', 'ADVANCED', () => { throw new Error('synthetic private message'); }),
    definition('REDOS', 'ADVANCED', () => { throw new RuleIncompleteError('missing.js'); }),
    definition('SQL_INJECTION', 'TAINT', () => [], ['taintResult'])
  ]) {
    assert.throws(() => execute([rule]), { message: `Rule ${rule.id} could not complete analysis.` });
  }
  assert.throws(() => execute([
    definition('REDOS', 'ADVANCED', () => [{ ...candidate, file: 'missing.js' }])
  ]), { message: 'Rule REDOS produced an invalid finding candidate.' });
});

test('keeps critical context or builder failures fatal', () => {
  const registry = createRuleRegistry([definition('REDOS', 'ADVANCED', () => [])]);
  const diagnostics = [];
  const critical = new Error('Synthetic internal failure');
  const recovery = { diagnostics, buildBatch() { throw critical; } };
  assert.throws(() => registry.execute({}, undefined, recovery), /requires a Program Model/);
  assert.throws(() => registry.execute({ programModel: buildProgramModel([]) }, undefined, recovery),
    (error) => error === critical);
  assert.deepEqual(diagnostics, []);
});
