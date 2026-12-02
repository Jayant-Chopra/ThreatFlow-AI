const assert = require('node:assert/strict');
const test = require('node:test');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { defineRules } = require('../rules/ruleDefinition');
const { getImplementedRuleMetadata, getRegisteredRuleMetadata } = require('../rules/ruleMetadata');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function definition(overrides = {}) {
  return { id: 'SQL_INJECTION', detectionMethod: 'TAINT', requires: ['taintResult'], run: () => [], ...overrides };
}

test('defines all four registry strategies with the authoritative metadata', () => {
  const rules = defineRules([
    definition(),
    definition({ id: 'INSECURE_RANDOMNESS', detectionMethod: 'PATTERN', requires: ['parsedFiles'] }),
    definition({ id: 'DISABLED_TLS_VERIFICATION', detectionMethod: 'CONFIGURATION', requires: [] }),
    definition({ id: 'UNRESTRICTED_FILE_UPLOAD', detectionMethod: 'ADVANCED', requires: ['parsedFiles', 'taintResult'] })
  ]);
  assert.deepEqual(rules.map(({ detectionMethod }) => detectionMethod), ['TAINT', 'PATTERN', 'CONFIGURATION', 'ADVANCED']);
  for (const rule of rules) {
    assert.deepEqual(rule.metadata, getRegisteredRuleMetadata(rule.id));
    assert.ok(Object.isFrozen(rule.requires));
    assert.ok(Object.isFrozen(rule.metadata.cweIds));
  }
  assert.ok(getImplementedRuleMetadata(rules[0].id));
  assert.ok(getImplementedRuleMetadata(rules[1].id));
  assert.ok(getImplementedRuleMetadata(rules[2].id));
  assert.deepEqual(getImplementedRuleMetadata(rules[3].id), getRegisteredRuleMetadata(rules[3].id));
});

test('rejects malformed definitions and duplicate rule IDs', () => {
  for (const [value, expected] of [
    [null, /must be an array/],
    [[null], /must be an object/],
    [[definition({ id: '' })], /nonempty id/],
    [[definition({ id: 'UNKNOWN' })], /Unknown shared rule ID/],
    [[definition({ detectionMethod: 'PATTERN' })], /must match the registry/],
    [[definition({ run: null })], /requires a run function/],
    [[definition({ requires: 'taintResult' })], /must be an array/],
    [[definition({ requires: ['unknown'] })], /supported analysis inputs/],
    [[definition({ requires: ['taintResult', 'taintResult'] })], /unique/],
    [[definition({ requires: [] })], /must declare taintResult/],
    [[definition(), definition()], /Duplicate rule ID/]
  ]) {
    assert.throws(() => defineRules(value), expected);
  }
});

test('checks declared inputs before invoking a rule', () => {
  let calls = 0;
  const [rule] = defineRules([definition({
    requires: ['parsedFiles', 'taintResult'],
    run: () => { calls += 1; return []; }
  })]);
  const programModel = buildProgramModel([]);
  assert.throws(() => rule.run(), /requires a Program Model/);
  assert.throws(() => rule.run({ programModel }), /requires valid parsedFiles/);
  assert.throws(() => rule.run({ programModel, parsedFiles: [], taintResult: {} }), /requires valid taintResult/);
  assert.equal(calls, 0);
  assert.deepEqual(rule.run({ programModel, parsedFiles: [], taintResult: analyzeTaint(programModel) }), []);
  assert.equal(calls, 1);
});

test('rejects malformed candidates and conflicting candidate identity', () => {
  const programModel = buildProgramModel([]);
  const context = { programModel, taintResult: analyzeTaint(programModel) };
  for (const [result, expected] of [
    [{ evidence: 'Example.' }, /must return an array/],
    [[null], /candidate objects/],
    [[{ evidence: ' ' }], /nonempty evidence/],
    [[{ type: 'CODE_EXECUTION', evidence: 'Example.' }], /different rule or strategy/],
    [[{ detectionMethod: 'PATTERN', evidence: 'Example.' }], /different rule or strategy/]
  ]) {
    const [rule] = defineRules([definition({ run: () => result })]);
    assert.throws(() => rule.run(context), expected);
  }
});

test('normalizes a synthetic standalone candidate for the existing Finding Builder', () => {
  const parsedFiles = [parseSource('config.js', 'const options = {};')];
  const programModel = buildProgramModel(parsedFiles);
  const candidate = {
    file: 'config.js',
    line: 1,
    title: 'Synthetic configuration finding',
    severity: 'MEDIUM',
    confidence: 'LOW',
    evidence: 'Synthetic evidence for the rule interface test.'
  };
  const [rule] = defineRules([{
    id: 'DISABLED_TLS_VERIFICATION',
    detectionMethod: 'CONFIGURATION',
    requires: ['parsedFiles'],
    run: () => [candidate]
  }]);
  const candidates = rule.run({ programModel, parsedFiles });
  assert.deepEqual(candidates, [{ ...candidate, type: rule.id, detectionMethod: rule.detectionMethod }]);
  assert.notEqual(candidates[0], candidate);
  const [finding] = buildInternalFindings(programModel, candidates);
  assert.equal(finding.flow, null);
  assert.deepEqual(finding.cweIds, rule.metadata.cweIds);
});
