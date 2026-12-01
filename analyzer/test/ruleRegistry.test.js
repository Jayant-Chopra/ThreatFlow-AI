const assert = require('node:assert/strict');
const test = require('node:test');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { createRuleRegistry } = require('../rules/ruleRegistry');
const { getRegisteredRuleMetadata } = require('../rules/ruleMetadata');

function configurationRule(run = () => []) {
  return { id: 'DISABLED_TLS_VERIFICATION', detectionMethod: 'CONFIGURATION', run };
}

function patternRule(run = () => []) {
  return { id: 'HARDCODED_CREDENTIALS', detectionMethod: 'PATTERN', run };
}

test('registers and retrieves only explicitly supplied implementations', () => {
  const registry = createRuleRegistry([configurationRule()]);
  assert.deepEqual(registry.listRules().map(({ id }) => id), ['DISABLED_TLS_VERIFICATION']);
  const rule = registry.getRule('DISABLED_TLS_VERIFICATION');
  assert.equal(rule, registry.listRules()[0]);
  assert.deepEqual(rule.metadata, getRegisteredRuleMetadata(rule.id));
  assert.ok(getRegisteredRuleMetadata('HARDCODED_CREDENTIALS'));
  assert.equal(registry.getRule('HARDCODED_CREDENTIALS'), null);
  assert.equal(registry.getRule('SQL_INJECTION'), null);
  assert.ok(Object.isFrozen(registry.listRules()));
});

test('rejects duplicate registrations and malformed or unrecognized definitions', () => {
  assert.throws(() => createRuleRegistry([configurationRule(), configurationRule()]), /Duplicate rule ID/);
  assert.throws(() => createRuleRegistry([{ ...configurationRule(), run: undefined }]), /requires a run function/);
  assert.throws(() => createRuleRegistry([{ ...configurationRule(), id: 'UNREGISTERED_TYPE' }]), /Unknown shared rule ID/);
  assert.throws(() => createRuleRegistry([{ ...configurationRule(), detectionMethod: 'PATTERN' }]), /must match the registry/);
});

test('selects the enabled subset in registration order and rejects invalid selections before execution', () => {
  let calls = 0;
  const configuration = configurationRule(() => { calls += 1; return []; });
  const registry = createRuleRegistry([configuration, patternRule()]);
  const context = { programModel: buildProgramModel([]) };
  const configurationId = configuration.id;
  const patternId = 'HARDCODED_CREDENTIALS';
  assert.deepEqual(registry.selectRules([patternId, configurationId]).map(({ id }) => id), [configurationId, patternId]);
  assert.deepEqual(registry.selectRules([patternId]).map(({ id }) => id), [patternId]);
  assert.deepEqual(registry.execute(context, []), []);
  assert.throws(() => registry.execute(context, [configurationId, 'REDOS']), /unregistered rule: REDOS/);
  assert.throws(() => registry.execute(context, [configurationId, configurationId]), /Duplicate enabled rule ID/);
  assert.throws(() => registry.execute(context, configurationId), /must be an array/);
  assert.throws(() => registry.execute(context, [null]), /nonempty strings/);
  assert.equal(calls, 0);
});

test('collects normalized candidates deterministically and passes them to the Finding Builder', () => {
  const programModel = buildProgramModel([parseSource('settings.js', 'const a = {};\nconst b = {};')]);
  const candidate = {
    file: 'settings.js', line: 1, title: 'Synthetic finding', severity: 'LOW', confidence: 'LOW',
    evidence: 'First synthetic candidate.'
  };
  const registry = createRuleRegistry([
    configurationRule((context) => {
      assert.notEqual(context.programModel, programModel);
      assert.deepEqual(context.programModel.files, programModel.files);
      return [candidate, { ...candidate, line: 2, evidence: 'Second synthetic candidate.' }];
    }),
    patternRule(() => [{ ...candidate, evidence: 'Third synthetic candidate.' }])
  ]);
  const context = { programModel };
  const output = registry.execute(context);
  assert.deepEqual(registry.execute(context, ['HARDCODED_CREDENTIALS', 'DISABLED_TLS_VERIFICATION']), output);
  assert.deepEqual(output.map(({ type, detectionMethod, evidence }) => [type, detectionMethod, evidence]), [
    ['DISABLED_TLS_VERIFICATION', 'CONFIGURATION', 'First synthetic candidate.'],
    ['DISABLED_TLS_VERIFICATION', 'CONFIGURATION', 'Second synthetic candidate.'],
    ['HARDCODED_CREDENTIALS', 'PATTERN', 'Third synthetic candidate.']
  ]);
  assert.deepEqual(registry.execute(context, ['HARDCODED_CREDENTIALS']), output.slice(2));
  assert.ok(output.every((item) => !Object.hasOwn(item, 'id')));
  const findings = buildInternalFindings(programModel, output);
  assert.deepEqual(findings.map(({ id }) => id), ['finding_001', 'finding_002', 'finding_003']);
  assert.ok(findings.every(({ flow }) => flow === null));
});

test('propagates rule interface errors during execution', () => {
  const programModel = buildProgramModel([]);
  const rule = { ...configurationRule(() => null), requires: ['parsedFiles'] };
  const registry = createRuleRegistry([rule]);
  assert.throws(() => registry.execute({ programModel }), /requires valid parsedFiles/);
  assert.throws(() => registry.execute({ programModel, parsedFiles: [] }), /must return an array/);
});
