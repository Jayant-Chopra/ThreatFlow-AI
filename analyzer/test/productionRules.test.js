const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const registryModule = require('../rules/ruleRegistry');
const taintModule = require('../taint/taintAnalyzer');
const parserModule = require('../parser');
const { getImplementedRuleMetadata, IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

test('production scan uses one registry execution and one shared taint analysis', (t) => {
  const createRegistry = registryModule.createRuleRegistry;
  const executions = [];
  let registryRuns = 0;
  const factory = t.mock.method(registryModule, 'createRuleRegistry', (definitions) => {
    const registry = createRegistry(definitions.map((definition) => ({
      ...definition,
      run(context) {
        executions.push({ id: definition.id, context });
        return definition.run(context);
      }
    })));
    for (const rule of registry.listRules()) {
      assert.deepEqual(rule.metadata, getImplementedRuleMetadata(rule.id));
    }
    return {
      ...registry,
      execute(...args) {
        registryRuns += 1;
        return registry.execute(...args);
      }
    };
  });
  const taint = t.mock.method(taintModule, 'analyzeTaint');
  const parse = t.mock.method(parserModule, 'parseDiscoveredFiles');
  const { analyzeProject } = require('../analyzer');
  const output = analyzeProject(path.join(__dirname, 'fixtures', 'phase6-mixed-vulnerable'));

  assert.equal(factory.mock.callCount(), 1);
  assert.equal(registryRuns, 1);
  assert.equal(parse.mock.callCount(), 1);
  assert.equal(taint.mock.callCount(), 1);
  assert.deepEqual(executions.map(({ id }) => id), IMPLEMENTED_RULE_IDS);
  const [{ context }] = executions;
  assert.ok(executions.every((entry) => entry.context === context));
  assert.ok(Object.isFrozen(context));
  assert.deepEqual(output.coverage.enabledRuleIds, IMPLEMENTED_RULE_IDS);
  assert.deepEqual(output.findings.map(({ type }) => type), IMPLEMENTED_RULE_IDS);
  assert.equal(output.findings.filter(({ flow }) => flow?.nodeIds.length >= 2).length, 12);
  assert.equal(output.findings.filter(({ flow }) => flow === null).length, 8);
});
