const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');
const { getRegisteredRuleMetadata, IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

const fixtures = {
  'prototype-vulnerable': [[5, 'computed property assignment'], [11, 'Object.assign']],
  'prototype-safe': []
};

for (const [name, expected] of Object.entries(fixtures)) {
  test(`matches the reviewed Prototype Pollution manifest through the CLI for ${name}`, () => {
    const scanner = path.join(__dirname, '../scanner.js');
    const fixture = path.join(__dirname, 'fixtures', name);
    const scan = () => spawnSync(process.execPath, [scanner, fixture], { encoding: 'utf8' });
    const first = scan();
    const second = scan();
    assert.equal(first.status, 0, first.stderr);
    assert.equal(first.stderr, '');
    assert.deepEqual([second.status, second.stdout, second.stderr], [0, first.stdout, '']);
    const output = JSON.parse(first.stdout);
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
    assert.deepEqual(output.coverage, { status: 'COMPLETE', enabledRuleIds: IMPLEMENTED_RULE_IDS });
    assert.equal(output.coverage.enabledRuleIds.length, 20);
    assert.equal(output.summary.findingsFound, expected.length);
    assert.deepEqual(output.findings.map(({ line, sink }) => [line, sink]), expected);
    assert.equal(new Set(output.findings.map(({ id }) => id)).size, expected.length);
    assert.equal(new Set(output.findings.map(({ flow }) => flow.sinkId)).size, expected.length);
    for (const finding of output.findings) {
      assert.deepEqual([finding.type, finding.cweIds, finding.detectionMethod, finding.severity], [
        'PROTOTYPE_POLLUTION', ['CWE-1321'], 'ADVANCED', getRegisteredRuleMetadata('PROTOTYPE_POLLUTION').severity
      ]);
      assert.equal(finding.file, 'app.js');
      assert.equal(finding.source, 'request.body.field');
      assert.equal(finding.route, 'POST /fixture');
      const { sourceId, sinkId, nodeIds } = finding.flow;
      assert.equal(nodeIds[0], sourceId);
      assert.equal(nodeIds.at(-1), sinkId);
      assert.ok(output.functions.some(({ id }) => id === output.sinks.find((sink) => sink.id === sinkId).functionId));
      assert.ok(nodeIds.slice(1).every((to, index) => output.relationships.some((relation) =>
        relation.from === nodeIds[index] && relation.to === to &&
        FLOW_RELATIONSHIP_TYPES.has(relation.type))));
    }
  });
}
