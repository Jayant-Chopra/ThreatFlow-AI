const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getRegisteredRuleMetadata, IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

const vulnerable = [
  ['NOSQL_INJECTION', 20, 'request.body.filter', 'Record.findOneAndUpdate'],
  ['PROTOTYPE_POLLUTION', 22, 'request.body.field', 'computed property assignment'],
  ['MASS_ASSIGNMENT', 17, 'request.body', 'Record.create'],
  ['MASS_ASSIGNMENT', 18, 'request.body', 'Record.updateOne'],
  ['MASS_ASSIGNMENT', 20, 'request.body.changes', 'Record.findOneAndUpdate'],
  ['MASS_ASSIGNMENT', 23, 'request.body.field', 'Record.updateOne']
];

for (const [name, expected] of Object.entries({ 'mass-assignment-vulnerable': vulnerable, 'mass-assignment-safe': [] })) {
  test(`matches the reviewed Mass Assignment CLI manifest for ${name}`, () => {
    const scanner = path.join(__dirname, '../scanner.js');
    const fixture = path.join(__dirname, 'fixtures', name);
    const scan = () => spawnSync(process.execPath, [scanner, fixture], { encoding: 'utf8', timeout: 30000 });
    const first = scan();
    const second = scan();
    assert.ifError(first.error);
    assert.ifError(second.error);
    assert.equal(first.status, 0, first.stderr);
    assert.equal(first.stderr, '');
    assert.deepEqual([second.status, second.stdout, second.stderr], [0, first.stdout, '']);
    const output = JSON.parse(first.stdout);
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
    assert.deepEqual(output.coverage, { status: 'COMPLETE', enabledRuleIds: IMPLEMENTED_RULE_IDS });
    assert.equal(output.coverage.enabledRuleIds.length, 20);
    assert.deepEqual(output.diagnostics, []);
    assert.equal(output.summary.findingsFound, expected.length);
    assert.deepEqual(output.findings.map(({ type, line, source, sink }) => [type, line, source, sink]), expected);
    assert.equal(new Set(output.findings.map(({ id }) => id)).size, expected.length);
    for (const finding of output.findings) {
      assert.equal(finding.route, 'POST /records');
      const { sourceId, sinkId, nodeIds } = finding.flow;
      assert.equal(nodeIds[0], sourceId);
      assert.equal(nodeIds.at(-1), sinkId);
      assert.ok(nodeIds.slice(1).every((to, index) => output.relationships.some((edge) =>
        edge.from === nodeIds[index] && edge.to === to && FLOW_RELATIONSHIP_TYPES.has(edge.type))));
      if (finding.type === 'MASS_ASSIGNMENT') {
        assert.deepEqual([finding.detectionMethod, finding.cweIds, finding.severity], [
          'ADVANCED', ['CWE-915'], getRegisteredRuleMetadata(finding.type).severity
        ]);
      }
    }
    if (expected.length) {
      const atSharedWrite = output.findings.filter(({ line }) => line === 20);
      assert.equal(atSharedWrite[0].flow.sinkId, atSharedWrite[1].flow.sinkId);
      assert.notEqual(atSharedWrite[0].flow.sourceId, atSharedWrite[1].flow.sourceId);
    }
  });
}
