const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getRegisteredRuleMetadata, IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

const expectedVulnerable = [
  ['CODE_EXECUTION', 17, 'request.body.script', 'Function'],
  ['UNSAFE_DESERIALIZATION', 9, 'request.body.document', 'parseDocument'],
  ['UNSAFE_DESERIALIZATION', 16, 'request.body.otherDocument', 'yaml.load']
];

for (const [name, expected] of Object.entries({
  'deserialization-vulnerable': expectedVulnerable,
  'deserialization-safe': []
})) {
  test(`matches the reviewed Unsafe Deserialization CLI manifest for ${name}`, () => {
    const scanner = path.join(__dirname, '../scanner.js');
    const fixture = path.join(__dirname, 'fixtures', name);
    const scan = () => spawnSync(process.execPath, [scanner, fixture, '--verbose'], { encoding: 'utf8', timeout: 30000 });
    const first = scan();
    const second = scan();
    assert.ifError(first.error);
    assert.ifError(second.error);
    assert.equal(first.status, 0, first.stderr);
    assert.equal(first.stderr, '');
    assert.deepEqual([second.status, second.stdout, second.stderr], [0, first.stdout, '']);
    assert.ok(!(first.stdout + first.stderr).includes('INERT_SERIALIZED_FIXTURE_TOKEN'));
    const output = JSON.parse(first.stdout);
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
    assert.deepEqual(output.coverage, { status: 'COMPLETE', enabledRuleIds: IMPLEMENTED_RULE_IDS });
    assert.equal(output.coverage.enabledRuleIds.length, 20);
    assert.deepEqual(output.diagnostics, []);
    assert.equal(output.summary.findingsFound, expected.length);
    assert.deepEqual(output.findings.map(({ type, line, source, sink }) => [type, line, source, sink]), expected);
    assert.equal(new Set(output.findings.map(({ id }) => id)).size, expected.length);
    assert.deepEqual(output.sinks.filter(({ type }) => type === 'DESERIALIZATION').map(({ line }) => line),
      expected.length ? [9, 16] : [12]);
    for (const finding of output.findings) {
      const { sourceId, sinkId, nodeIds } = finding.flow;
      assert.equal(finding.route, 'POST /documents');
      assert.equal(nodeIds[0], sourceId);
      assert.equal(nodeIds.at(-1), sinkId);
      assert.ok(nodeIds.slice(1).every((to, index) => output.relationships.some((edge) =>
        edge.from === nodeIds[index] && edge.to === to && FLOW_RELATIONSHIP_TYPES.has(edge.type))));
      if (finding.type === 'UNSAFE_DESERIALIZATION') {
        assert.deepEqual([finding.cweIds, finding.detectionMethod, finding.severity], [
          ['CWE-502'], 'ADVANCED', getRegisteredRuleMetadata(finding.type).severity
        ]);
      }
      if (finding.sink === 'parseDocument') assert.ok(nodeIds.length > 2);
    }
  });
}
