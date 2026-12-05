const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { assessPattern } = require('../model/regexEvaluation');
const { getRegisteredRuleMetadata, IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

function scan(directory) {
  const scanner = path.join(__dirname, '../scanner.js');
  const result = spawnSync(process.execPath, [scanner, directory], { encoding: 'utf8', timeout: 30000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  const output = JSON.parse(result.stdout);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.coverage.enabledRuleIds, IMPLEMENTED_RULE_IDS);
  assert.equal(output.coverage.enabledRuleIds.length, 20);
  return { output, raw: result.stdout };
}

test('classifies only the documented overlapping shapes without executing patterns', () => {
  assert.equal(assessPattern('^(x+)+$', ''), 'nested');
  assert.equal(assessPattern('^(x|xx)+$', 'u'), 'alternation');
  assert.equal(assessPattern('^(x|y)+$', ''), 'no-match');
  assert.equal(assessPattern('^(xy+)+$', ''), 'no-match');
  assert.equal(assessPattern('^[x]+$', ''), 'unsupported');
  assert.equal(assessPattern('^(x+)+$', 'i'), 'unsupported');
  assert.equal(assessPattern('^(x+$', ''), 'invalid');
  assert.equal(assessPattern('x'.repeat(513), ''), 'limit');
  assert.equal(assessPattern('('.repeat(17) + 'x' + ')'.repeat(17), ''), 'limit');
});

for (const [fixture, expected] of Object.entries({ 'regex-vulnerable': [[8, 'RegExp.test'], [9, 'RegExp.exec']], 'regex-safe': [] })) {
  test(`matches the reviewed ReDoS manifest for ${fixture}`, () => {
    const directory = path.join(__dirname, 'fixtures', fixture);
    const { output, raw } = scan(directory);
    assert.equal(scan(directory).raw, raw);
    assert.equal(output.coverage.status, 'COMPLETE');
    assert.deepEqual(output.diagnostics, []);
    assert.deepEqual(output.findings.map(({ line, sink }) => [line, sink]), expected);
    assert.equal(new Set(output.findings.map(({ id }) => id)).size, expected.length);
    for (const finding of output.findings) {
      assert.deepEqual([finding.type, finding.cweIds, finding.detectionMethod, finding.severity], [
        'REDOS', ['CWE-1333'], 'ADVANCED', getRegisteredRuleMetadata('REDOS').severity
      ]);
      assert.equal(finding.route, 'POST /check');
      assert.equal(finding.source, 'request.body.text');
      const { sourceId, sinkId, nodeIds } = finding.flow;
      assert.equal(nodeIds[0], sourceId);
      assert.equal(nodeIds.at(-1), sinkId);
      assert.ok(nodeIds.length > 2);
      assert.ok(nodeIds.slice(1).every((to, index) => output.relationships.some((edge) =>
        edge.from === nodeIds[index] && edge.to === to && FLOW_RELATIONSHIP_TYPES.has(edge.type))));
    }
    assert.ok(!raw.includes('^(x|xx)+$') && !raw.includes('^(y+)+$'));
  });
}

test('terminates and reports partial coverage on static malformed and over-budget regexes', (t) => {
  const directory = fs.mkdtempSync(path.join(__dirname, '.redos-bounds-'));
  t.after(() => {
    for (const file of fs.readdirSync(directory)) fs.unlinkSync(path.join(directory, file));
    fs.rmdirSync(directory);
  });
  for (const [file, pattern] of Object.entries({
    'size.js': 'x'.repeat(513), 'depth.js': '('.repeat(17) + 'x' + ')'.repeat(17), 'malformed.js': '^(x+$'
  })) {
    fs.writeFileSync(path.join(directory, file), `new RegExp(${JSON.stringify(pattern)}).test(input);`);
  }
  const { output } = scan(directory);
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.deepEqual(output.findings, []);
  assert.deepEqual(output.diagnostics.map(({ file, code }) => [file, code]).sort(), [
    ['depth.js', 'RULE_INCOMPLETE'], ['malformed.js', 'RULE_INCOMPLETE'], ['size.js', 'RULE_INCOMPLETE']
  ]);
});
