const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { readContractJson } = require('../contracts/sharedContract');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getRegisteredRuleMetadata, IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

const fixtures = {
  'upload-vulnerable': [[7, 'POST /documents', 5], [8, 'POST /archive', 5], [12, 'POST /batch', 12]],
  'upload-safe': []
};

for (const [name, expected] of Object.entries(fixtures)) {
  test(`matches the reviewed upload configuration CLI manifest for ${name}`, () => {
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
    assert.ok(!first.stdout.includes('fixture-only-upload-storage'));
    assert.ok(!first.stdout.includes('fixed fixture bytes'));
    const output = JSON.parse(first.stdout);
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
    assert.deepEqual(output.coverage, { status: 'COMPLETE', enabledRuleIds: IMPLEMENTED_RULE_IDS });
    const authoritative = readContractJson('rule-registry.json').map(({ type }) => type);
    assert.equal(authoritative.length, 20);
    assert.deepEqual([...output.coverage.enabledRuleIds].sort(), [...authoritative].sort());
    assert.deepEqual(output.diagnostics, []);
    assert.equal(output.summary.findingsFound, expected.length);
    assert.deepEqual(output.findings.map(({ line, route }) => [line, route]), expected.map(([line, route]) => [line, route]));
    assert.equal(new Set(output.findings.map(({ id }) => id)).size, expected.length);
    for (const [index, finding] of output.findings.entries()) {
      assert.deepEqual([finding.type, finding.cweIds, finding.detectionMethod, finding.severity], [
        'UNRESTRICTED_FILE_UPLOAD', ['CWE-434'], 'ADVANCED', getRegisteredRuleMetadata(finding.type).severity
      ]);
      assert.deepEqual([finding.flow, finding.source, finding.sink], [null, null, null]);
      assert.deepEqual(finding.routeIds, [output.routes.find(({ method, path: routePath }) =>
        `${method} ${routePath}` === finding.route).id]);
      assert.ok(finding.evidence.includes(`configuration at line ${expected[index][2]}`));
      assert.ok(finding.evidence.includes(index < 2 ? 'default acceptance' : 'unconditional accept callback'));
    }
  });
}
