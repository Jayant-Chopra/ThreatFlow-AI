const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { scanProject } = require('../scanner');
const { parseDiscoveredFiles } = require('../parser');
const { buildProgramModel } = require('../model/programModel');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { readContractJson } = require('../contracts/sharedContract');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');
const { getRegisteredRuleMetadata } = require('../rules/ruleMetadata');
const expectations = require('./fixtures/phase5-expectations.json');

const ruleIds = [
  'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL',
  'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY',
  'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE',
  'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'
];
const scanner = path.join(__dirname, '../scanner.js');
const registry = new Map(readContractJson('rule-registry.json').map((entry) => [entry.type, entry]));

function severityCounts(values) {
  return values.reduce((counts, severity) => ({ ...counts, [severity]: (counts[severity] ?? 0) + 1 }), {});
}

for (const [name, expected] of Object.entries(expectations)) {
  test(`production CLI satisfies the reviewed Phase 5 manifest for ${name}`, () => {
    const fixture = path.join(__dirname, 'fixtures', name);
    const run = () => spawnSync(process.execPath, [scanner, fixture, '--verbose'], { encoding: 'utf8' });
    const first = run();
    const second = run();
    assert.equal(first.status, 0);
    assert.equal(second.status, 0);
    assert.equal(/fixture-only-(?:redaction|mixed-secret|partial-secret|cross-secret)/.test(first.stdout + first.stderr), false);
    assert.equal(first.stdout === second.stdout && first.stderr === second.stderr, true);
    const output = JSON.parse(first.stdout);
    assert.equal(output.schemaVersion, '2.0');
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
    assert.deepEqual(output.coverage, { status: expected.coverage, enabledRuleIds: ruleIds });
    assert.equal(output.summary.findingsFound, expected.count);
    assert.equal(output.findings.length, expected.count);
    assert.equal(new Set(output.findings.map(({ id }) => id)).size, expected.count);

    const sources = new Map(output.sources.map((item) => [item.id, item]));
    const sinks = new Map(output.sinks.map((item) => [item.id, item]));
    const variables = new Map(output.variables.map((item) => [item.id, item]));
    const edges = new Set(output.relationships.filter(({ type }) => FLOW_RELATIONSHIP_TYPES.has(type))
      .map(({ from, to }) => JSON.stringify([from, to])));
    const observed = output.findings.map(({ type, file, line, severity, route, flow, source, sink, detectionMethod, cweIds }) => {
      const shared = registry.get(type);
      assert.deepEqual([detectionMethod, cweIds], [shared.detectionMethod, shared.cweIds]);
      let witness = null;
      if (flow) {
        const nodeIds = flow.nodeIds;
        const endpoint = sinks.get(flow.sinkId);
        assert.deepEqual([endpoint.file, endpoint.line, endpoint.name], [file, line, sink]);
        assert.equal(sources.get(flow.sourceId).expression, source);
        assert.ok(nodeIds.slice(1).every((to, index) => edges.has(JSON.stringify([nodeIds[index], to]))));
        witness = nodeIds.slice(1, -1).map((id) => variables.get(id).file).find((origin) => origin !== file)
          ?? (nodeIds.length === 2 ? 'direct' : file);
      } else {
        assert.deepEqual([flow, source, sink, route], [null, null, null, null]);
      }
      return [type, file, line, severity, route, witness];
    });
    const expectedRows = expected.findings.map(([type, file, line, severity, route, witness]) => [
      type, file, line, sharedSeverity(type, severity), route, witness
    ]);
    assert.deepEqual(observed.sort(), expectedRows.sort());
    assert.deepEqual(severityCounts(observed.map((row) => row[3])), severityCounts(expectedRows.map((row) => row[3])));
    if (expected.unparsed) {
      assert.deepEqual(output.files.filter(({ status }) => status === 'FAILED').map(({ path }) => path), [expected.unparsed]);
      assert.deepEqual(output.diagnostics.map(({ file, code }) => [file, code]), [[expected.unparsed, 'PARSE_ERROR']]);
      assert.ok([...output.routes, ...output.functions, ...output.sources, ...output.sinks, ...output.variables]
        .every(({ file }) => file !== expected.unparsed));
      assert.ok(first.stderr.includes(expected.unparsed));
    } else {
      assert.deepEqual(output.diagnostics, []);
      assert.equal(first.stderr, '');
    }
    if (name === 'phase5-cross-strategy') {
      const parsed = parseDiscoveredFiles(scanProject(fixture));
      const candidates = collectFindingCandidates(buildProgramModel(parsed), null, parsed)
        .filter(({ type }) => type === 'OPEN_REDIRECT');
      assert.equal(candidates.length, 2);
      assert.equal(candidates[0].sourceId, candidates[1].sourceId);
      assert.equal(candidates[0].sinkId, candidates[1].sinkId);
      assert.notDeepEqual(candidates[0].nodeIds, candidates[1].nodeIds);
      assert.equal(output.findings.filter(({ type }) => type === 'OPEN_REDIRECT').length, 1);
      assert.deepEqual(output.findings.filter(({ line }) => line === 4).map(({ type }) => type).sort(),
        ['CODE_EXECUTION', 'HARDCODED_CREDENTIALS']);
    }
    if (name === 'phase5-redaction') {
      const generated = fs.readFileSync(path.join(__dirname, '../contracts/examples/phase5-redaction.json'), 'utf8');
      assert.equal(/fixture-only-redaction/.test(generated), false);
      const retained = JSON.parse(generated);
      assert.deepEqual(validateAnalyzerOutput(retained), { valid: true, errors: [] });
      assert.equal(retained.summary.findingsFound, expected.count);
    }
  });
}

function sharedSeverity(type, manual) {
  const entry = registry.get(type);
  const resolved = getRegisteredRuleMetadata(type);
  assert.equal(resolved.severity ?? manual, entry.severity ?? manual);
  if (entry.implementationStatus !== 'BASELINE') {
    assert.equal(getRegisteredRuleMetadata(type, [{ ...entry, severity: 'LOW' }]).severity, 'LOW');
    assert.throws(() => getRegisteredRuleMetadata(type, [{ ...entry, severity: false }]), /Invalid shared rule registry/);
  }
  return entry.severity ?? manual;
}
