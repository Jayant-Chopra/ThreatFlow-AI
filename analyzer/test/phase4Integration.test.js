const assert = require('node:assert/strict');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { scanProject } = require('../scanner');
const { parseDiscoveredFiles } = require('../parser');
const { buildProgramModel } = require('../model/programModel');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { readContractJson } = require('../contracts/sharedContract');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');
const expectations = require('./fixtures/phase4-expectations.json');

const ruleIds = [
  'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT',
  'PATH_TRAVERSAL', 'SSRF', 'XSS', 'NOSQL_INJECTION'
];
const root = path.resolve(__dirname, '..');
const scanner = path.join(root, 'scanner.js');

for (const [fixture, expected] of Object.entries(expectations)) {
  test(`CLI matches the manually reviewed manifest for ${fixture}`, () => {
    const scan = () => execFileSync(process.execPath, [scanner, path.join(__dirname, 'fixtures', fixture)],
      { cwd: root, encoding: 'utf8' });
    const json = scan();
    assert.equal(json, scan());
    const output = JSON.parse(json);
    assert.equal(output.schemaVersion, '2.0');
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
    assert.deepEqual(output.coverage, { status: expected.coverage, enabledRuleIds: [...ruleIds, 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'] });
    const registry = new Map(readContractJson('rule-registry.json').map((rule) => [rule.type, rule]));
    assert.ok(ruleIds.every((id) => registry.get(id)?.detectionMethod === 'TAINT'));
    assert.equal(output.summary.findingsFound, expected.count);
    assert.equal(output.findings.length, expected.count);
    const sources = new Map(output.sources.map((source) => [source.id, source]));
    const sinks = new Map(output.sinks.map((sink) => [sink.id, sink]));
    const variables = new Map(output.variables.map((variable) => [variable.id, variable]));
    const edges = new Set(output.relationships.filter(({ type }) => FLOW_RELATIONSHIP_TYPES.has(type))
      .map(({ from, to }) => JSON.stringify([from, to])));
    const observed = output.findings.map((finding) => {
      const { sourceId, sinkId, nodeIds } = finding.flow;
      const source = sources.get(sourceId);
      const sink = sinks.get(sinkId);
      assert.deepEqual(finding.cweIds, registry.get(finding.type).cweIds);
      assert.equal(nodeIds[0], sourceId);
      assert.equal(nodeIds.at(-1), sinkId);
      assert.ok(nodeIds.slice(1).every((to, index) => edges.has(JSON.stringify([nodeIds[index], to]))));
      assert.equal(source.expression, finding.source);
      assert.deepEqual([finding.file, finding.line], [sink.file, sink.line]);
      const files = [...new Set(nodeIds.slice(1, -1).map((id) => variables.get(id).file))];
      const helper = files.find((file) => file !== sink.file);
      const flowKind = helper ?? (nodeIds.length > 2 ? 'local' : 'direct');
      return [finding.type, finding.source, source.file, sink.file, sink.line, finding.route, flowKind];
    });
    assert.deepEqual(observed.sort(), [...expected.findings].sort());
    if (expected.unparsed) {
      assert.deepEqual(output.files.filter(({ status }) => status === 'FAILED').map(({ path }) => path), [expected.unparsed]);
      assert.deepEqual(output.diagnostics.map(({ file }) => file), [expected.unparsed]);
      assert.match(output.diagnostics[0].code, /PARSE/);
      const modeled = [...output.routes, ...output.functions, ...output.sources, ...output.sinks, ...output.variables];
      assert.ok(modeled.every(({ file }) => file !== expected.unparsed));
    } else {
      assert.deepEqual(output.diagnostics, []);
    }
    if (fixture === 'phase4-mixed-vulnerable' || fixture === 'phase4-cross-rule') {
      const shared = output.findings.filter(({ source }) =>
        source === (fixture === 'phase4-mixed-vulnerable' ? 'request.query.lookup' : 'request.query.label'));
      assert.equal(shared.length, 2);
      assert.equal(shared[0].flow.sourceId, shared[1].flow.sourceId);
    }
    if (fixture === 'phase4-cross-rule') {
      const parsed = parseDiscoveredFiles(scanProject(path.join(__dirname, 'fixtures', fixture)));
      const candidates = collectFindingCandidates(buildProgramModel(parsed), null, parsed)
        .filter(({ type }) => type === 'OPEN_REDIRECT');
      assert.equal(candidates.length, 2);
      assert.equal(candidates[0].sourceId, candidates[1].sourceId);
      assert.equal(candidates[0].sinkId, candidates[1].sinkId);
      assert.notDeepEqual(candidates[0].nodeIds, candidates[1].nodeIds);
      assert.equal(output.findings.filter(({ type }) => type === 'OPEN_REDIRECT').length, 1);
      assert.deepEqual(output.findings.filter(({ line }) => line === 10).map(({ type }) => type).sort(),
        ['CODE_EXECUTION', 'COMMAND_INJECTION']);
    }
  });
}
