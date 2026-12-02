const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { readContractJson } = require('../contracts/sharedContract');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const expectations = require('./fixtures/phase6-expectations');

const metadata = new Map(readContractJson('rule-registry.json').map((entry) => [entry.type, entry]));
const evidence = {
  SQL_INJECTION: 'database query', COMMAND_INJECTION: 'Tainted HTTP input reaches', CODE_EXECUTION: 'executable code',
  OPEN_REDIRECT: 'redirect destination', PATH_TRAVERSAL: 'filesystem path', SSRF: 'outbound request destination',
  XSS: 'explicit Express HTML response', NOSQL_INJECTION: 'database filter', HARDCODED_CREDENTIALS: 'Value: [REDACTED]',
  WEAK_CRYPTOGRAPHY: 'crypto.createHash', INSECURE_COOKIE_CONFIGURATION: 'security-sensitive cookie',
  INSECURE_JWT_VERIFICATION: 'jsonwebtoken.decode', ERROR_INFORMATION_EXPOSURE: 'internal error fields',
  INSECURE_RANDOMNESS: 'global Math.random', DISABLED_TLS_VERIFICATION: 'disable certificate verification',
  PROTOTYPE_POLLUTION: 'shared Object prototype', REDOS: 'overlapping', MASS_ASSIGNMENT: 'Mongoose write payload',
  UNSAFE_DESERIALIZATION: 'function reconstruction', UNRESTRICTED_FILE_UPLOAD: 'writes accepted uploads to disk'
};

for (const [fixture, expected] of Object.entries(expectations)) {
  test(`production CLI matches the reviewed ${fixture} manifest`, () => {
    const scanner = path.join(__dirname, '../scanner.js');
    const directory = path.join(__dirname, 'fixtures', fixture);
    const scan = () => spawnSync(process.execPath, [scanner, directory, '--verbose'], { encoding: 'utf8', timeout: 30000 });
    const first = scan();
    const second = scan();
    for (const run of [first, second]) {
      assert.ifError(run.error);
      assert.equal(run.status, 0, run.stderr);
      assert.equal(/fixture-only-(?:redaction|cross-secret|partial-secret|mixed-secret)|INERT_SERIALIZED_FIXTURE_TOKEN/.test(run.stdout + run.stderr), false);
    }
    assert.deepEqual([second.stdout, second.stderr], [first.stdout, first.stderr]);
    const output = JSON.parse(first.stdout);
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
    assert.equal(metadata.size, 20);
    assert.deepEqual([...output.coverage.enabledRuleIds].sort(), [...metadata.keys()].sort());
    assert.equal(output.coverage.status, expected.diagnostics.length ? 'PARTIAL' : 'COMPLETE');
    assert.deepEqual(output.diagnostics.map(({ file, code }) => [file, code]).sort(), expected.diagnostics);
    const failedFiles = expected.diagnostics.filter(([, code]) => code === 'PARSE_ERROR').map(([file]) => file);
    assert.deepEqual(output.files.filter(({ status }) => status === 'FAILED').map(({ path: file }) => file), failedFiles);
    assert.ok([...output.routes, ...output.functions, ...output.sources, ...output.sinks, ...output.variables, ...output.findings]
      .every(({ file }) => !failedFiles.includes(file)));
    const flowCount = output.findings.filter(({ flow }) => flow !== null).length;
    assert.deepEqual([output.findings.length, flowCount, output.findings.length - flowCount], expected.counts);
    for (const collection of ['routes', 'functions', 'sources', 'sinks', 'variables', 'relationships', 'findings']) {
      assert.equal(output.summary[`${collection}Found`], output[collection].length);
    }
    assert.equal(output.summary.filesAnalyzed, output.files.filter(({ status }) => status === 'PARSED').length);
    const sinks = new Map(output.sinks.map((item) => [item.id, item]));
    const sources = new Map(output.sources.map((item) => [item.id, item]));
    const variables = new Map(output.variables.map((item) => [item.id, item]));
    const edges = new Set(output.relationships.filter(({ type }) => FLOW_RELATIONSHIP_TYPES.has(type))
      .map(({ from, to }) => JSON.stringify([from, to])));
    const ids = new Set();
    const matchedRows = new Set();
    for (const finding of output.findings) {
      const { id, type, file, line, severity, route, routeIds, flow, source, sink } = finding;
      const shared = metadata.get(type);
      assert.deepEqual([finding.cweIds, finding.detectionMethod], [shared.cweIds, shared.detectionMethod]);
      assert.ok(finding.evidence.includes(evidence[type]), type);
      assert.equal(ids.has(id), false);
      ids.add(id);
      let witness = null;
      if (flow) {
        const { sourceId, sinkId, nodeIds } = flow;
        const endpoint = sinks.get(sinkId);
        assert.deepEqual([file, line, sink], [endpoint.file, endpoint.line, endpoint.name]);
        assert.deepEqual([source, file], [sources.get(sourceId).expression, sources.get(sourceId).file]);
        assert.ok(nodeIds.slice(1).every((to, index) => edges.has(JSON.stringify([nodeIds[index], to]))));
        if (route !== null) assert.ok(output.functions.some(({ id: functionId }) => functionId === endpoint.functionId));
        witness = nodeIds.slice(1, -1).map((node) => variables.get(node).file).find((origin) => origin !== file)
          ?? (nodeIds.length === 2 ? 'direct' : file);
      } else {
        assert.deepEqual([source, sink], [null, null]);
        assert.equal(routeIds.length, route === null ? 0 : 1);
      }
      const match = expected.findings.filter(([rule, location, at, fallback, owner, trace, input]) =>
        rule === type && location === file && at === line && (shared.severity ?? fallback) === severity &&
        owner === route && trace === witness && (input === undefined || input === source));
      assert.equal(match.length, 1, JSON.stringify({ fixture, type, file, line, route, witness, source }));
      assert.equal(matchedRows.has(match[0]), false, `duplicate finding for ${type} at ${file}:${line}`);
      matchedRows.add(match[0]);
    }
    assert.equal(matchedRows.size, expected.findings.length);
  });
}
