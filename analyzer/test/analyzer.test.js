const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { analyzeProject, analyzeProjectWithDiagnostics } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');
const { buildProgramModel } = require('../model/programModel');
const { parseSource } = require('../parser');

const analyzerRoot = path.join(__dirname, '..');
const fixturePath = (name) => path.join(__dirname, 'fixtures', name);
const REQUIRED_TOP_LEVEL_FIELDS = [
  'schemaVersion', 'project', 'files', 'routes', 'functions', 'sources',
  'sinks', 'variables', 'relationships', 'findings', 'summary', 'diagnostics', 'coverage'
];

function assertContract(output) {
  assert.deepEqual(Object.keys(output).sort(), [...REQUIRED_TOP_LEVEL_FIELDS].sort());
  assert.equal(output.schemaVersion, '2.0');
  assert.equal(typeof output.project.name, 'string');
  assert.deepEqual(Object.keys(output.project), ['name']);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.coverage.enabledRuleIds, IMPLEMENTED_RULE_IDS);
  for (const field of ['files', 'routes', 'functions', 'sources', 'sinks', 'variables', 'relationships', 'findings']) {
    assert.ok(Array.isArray(output[field]));
  }
  assert.deepEqual(output.summary, {
    filesAnalyzed: output.files.filter(({ status }) => status === 'PARSED').length,
    routesFound: output.routes.length,
    functionsFound: output.functions.length,
    sourcesFound: output.sources.length,
    sinksFound: output.sinks.length,
    variablesFound: output.variables.length,
    relationshipsFound: output.relationships.length,
    findingsFound: output.findings.length
  });

  const entitiesById = new Map([
    ...output.routes,
    ...output.functions,
    ...output.sources,
    ...output.sinks,
    ...output.variables
  ].map((entity) => [entity.id, entity]));
  assert.ok(output.relationships.every((relationship) => (
    entitiesById.has(relationship.from) && entitiesById.has(relationship.to)
  )));
  assert.ok(output.findings.every((finding) => (
    output.sources.some((source) => source.id === finding.flow.sourceId && source.expression === finding.source) &&
    output.sinks.some((sink) => sink.id === finding.flow.sinkId && sink.name === finding.sink) &&
    ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(finding.severity) &&
    (finding.route === null || typeof finding.route === 'string') &&
    typeof finding.evidence === 'string' && finding.evidence.length > 0
  )));
}

test('runs the complete pipeline for a vulnerable project and returns the Phase 1 contract', () => {
  const output = analyzeProject(fixturePath('pipeline-vulnerable'));
  assertContract(output);
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.diagnostics, []);
  assert.equal(output.files.length, 1);
  assert.equal(output.routes.length, 1);
  assert.equal(output.findings.length, 3);
  assert.deepEqual(output.findings.map((finding) => finding.type), [
    'SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION'
  ]);
  assert.deepEqual(output.findings.map((finding) => finding.id), [
    'finding_001', 'finding_002', 'finding_003'
  ]);
});

test('returns no findings for a safe project without emitting demo data', () => {
  const output = analyzeProject(fixturePath('pipeline-safe'));
  assertContract(output);
  assert.deepEqual(output.findings, []);
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.equal(output.summary.findingsFound, 0);
});

test('returns contract-shaped empty output for an empty project', () => {
  const output = analyzeProject(fixturePath('empty-project'));
  assertContract(output);
  assert.deepEqual(output.files, []);
  assert.deepEqual(output.findings, []);
});

test('retains valid-file results after one malformed JavaScript file', () => {
  const result = analyzeProjectWithDiagnostics(fixturePath('pipeline-malformed'));
  assertContract(result.output);
  assert.equal(result.output.files.length, 2);
  assert.equal(result.output.findings.length, 1);
  assert.equal(result.output.coverage.status, 'PARTIAL');
  assert.equal(result.output.summary.filesAnalyzed, 1);
  assert.deepEqual(result.output.files.map(({ path, status }) => [path, status]), [
    ['broken.js', 'FAILED'], ['valid.js', 'PARSED']
  ]);
  assert.deepEqual(result.output.diagnostics.map(({ file, code }) => [file, code]), [
    ['broken.js', 'PARSE_ERROR']
  ]);
  assert.deepEqual(result.parseErrors.map((item) => item.file), ['broken.js']);
  assert.equal(result.parseErrors[0].error.type, 'PARSE_ERROR');
});

test('CLI returns validated partial JSON and writes verbose diagnostics separately', () => {
  const result = spawnSync(process.execPath, ['scanner.js', fixturePath('pipeline-malformed'), '--verbose'], {
    cwd: analyzerRoot,
    encoding: 'utf8'
  });
  assert.equal(result.status, 0);
  const output = JSON.parse(result.stdout);
  assertContract(output);
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.match(result.stderr, /^broken\.js: PARSE_ERROR:/);
});

test('CLI fatal failure returns nonzero with empty stdout', () => {
  const result = spawnSync(process.execPath, ['scanner.js'], { cwd: analyzerRoot, encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /project path is required/);
});

test('CLI rejects a file path and a nonexistent directory without emitting JSON', () => {
  for (const [input, expected] of [
    [path.join(fixturePath('pipeline-safe'), 'app.js'), /not a directory/],
    [path.join(fixturePath('pipeline-safe'), 'absent-directory'), /does not exist/]
  ]) {
    const result = spawnSync(process.execPath, ['scanner.js', input], { cwd: analyzerRoot, encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, expected);
    assert.throws(() => analyzeProject(input), expected);
  }
});

test('scans deterministically from a path with spaces without evaluating the fixture', () => {
  const project = fixturePath('static only');
  const inputs = process.platform === 'win32'
    ? [path.win32.normalize(project), project.replace(/\\/g, '/')]
    : [project, project];
  const results = inputs.map((input) =>
    spawnSync(process.execPath, ['scanner.js', input], { cwd: analyzerRoot, encoding: 'utf8' }));
  for (const result of results) {
    assert.equal(result.status, 0);
    assert.equal(result.stderr, '');
    const output = JSON.parse(result.stdout);
    assertContract(output);
    assert.deepEqual(output.files, [{ path: 'app.js', language: 'JavaScript', status: 'PARSED' }]);
    assert.deepEqual(output.findings, []);
    assert.equal(output.coverage.status, 'COMPLETE');
  }
  assert.equal(results[0].stdout, results[1].stdout);
});

test('reports unsupported syntax as partial even when it produces no findings', () => {
  const parsed = parseSource('typed.js', 'const value: string = "private-fixture-literal";');
  const output = buildProgramModel([parsed]).toOutput();
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.equal(output.files[0].status, 'FAILED');
  assert.equal(output.summary.filesAnalyzed, 0);
  assert.deepEqual(output.findings, []);
  assert.equal(output.diagnostics[0].code, 'PARSE_ERROR');
  assert.doesNotMatch(JSON.stringify(output.diagnostics), /private-fixture-literal/);
});

test('CLI writes parseable machine-readable JSON to stdout only', () => {
  const result = spawnSync(process.execPath, ['scanner.js', fixturePath('pipeline-vulnerable')], {
    cwd: analyzerRoot,
    encoding: 'utf8'
  });
  assert.equal(result.status, 0);
  assert.equal(result.stderr, '');
  const output = JSON.parse(result.stdout);
  assertContract(output);
  assert.equal(output.findings.length, 3);
});
