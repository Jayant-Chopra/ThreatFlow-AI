const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { analyzeProjectWithDiagnostics } = require('../analyzer');
const { readContractJson } = require('../contracts/sharedContract');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { getImplementedRuleMetadata, getRegisteredRuleMetadata } = require('../rules/ruleMetadata');
const { createRuleRegistry } = require('../rules/ruleRegistry');

const planned = [
  ['HARDCODED_CREDENTIALS', ['CWE-798'], 'PATTERN', 'HIGH'],
  ['WEAK_CRYPTOGRAPHY', ['CWE-327'], 'PATTERN', 'MEDIUM'],
  ['INSECURE_COOKIE_CONFIGURATION', ['CWE-614', 'CWE-1004'], 'CONFIGURATION', 'MEDIUM'],
  ['INSECURE_JWT_VERIFICATION', ['CWE-347'], 'PATTERN', 'HIGH'],
  ['ERROR_INFORMATION_EXPOSURE', ['CWE-209'], 'PATTERN', 'MEDIUM'],
  ['INSECURE_RANDOMNESS', ['CWE-338'], 'PATTERN', 'MEDIUM'],
  ['DISABLED_TLS_VERIFICATION', ['CWE-295'], 'CONFIGURATION', 'HIGH']
];

test('resolves all seven approved severities and exposes only implemented rules', () => {
  const entries = readContractJson('rule-registry.json');
  for (const [type, cweIds, detectionMethod, severity] of planned) {
    const entry = entries.find((record) => record.type === type);
    assert.deepEqual([entry.cweIds, entry.detectionMethod], [cweIds, detectionMethod], type);
    const { severity: shared, ...withoutSeverity } = entry;
    assert.equal(getRegisteredRuleMetadata(type).severity, shared ?? severity, type);
    assert.equal(getRegisteredRuleMetadata(type, [withoutSeverity]).severity, severity, type);
    assert.equal(getRegisteredRuleMetadata(type, [{ ...entry, severity: 'LOW' }]).severity, 'LOW', type);
    assert.throws(() => getRegisteredRuleMetadata(type, [{ ...entry, severity: null }]), /Invalid shared rule registry/);
    assert.deepEqual(getImplementedRuleMetadata(type), getRegisteredRuleMetadata(type));
  }
  const { severity: shared, ...withoutSeverity } = entries.find(({ type }) => type === 'SQL_INJECTION');
  assert.equal(getRegisteredRuleMetadata(withoutSeverity.type, [withoutSeverity]).severity, undefined);
});

test('standalone registry candidates preserve locations and distinct same-line findings without taint', () => {
  const run = (marker) => {
    const parsedFiles = [parseSource('fixture.js',
      `function demo() { const password = "${marker}"; const other = "fixture"; }`)];
    const programModel = buildProgramModel(parsedFiles);
    const registry = createRuleRegistry(planned.filter(([type]) =>
      ['HARDCODED_CREDENTIALS', 'DISABLED_TLS_VERIFICATION'].includes(type)).map(([id, , detectionMethod]) => ({
      id, detectionMethod, requires: ['parsedFiles'],
      run(context) {
        const { ast } = context.getParsedFile('fixture.js');
        const [fn] = context.programModel.functions;
        assert.equal(context.taintResult, null);
        assert.equal(context.redactEvidence(marker), '[REDACTED]');
        const candidates = ast.program.body[0].body.body.map(({ loc }) => ({
          file: fn.file, functionId: fn.id, line: loc.start.line, column: loc.start.column + 1,
          confidence: 'MEDIUM', title: 'Synthetic standalone signal', evidence: `Synthetic evidence: ${marker}`
        }));
        return [...candidates, candidates[0]];
      }
    })));
    programModel.findings = buildInternalFindings(programModel, registry.execute({ parsedFiles, programModel }));
    assert.ok(programModel.findings.every(({ functionId }) => functionId === programModel.functions[0].id));
    return programModel.toOutput(registry.listRules().map(({ id }) => id));
  };
  const output = run('fixture-only-secret-A');
  assert.deepEqual(output, run('fixture-only-secret-B'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.findings.map(({ id, line, flow, source, sink, evidence }) =>
    [id, line, flow, source, sink, evidence]), [1, 2, 3, 4].map((n) =>
    [`finding_00${n}`, 1, null, null, null, 'Synthetic evidence: [REDACTED]']));
  assert.ok(output.findings.every(({ severity, type }) => severity === getRegisteredRuleMetadata(type).severity));
  assert.deepEqual([output.sources, output.sinks, output.relationships], [[], [], []]);
});

test('keeps recognized literals out of full CLI JSON, verbose diagnostics and public parse errors', (t) => {
  const folder = fs.mkdtempSync(path.join(__dirname, '.phase5-evidence-'));
  t.after(() => {
    for (const file of fs.readdirSync(folder)) fs.unlinkSync(path.join(folder, file));
    fs.rmdirSync(folder);
  });
  const password = 'fixture-nonfunctional-password';
  const token = 'fixture-nonfunctional-token';
  const keyArgument = 'fixture-nonfunctional-key-argument';
  const privateKey = '-----BEGIN PRIVATE KEY-----\nfixture-nonfunctional-key\n-----END PRIVATE KEY-----';
  const uri = 'https://fixture-user:fixture%2Dnonfunctional%2Duri%2Dpass@example.invalid/';
  const escaped = 'fixture-only-escaped\nsecret-value';
  fs.writeFileSync(path.join(folder, 'app.js'), [
    "const app = require('express')();",
    "const { sign } = require('jsonwebtoken');",
    `sign({}, ${JSON.stringify(keyArgument)});`,
    `const password = ${JSON.stringify(password)};`,
    `const passphrase = ${JSON.stringify(escaped)};`,
    `const options = { accessToken: ${JSON.stringify(token)} };`,
    `const uri = ${JSON.stringify(uri)};`,
    `const key = ${JSON.stringify(privateKey)};`,
    `app.get('/${password}', (request) => {`,
    ...[password, token, uri, privateKey, keyArgument, escaped, 'fixture-nonfunctional-uri-pass']
      .map((value) => `eval(request.query[${JSON.stringify(value)}]);`),
    '});'
  ].join('\n'));
  fs.writeFileSync(path.join(folder, `${password}-broken.js`), 'const = ;');
  const scan = () => spawnSync(process.execPath, [path.join(__dirname, '..', 'scanner.js'), folder, '--verbose'],
    { encoding: 'utf8' });
  const result = scan();
  assert.equal(result.status, 0);
  assert.equal(result.stdout, scan().stdout);
  const publicResult = analyzeProjectWithDiagnostics(folder);
  const output = JSON.parse(result.stdout);
  assert.deepEqual(output, publicResult.output);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.enabledRuleIds.length, 20);
  assert.equal(output.coverage.status, 'PARTIAL');
  const codeFindings = output.findings.filter(({ type }) => type === 'CODE_EXECUTION');
  assert.equal(codeFindings.length, 7);
  assert.ok(codeFindings.every(({ flow }) => flow.nodeIds.length >= 2));
  assert.equal(output.findings.filter(({ type }) => type === 'HARDCODED_CREDENTIALS').length, 6);
  const exposed = result.stdout + result.stderr + JSON.stringify(publicResult);
  for (const value of [password, token, uri, keyArgument, 'fixture-nonfunctional-uri-pass', 'fixture-nonfunctional-key',
    'fixture%2Dnonfunctional', 'fixture-only-escaped']) {
    assert.equal(exposed.includes(value), false);
  }
  assert.match(result.stderr, /\[REDACTED\]-file-\d+\.js: PARSE_ERROR/);
  assert.ok(codeFindings.every(({ route }) => route === 'GET /[REDACTED]'));
  const invalid = spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scanner.js'), path.join(folder, password), '--verbose'], { encoding: 'utf8' });
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stdout, '');
  assert.match(invalid.stderr, /Project path does not exist/);
  assert.equal(invalid.stderr.includes(password), false);
});
