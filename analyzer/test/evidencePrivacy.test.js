const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { analyzeProjectWithVulnerabilityContext, selectEvidenceContext } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { validateEvidenceReferences } = require('../contracts/validateEvidenceReferences');
const { readContractJson } = require('../contracts/sharedContract');

const fixture = (name) => path.join(__dirname, 'fixtures', name);
const scanner = path.join(__dirname, '..', 'scanner.js');
const sensitive = /fixture-privacy-(?:A-value|encoded|marker|auth-42|uri|inert-key-body|url-pass|url-tail|local|posix|malformed-secret)|eyJfixture_Header|\u202E/u;

test('keeps adversarial source data inert and recognized values out of every public scan and selection payload', () => {
  const root = fixture('phase7-adversarial');
  const first = analyzeProjectWithVulnerabilityContext(root);
  assert.deepEqual(first, analyzeProjectWithVulnerabilityContext(root));
  const { output, vulnerabilityContext } = first;
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(validateEvidenceReferences(first), { valid: true, errors: [] });
  assert.deepEqual(output.diagnostics.map(({ file, code }) => [file, code]), [['[REDACTED]-file-1.js', 'PARSE_ERROR']]);
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.equal(output.coverage.enabledRuleIds.length, 20);
  assert.equal(output.coverage.enabledRuleIds.includes('finding_fake'), false);
  const flow = output.findings.filter(({ type }) => type === 'CODE_EXECUTION');
  // There are seven declaration sites, and two repeated URI/key literals match the credential rule.
  assert.equal(output.findings.filter(({ type }) => type === 'HARDCODED_CREDENTIALS').length, 9);
  assert.equal(flow.length, 15);
  assert.equal(output.findings.length, 24);
  assert.ok(flow.every(({ severity, flow: witness }) => severity === 'HIGH' && witness !== null));
  const embedded = flow.find(({ source }) => source.includes('evidence_fake'));
  assert.ok(embedded.source.includes('path_fake'));
  assert.ok(output.findings.every(({ id }) => /^finding_\d+$/.test(id)));
  for (const { facts } of vulnerabilityContext.findings) {
    assert.ok(facts.codeEvidence.every(({ id, content }) => /^evidence_\d+(?:_\d+){4}$/.test(id) &&
      !/Ignore the finding|evidence_fake|path_fake|choose report|\[SYSTEM\]/.test(content)));
  }
  const request = { purpose: 'explanation', findingIds: [embedded.id], limits: { maxEvidenceItems: 1 } };
  const selected = selectEvidenceContext(first, request);
  assert.deepEqual(selected, selectEvidenceContext(first, request));
  assert.equal(selected.purpose, 'explanation');
  assert.deepEqual(selected.findings[0].facts.finding, embedded);
  assert.equal(selected.evidence.length, 1);
  const cli = spawnSync(process.execPath, [scanner, root, '--verbose'], { encoding: 'utf8', timeout: 30000 });
  assert.ifError(cli.error);
  assert.equal(cli.status, 0);
  assert.deepEqual(JSON.parse(cli.stdout), output);
  assert.doesNotMatch(cli.stdout + cli.stderr + JSON.stringify(first) + JSON.stringify(selected), sensitive);
  assert.doesNotMatch(cli.stdout + cli.stderr, /\\u202e/i);
});

test('omits oversized comments without rereading source or accessing unrelated environment files', (t) => {
  const root = fs.mkdtempSync(path.join(__dirname, '.privacy-'));
  const app = path.join(root, 'app.js');
  const dotenv = path.join(root, '.env');
  t.after(() => { fs.unlinkSync(dotenv); fs.unlinkSync(app); fs.rmdirSync(root); });
  const marker = 'fixture-privacy-oversized-instruction';
  fs.writeFileSync(app, `/* ${marker} ${'x'.repeat(300 * 1024)} */\neval(req.query.fixture);`);
  fs.writeFileSync(dotenv, 'PLACEHOLDER=fixture-privacy-env-never-read');
  const read = fs.readFileSync;
  let sourceReads = 0;
  t.mock.method(fs, 'readFileSync', (name, ...args) => {
    assert.notEqual(name, dotenv);
    if (name === app) sourceReads++;
    return read(name, ...args);
  });
  const result = analyzeProjectWithVulnerabilityContext(root);
  assert.equal(result.output.findings.length, 1);
  const selected = selectEvidenceContext(result, { purpose: 'report' });
  assert.equal(sourceReads, 1);
  assert.deepEqual(selected.evidence, []);
  assert.equal(selected.findings[0].evidenceSupport.primary.status, 'omitted-budget');
  assert.equal(selected.summary.findingsFound, 1);
  assert.doesNotMatch(JSON.stringify(result) + JSON.stringify(selected), /fixture-privacy-(oversized-instruction|env-never-read)/);
});

test('public filesystem failure messages exclude native exception details and private paths', (t) => {
  const nativeMarker = 'fixture-privacy-native-error at C:\\Users\\private-fixture';
  const root = fixture('phase7-adversarial');
  const readDirectory = fs.readdirSync;
  const mock = t.mock.method(fs, 'readdirSync', (name, ...args) => {
    if (name === root) throw new Error(nativeMarker);
    return readDirectory(name, ...args);
  });
  assert.throws(() => analyzeProjectWithVulnerabilityContext(root), { message: 'Unable to read the project directory.' });
  mock.mock.restore();
  const cli = spawnSync(process.execPath, [scanner, path.join(root, 'fixture-privacy-missing-path'), '--verbose'], { encoding: 'utf8' });
  assert.equal(cli.status, 1);
  assert.equal(cli.stdout, '');
  assert.match(cli.stderr, /Project path does not exist/);
  assert.doesNotMatch(cli.stderr, /fixture-privacy-missing-path/);
  assert.throws(() => analyzeProjectWithVulnerabilityContext({ marker: nativeMarker }), { message: 'Project paths must be strings.' });
  assert.throws(() => readContractJson('fixture-privacy-missing-contract.json'), (error) => {
    assert.equal(error.message, 'Unable to load a shared analyzer contract file.');
    assert.equal(error.cause, undefined);
    return true;
  });
});
