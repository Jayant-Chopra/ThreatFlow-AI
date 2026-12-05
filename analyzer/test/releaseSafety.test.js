const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject, analyzeProjectWithVulnerabilityContext, selectEvidenceContext } = require('../analyzer');
const { parseDiscoveredFiles } = require('../parser');
const { createEvidenceRedactor } = require('../output/safeEvidence');

function temporaryProject(t) {
  const root = fs.mkdtempSync(path.join(__dirname, '.release-safety-'));
  t.after(() => fs.rmSync(root, { recursive: true }));
  return root;
}

test('deep AST and large source produce partial coverage while retaining independent findings', (t) => {
  const root = temporaryProject(t);
  fs.writeFileSync(path.join(root, 'deep.js'), `const value = ${Array(4500).fill('1').join('+')};`);
  fs.writeFileSync(path.join(root, 'large.js'), `/*${'x'.repeat(2 * 1024 * 1024)}*/`);
  fs.writeFileSync(path.join(root, 'independent.js'), 'const password = "fixture-inert-release-password";');
  const actual = analyzeProject(root);
  assert.equal(actual.coverage.status, 'PARTIAL');
  assert.equal(actual.coverage.enabledRuleIds.length, 20);
  assert.deepEqual(actual.findings.map(({ type }) => type), ['HARDCODED_CREDENTIALS']);
  assert.deepEqual(actual.diagnostics.map(({ file, code }) => [file, code]), [
    ['deep.js', 'PARSE_ERROR'], ['large.js', 'READ_ERROR']
  ]);
  const evidence = analyzeProjectWithVulnerabilityContext(root);
  assert.deepEqual(evidence.output, actual);
  assert.deepEqual(analyzeProjectWithVulnerabilityContext(root), evidence);
});

test('both scan modes reject inventory paths that resolve outside the root', (t) => {
  const outside = temporaryProject(t);
  const root = temporaryProject(t);
  const link = path.join(root, 'linked');
  fs.writeFileSync(path.join(outside, 'inert.js'), 'const inert = 1;');
  try {
    fs.symlinkSync(outside, link, process.platform === 'win32' ? 'junction' : 'dir');
  } catch (error) {
    if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) return t.skip('Directory links unavailable');
    throw error;
  }
  try {
    assert.equal(analyzeProject(root).files.length, 0);
    const scan = { projectPath: root, files: [{ path: 'linked/inert.js' }] };
    for (const captureEvidence of [false, true]) {
      const [file] = parseDiscoveredFiles(scan, { captureEvidence });
      assert.equal(file.error?.type, 'READ_ERROR');
      assert.equal(file.source, undefined);
    }
  } finally {
    fs.unlinkSync(link);
  }
  const excluded = path.join(root, 'node_modules');
  fs.mkdirSync(excluded);
  fs.writeFileSync(path.join(excluded, 'inert.js'), 'const inert = 1;');
  fs.symlinkSync(excluded, link, process.platform === 'win32' ? 'junction' : 'dir');
  try {
    for (const captureEvidence of [false, true]) {
      const [file] = parseDiscoveredFiles({ projectPath: root, files: [{ path: 'linked/inert.js' }] }, { captureEvidence });
      assert.equal(file.error?.type, 'READ_ERROR');
      assert.equal(file.source, undefined);
    }
  } finally {
    fs.unlinkSync(link);
  }
});

test('mixed percent escapes of recognized credentials are absent across public output', (t) => {
  const root = temporaryProject(t);
  const secret = 'fixture-inert-release/+';
  const encoded = 'fixture-inert-release%2f%2B';
  assert.equal(createEvidenceRedactor([secret])(encoded), '[REDACTED]');
  assert.equal(createEvidenceRedactor([secret])('FIXTURE-inert-release%2f%2B'), 'FIXTURE-inert-release%2f%2B');
  fs.writeFileSync(path.join(root, 'app.js'), [
    "const app = require('express')();",
    `const password = ${JSON.stringify(secret)};`,
    `app.get('/inventory', (req, res) => res.redirect(req.query[${JSON.stringify(encoded)}]));`
  ].join('\n'));
  const result = analyzeProjectWithVulnerabilityContext(root);
  assert.deepEqual(result.output.findings.map(({ type }) => type).sort(), ['HARDCODED_CREDENTIALS', 'OPEN_REDIRECT']);
  const selected = selectEvidenceContext(result, { purpose: 'report' });
  const cli = execFileSync(process.execPath, [path.join(__dirname, '..', 'scanner.js'), root, '--verbose'], { encoding: 'utf8' });
  assert.deepEqual(JSON.parse(cli), result.output);
  for (const payload of [JSON.stringify(result), JSON.stringify(selected), cli]) {
    assert.equal(payload.includes(secret) || payload.includes(encoded), false);
  }
});
