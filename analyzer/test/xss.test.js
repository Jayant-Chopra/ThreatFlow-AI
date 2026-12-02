const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { getImplementedRuleMetadata } = require('../rules/ruleMetadata');
const { buildProgramModel } = require('../model/programModel');
const { parseSource } = require('../parser');
const { analyzeTaint } = require('../taint/taintAnalyzer');

const run = (name) => analyzeProject(path.join(__dirname, 'fixtures', name));

test('reports reflected HTML from cross-file values, templates, concatenation and wrong-context encoding', () => {
  const output = run('xss-vulnerable');
  assert.deepEqual(output, run('xss-vulnerable'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.coverage.enabledRuleIds,
    ['SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION', 'OPEN_REDIRECT', 'PATH_TRAVERSAL', 'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD']);
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.equal(output.findings.length, 4);
  assert.equal(new Set(output.findings.map(({ flow }) => flow.sinkId)).size, 4);
  for (const finding of output.findings) {
    assert.equal(finding.type, 'XSS');
    assert.deepEqual(finding.cweIds, ['CWE-79']);
    assert.equal(finding.severity, getImplementedRuleMetadata('XSS').severity);
    assert.equal(finding.detectionMethod, 'TAINT');
    assert.equal(finding.source, 'request.query.message');
    assert.deepEqual(finding.routeIds, [output.routes[0].id]);
  }
  assert.ok(output.variables.some(({ id, file }) => file === 'message.js' && output.findings[0].flow.nodeIds.includes(id)));
});

test('accepts encoded HTML text and excludes JSON, plain text, templates of unknown context and lookalikes', () => {
  const output = run('xss-safe');
  assert.deepEqual(output, run('xss-safe'));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.sinks.map(({ name }) => name), ['send', 'send', 'send', 'response.render']);
  assert.deepEqual(output.findings, []);
});

test('reports incomplete analysis when an opaque sanitizer-like call feeds an explicit HTML body', () => {
  const model = buildProgramModel([parseSource('app.js', `
    const app = require('express')();
    app.get('/message', (request, response) => {
      response.type('html').send(sanitize(request.query.message));
    });
  `)]);
  const { diagnostics, sinks } = analyzeTaint(model);
  assert.equal(sinks[0].roles[0].unknownReturn, true);
  assert.deepEqual(diagnostics.map(({ code, file }) => [code, file]), [['RULE_INCOMPLETE', 'app.js']]);
});
