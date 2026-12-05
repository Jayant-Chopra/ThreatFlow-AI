const assert = require('node:assert/strict');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { createAnalysisContext } = require('../model/analysisContext');
const { buildProgramModel } = require('../model/programModel');
const { parseSource } = require('../parser');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function analyze(source) {
  const parsed = parseSource('app.js', source);
  assert.ok(parsed.ast, parsed.error?.message);
  const parsedFiles = [parsed];
  const model = buildProgramModel(parsedFiles);
  const taintResult = analyzeTaint(model);
  const context = createAnalysisContext({ programModel: model, parsedFiles, taintResult });
  const details = model.sinks.map(({ id }) => context.getSinkDetails(id));
  const findings = collectFindingCandidates(model, taintResult, parsedFiles).map(({ type, sourceId }) =>
    [type, model.sources.find(({ id }) => id === sourceId).expression]);
  return { details, findings };
}

const guarantees = (detail) => detail.roleInputs[0].expression.safety?.map(({ guarantee }) => guarantee) ?? [];

test('recognizes literal SQL binding without suppressing dynamic query text', () => {
  const { details, findings } = analyze(`
    const mysql = require('mysql2').createPool({});
    const pg = new (require('pg').Client)();
    mysql.query('SELECT ?', [req.query.bound]);
    pg.query({text: 'SELECT $1', values: [req.query.bound]});
    mysql.query('SELECT ' + req.query.sql, [req.query.bound]);
    mysql.query("SELECT '?'", [req.query.bound]);
    pg.query('SELECT $2', [req.query.bound]);
  `);
  assert.deepEqual(details.map(({ isParameterized }) => isParameterized), [true, true, false, false, false]);
  assert.deepEqual(details[0].safety, [{
    kind: 'parameter-binding', context: 'sql-bound-values', guarantee: 'static-template-and-separate-values'
  }]);
  assert.deepEqual(findings, [['SQL_INJECTION', 'req.query.sql']]);
});

test('uses process argument roles and preserves dynamic-code taint through conversions and local helpers', () => {
  const { details, findings } = analyze(`
    import { spawn } from 'node:child_process';
    spawn('fixture', [req.query.direct], {shell: false});
    spawn('fixture', [req.query.shell], {shell: true});
    spawn(req.query.executable, [], {shell: false});
    function sanitize(value) { return value; }
    eval(String(sanitize(req.query.code)));
    eval(clean(req.query.unknown));
  `);
  assert.equal(details[0].safety[0].guarantee, 'no-shell-interpretation');
  assert.equal(details[1].safety, undefined);
  assert.deepEqual(guarantees(details[3]), ['string']);
  assert.equal(details[4].arguments[0].unknownReturn, true);
  assert.equal(details[4].arguments[0].safety, undefined);
  assert.deepEqual(findings, [
    ['COMMAND_INJECTION', 'req.query.shell'], ['COMMAND_INJECTION', 'req.query.executable'],
    ['CODE_EXECUTION', 'req.query.code']
  ]);
});

test('keeps proven HTML encoding through assignment, drops it on concatenation and preserves taint', () => {
  const { details, findings } = analyze(`
    import escape from 'escape-html';
    const alias = escape;
    const app = require('express')();
    app.get('/', (request, response) => {
      let encoded = alias(request.query.html);
      const copy = encoded;
      response.type('html').send(copy);
      eval(copy);
      encoded += request.query.extra;
      response.type('html').send(encoded);
      { const escape = (value) => value; response.type('html').send(escape(request.query.raw)); }
      response.redirect(encodeURIComponent(request.query.url));
    });
  `);
  assert.deepEqual(details.map(guarantees), [
    ['escaped-html-text'], ['escaped-html-text'], [], [], ['percent-encoded-component']
  ]);
  assert.deepEqual(findings, [
    ['CODE_EXECUTION', 'request.query.html'], ['OPEN_REDIRECT', 'request.query.url'],
    ['XSS', 'request.query.html'], ['XSS', 'request.query.extra'], ['XSS', 'request.query.raw']
  ]);
});

test('keeps validation within the guarded branch and invalidates it on overwrite', () => {
  const { details } = analyze(`
    const { exec } = require('node:child_process');
    let value = Number(req.query.value);
    if (Number.isInteger(value)) {
      exec(value);
      value = req.query.replacement;
      exec(value);
    }
    exec(value);
    if (Number.isInteger(value) && (value = req.query.overwrite)) exec(value);
  `);
  assert.deepEqual(details.map(guarantees), [['number', 'integer'], [], [], []]);
});

test('records only lexical path containment and exact destination validation', () => {
  const { details, findings } = analyze(`
    const path = require('node:path').posix;
    const { readFile } = require('node:fs');
    const checked = path.resolve(req.query.path);
    const relative = path.relative('/srv/fixture', checked);
    if (!relative.startsWith('..') && !path.isAbsolute(relative)) readFile(checked);
    readFile(checked);
    const destination = req.query.destination;
    if (destination === 'https://example.invalid/fixture') fetch(destination);
    fetch(destination);
  `);
  assert.deepEqual(details.map(guarantees), [
    ['normalized-path', 'lexical-posix-containment'], ['normalized-path'],
    ['exact-https-literal', 'exact-https-literal'], []
  ]);
  assert.deepEqual(findings, [
    ['PATH_TRAVERSAL', 'req.query.path'], ['PATH_TRAVERSAL', 'req.query.path'],
    ['SSRF', 'req.query.destination'], ['SSRF', 'req.query.destination']
  ]);
});

test('uses branch-specific redirect safety and NoSQL filter type facts', () => {
  const { details, findings } = analyze(`
    const app = require('express')();
    const records = require('mongoose').model('Fixture', {});
    app.get('/', (request, response) => {
      const destination = request.query.destination;
      if (destination === '/fixture') response.redirect(destination);
      response.redirect(destination);
      const filter = request.query.filter;
      if (typeof filter === 'string') records.find(filter);
      records.find(filter);
    });
  `);
  assert.deepEqual(details.map(guarantees), [['exact-relative-literal'], [], ['string'], []]);
  assert.ok(details.every(({ roleInputs }) => roleInputs[0].expression.sourceIds.length +
    roleInputs[0].expression.variableIds.length > 0));
  assert.deepEqual(findings, [
    ['OPEN_REDIRECT', 'request.query.destination'], ['NOSQL_INJECTION', 'request.query.filter']
  ]);
});
