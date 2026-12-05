const assert = require('node:assert/strict');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { buildProgramModel } = require('../model/programModel');
const { createAnalysisContext } = require('../model/analysisContext');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function analyze(files) {
  const parsedFiles = Object.entries(files).map(([file, source]) => parseSource(file, source));
  assert.ok(parsedFiles.every(({ ast }) => ast));
  const programModel = buildProgramModel(parsedFiles);
  const taintResult = analyzeTaint(programModel);
  const context = createAnalysisContext({ programModel, parsedFiles, taintResult });
  programModel.findings = buildInternalFindings(programModel,
    collectFindingCandidates(programModel, taintResult, parsedFiles));
  return { context, output: programModel.toOutput(IMPLEMENTED_RULE_IDS) };
}

test('recognizes linked named and anonymous handlers, renamed requests and supported input categories', () => {
  const { output, context } = analyze({
    'app.js': [
      "import createApp from 'express';",
      "import { handler } from './handler.js';",
      'const server = createApp();',
      "server.get('/named', handler);",
      "server.post('/inline', (input, response) => { void input.params.id; });"
    ].join('\n'),
    'handler.js': [
      'export function handler(request, response) {',
      '  void request.query.id; void request.body.name;',
      '  void request.headers.accept; void request.cookies.theme;',
      '  void request.signedCookies.theme; void request.file.originalname;',
      '  void request.files[0].size; void request.files.avatar[0].mimetype;',
      '  void request.file.path; void request.file.filename;',
      '}'
    ].join('\n')
  });
  const [inline, ...named] = output.sources;
  assert.equal(inline.expression, 'input.params.id');
  assert.deepEqual(context.getSourceDetails(inline.id).registeredRouteIds, [output.routes[1].id]);
  assert.deepEqual(named.map(({ id }) => context.getSourceDetails(id).category),
    ['query', 'body', 'headers', 'cookies', 'signedCookies', 'file', 'files', 'files']);
  assert.deepEqual(named.map(({ line }) => line), [2, 2, 3, 3, 4, 4, 5, 5]);
  assert.ok(named.every(({ file, functionId }) => file === 'handler.js' &&
    output.relationships.some(({ from, to, type }) => type === 'ROUTE_TO_FUNCTION' &&
      from === output.routes[0].id && to === functionId)));
  assert.ok(named.every(({ id }) => context.getSourceDetails(id).trust === 'express'));
  assert.equal(context.getSourceDetails(named[5].id).requiresMiddleware, true);
  assert.deepEqual(context.getSourceDetails(named.at(-1).id).propertyPath, ['avatar', '0', 'mimetype']);
  assert.deepEqual(output.findings, []);
});

test('resolves request and container aliases and propagates distinct destructured leaves', () => {
  const { output } = analyze({ 'app.js': `
    import { exec } from 'node:child_process'; const express = require('express');
    const router = express.Router();
    router.get('/fixture', (request, response) => {
      const alias = request;
      const { query } = alias;
      const { first: input } = query;
      const { body: { name }, headers: { accept } } = request;
      void query.second;
      exec(input);
    });
  ` });
  assert.deepEqual(output.sources.map(({ expression }) => expression), [
    'request.query.first', 'request.body.name', 'request.headers.accept', 'request.query.second'
  ]);
  const [{ flow, routeIds }] = output.findings;
  assert.equal(flow.sourceId, output.sources[0].id);
  assert.deepEqual(routeIds, [output.routes[0].id]);
  assert.deepEqual(flow.nodeIds, [
    output.sources[0].id, output.variables.find(({ name }) => name === 'input').id, output.sinks[0].id
  ]);
  assert.equal(output.findings.length, 1);
});

test('recognizes literal header accessors only on a proven request receiver', () => {
  const { output, context } = analyze({ 'app.js': `
    const app = require('express')();
    app.get('/fixture', (request, response) => {
      const alias = request;
      void alias.get('Accept');
      void request.header('X-Fixture');
      void request.get(dynamic);
      void response.get('accept');
      void request.body.get('accept');
    });
  ` });
  assert.deepEqual(output.sources.map(({ expression }) => expression),
    ['request.get("accept")', 'request.header("x-fixture")']);
  assert.deepEqual(output.sources.map(({ id }) => context.getSourceDetails(id).category), ['headers', 'headers']);
  assert.equal(output.findings.length, 0);
});

test('recognizes whole body reads without treating an alias initializer as a second source', () => {
  const { output, context } = analyze({ 'app.js': `
    const app = require('express')();
    app.post('/fixture', (incoming) => {
      const body = incoming.body;
      void body;
      void body.name;
      void incoming.body;
    });
  ` });
  assert.deepEqual(output.sources.map(({ expression }) => expression),
    ['incoming.body', 'incoming.body.name', 'incoming.body']);
  assert.deepEqual(context.getSourceDetails(output.sources[0].id).propertyPath, []);
  assert.equal(output.findings.length, 0);
});

test('retains middleware ownership and only reports public route associations supported by the graph', () => {
  const { output, context } = analyze({ 'app.js': `
    import * as framework from 'express';
    import { exec } from 'node:child_process';
    const server = framework.Router();
    function middleware(input, response, next) { exec(input.query.id); }
    server.use((problem, incoming, response, next) => { void incoming.body.field; });
    server.get('/fixture', middleware, (request, response) => { void request.params.id; });
  ` });
  assert.deepEqual(output.sources.map(({ expression }) => expression),
    ['input.query.id', 'incoming.body.field', 'request.params.id']);
  assert.deepEqual(output.sources.map(({ id }) => context.getSourceDetails(id).registeredRouteIds),
    [[output.routes[0].id], [], [output.routes[0].id]]);
  assert.equal(new Set(output.sources.map(({ functionId }) => functionId)).size, 3);
  assert.deepEqual(output.findings[0].routeIds, []);
  assert.equal(output.findings[0].route, null);
});

test('excludes unrelated request-like objects, shadowed bindings and assignments of request-like names', () => {
  const { output } = analyze({ 'app.js': `
    const express = require('express');
    const app = express();
    const req = { query: { id: 'literal' } };
    void req.query.id;
    const other = { body: { id: 'literal' } }; void other.body.id;
    app.get('/fixture', (request, response) => {
      void request.query.kept;
      { const request = other; void request.body.id; }
      function nested(req) { void req.params.id; }
      let alias = request; alias = other; void alias.body.id;
      request.query.written = 'literal';
    });
  ` });
  assert.deepEqual(output.sources.map(({ expression }) => expression), ['request.query.kept']);
  assert.deepEqual(output.findings, []);
});

test('preserves distinct occurrences and labels the legacy req heuristic as unverified', () => {
  const fixture = { 'app.js': `
    const api = require('express')();
    api.get('/fixture', (incoming) => { void incoming.query.x; void incoming.query.x; });
    function legacy(req) { void req.body.x; }
    const local = { get(path, handler) {} };
    local.get('/unresolved', (renamed) => { void renamed.query.x; });
  ` };
  const { output, context } = analyze(fixture);
  assert.deepEqual(output, analyze(fixture).output);
  assert.deepEqual(output.sources.map(({ expression }) => expression),
    ['incoming.query.x', 'incoming.query.x', 'req.body.x']);
  assert.equal(new Set(output.sources.map(({ id }) => id)).size, 3);
  assert.equal(context.getSourceDetails(output.sources[2].id).trust, 'legacy-unverified');
  assert.equal(context.getSourceDetails('missing'), null);
});

test('records one source when the same handler is registered on multiple routes', () => {
  const { output, context } = analyze({ 'app.js': `
    import { exec } from 'node:child_process';
    const server = require('express')();
    function handler(incoming, response) { exec(incoming.query.id); }
    server.get('/first', handler);
    server.get('/second', handler);
  ` });
  const routeIds = output.routes.map(({ id }) => id);
  assert.equal(output.sources.length, 1);
  assert.deepEqual(context.getSourceDetails(output.sources[0].id).registeredRouteIds, routeIds);
  assert.equal(output.findings.length, 1);
  assert.deepEqual(output.findings[0].routeIds, routeIds);
  assert.equal(output.findings[0].route, null);
});
