const assert = require('node:assert/strict');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { createAnalysisContext } = require('../model/analysisContext');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { createRuleRegistry } = require('../rules/ruleRegistry');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function analyze(source) {
  const parsed = parseSource('app.js', source);
  assert.ok(parsed.ast, parsed.error?.message);
  const parsedFiles = [parsed];
  const model = buildProgramModel(parsedFiles);
  const taintResult = analyzeTaint(model);
  const context = createAnalysisContext({ programModel: model, parsedFiles, taintResult });
  model.findings = buildInternalFindings(model, collectFindingCandidates(model, taintResult, parsedFiles));
  const output = model.toOutput(IMPLEMENTED_RULE_IDS);
  const sinks = output.sinks.map((sink) => ({
    ...sink,
    signature: context.getSinkDetails(sink.id).signature,
    taint: context.getSinkTaint(sink.id)
  }));
  return { context, output, model, sinks };
}

test('requires process provenance for local lookalikes and reports aliased builtin calls', () => {
  const { output, sinks } = analyze(`
    import { exec as launch } from 'node:child_process';
    launch(req.query.real);
    function unrelated(launch) { launch(req.query.shadowed); }
    function exec(value) { return value; }
    exec(req.query.local);
    spawn(req.query.unknown);
  `);
  assert.equal(sinks.length, 1);
  assert.equal(sinks[0].signature.api.module, 'child_process');
  assert.deepEqual(output.findings.map(({ type, source }) => [type, source]),
    [['COMMAND_INJECTION', 'req.query.real']]);
});

test('reports the verified statement role in PostgreSQL options without tainting bound values', () => {
  const { output } = analyze(`
    import { Client } from 'pg';
    const client = new Client();
    client.query({ text: req.query.statement, values: [req.query.bound] });
    client.query({ text: 'SELECT $1', values: [req.query.bound] });
  `);
  assert.deepEqual(output.findings.map(({ type, source }) => [type, source]),
    [['SQL_INJECTION', 'req.query.statement']]);
  assert.match(output.findings[0].evidence, /untrusted statement text/);
});

test('resolves SQL instance methods and separates query text from bound values', () => {
  const { output, sinks } = analyze(`
    const { createPool } = require('mysql2');
    const pool = createPool({});
    pool.query('SELECT ?', [req.query.bound]);
    pool.query('SELECT ' + req.query.text, []);
    const { Client } = require('pg');
    const client = new Client();
    client.query({ text: 'SELECT ' + req.query.object, values: [req.query.value] });
    client.query({ text: 'SELECT $1', values: [req.query.safe] });
  `);
  assert.deepEqual(sinks.map(({ signature }) => [signature.api.module, signature.method, signature.calleeForm]), [
    ['mysql2', 'query', 'instance-member'], ['mysql2', 'query', 'instance-member'],
    ['pg', 'query', 'instance-member'], ['pg', 'query', 'instance-member']
  ]);
  assert.deepEqual(sinks[2].signature.roles.map(({ role, index, propertyPath }) => [role, index, propertyPath]), [
    ['query-text', 0, ['text']], ['bound-values', 0, ['values']]
  ]);
  assert.equal(sinks[0].taint.isTainted, false);
  assert.equal(sinks[3].taint.isTainted, false);
  assert.deepEqual(output.findings.map(({ source }) => source), ['req.query.text', 'req.query.object']);
});

test('models shell commands, executable arguments and dynamic code as separate roles', () => {
  const { output, sinks } = analyze(`
    import { exec as invoke } from 'node:child_process';
    import * as child from 'node:child_process';
    import { runInContext as compile } from 'node:vm';
    invoke(req.query.command);
    child.spawn('example', [req.query.argument], { shell: false });
    child.execFile('example', [req.query.shellArgument], { shell: true });
    compile(req.query.source, {});
    new Function(req.query.parameter, req.query.body);
  `);
  assert.deepEqual(sinks.map(({ signature }) => [signature.method, signature.invocation]), [
    ['exec', 'CallExpression'], ['spawn', 'CallExpression'], ['execFile', 'CallExpression'],
    ['runInContext', 'CallExpression'], ['Function', 'NewExpression']
  ]);
  assert.equal(sinks[0].signature.calleeForm, 'imported-alias');
  assert.deepEqual(sinks.slice(0, 3).map(({ signature }) => signature.shellMode), ['shell', 'direct', 'shell']);
  assert.deepEqual(sinks[1].signature.roles.map(({ role, index }) => [role, index]),
    [['executable', 0], ['executable-arguments', 1], ['shell-option', 2]]);
  assert.equal(sinks[1].taint.isTainted, false);
  assert.equal(sinks[2].taint.roles.find(({ role }) => role === 'executable-arguments').isTainted, true);
  assert.deepEqual(sinks[4].signature.roles.map(({ index, role }) => [index, role]), [[1, 'executable-code']]);
  assert.deepEqual(output.findings.map(({ type, source }) => [type, source]),
    [['COMMAND_INJECTION', 'req.query.command'], ['CODE_EXECUTION', 'req.query.body']]);
});

test('extracts filesystem and outbound HTTP destinations with per-property taint inputs', () => {
  const { output, sinks } = analyze(`
    import { rename as move } from 'node:fs/promises';
    const fs = require('node:fs');
    const http = require('node:https');
    const axios = require('axios');
    const { request } = require('undici');
    move(req.query.from, req.query.to);
    fs.writeFile('/fixture', req.body.content);
    http.request({ hostname: req.query.host, headers: { fixture: req.query.header } });
    axios.post(req.query.url, req.body.data);
    axios({ url: req.query.configured, data: req.body.data });
    request(req.query.remote);
    fetch(req.query.global);
  `);
  assert.deepEqual(sinks.map(({ type }) => type),
    ['FILESYSTEM', 'FILESYSTEM', 'HTTP_REQUEST', 'HTTP_REQUEST', 'HTTP_REQUEST', 'HTTP_REQUEST', 'HTTP_REQUEST']);
  assert.deepEqual(sinks[0].taint.roles.map(({ role, index, isTainted }) => [role, index, isTainted]),
    [['filesystem-path', 0, true], ['destination-path', 1, true]]);
  assert.equal(sinks[1].taint.isTainted, false);
  assert.deepEqual(sinks[2].taint.roles.map(({ role, propertyPath }) => [role, propertyPath]),
    [['destination-option', ['hostname']]]);
  assert.deepEqual(sinks[2].taint.sourceIds, [output.sources.find(({ expression }) => expression === 'req.query.host').id]);
  assert.deepEqual(sinks[4].taint.roles.map(({ propertyPath }) => propertyPath), [['url']]);
  assert.deepEqual(output.findings.map(({ type, source }) => [type, source]), [
    ['PATH_TRAVERSAL', 'req.query.from'], ['PATH_TRAVERSAL', 'req.query.to'],
    ['SSRF', 'req.query.host'], ['SSRF', 'req.query.url'], ['SSRF', 'req.query.configured'],
    ['SSRF', 'req.query.remote'], ['SSRF', 'req.query.global']
  ]);
});

test('recognizes a proven Express response and requires explicit or template-dependent HTML context', () => {
  const { output, sinks, model, context } = analyze(`
    const server = require('express')();
    server.get('/fixture', (request, response) => {
      const reply = response;
      reply.redirect(302, request.query.destination);
      reply.send(request.query.body);
      reply.type('html').send(request.query.html);
      reply.render('fixture', { item: request.query.item });
      { const reply = { redirect() {} }; reply.redirect(request.query.local); }
    });
  `);
  assert.deepEqual(sinks.map(({ type, signature }) => [type, signature.htmlContext]),
    [['HTTP_REDIRECT', undefined], ['HTML_RESPONSE', 'explicit-html'], ['HTML_RESPONSE', 'template-dependent']]);
  assert.ok(sinks.every(({ functionId, signature }) => functionId === output.functions[0].id &&
    signature.api.kind === 'framework'));
  assert.equal(context.getSinkProvenance(sinks[0].id).module, 'express');
  assert.deepEqual(sinks[0].signature.roles.map(({ role, index }) => [role, index]),
    [['status', 0], ['redirect-destination', 1]]);
  assert.deepEqual(output.findings.map(({ type, source }) => [type, source]),
    [['OPEN_REDIRECT', 'request.query.destination'], ['XSS', 'request.query.html']]);

  const registry = createRuleRegistry([{
    id: 'OPEN_REDIRECT', detectionMethod: 'TAINT', requires: ['taintResult'],
    run(input) {
      const sink = input.getEntity(sinks[0].id);
      const [result] = input.getSinkTaint(sink.id).roles;
      const [flow] = result.paths;
      return [{
        sourceId: flow.sourceId, sinkId: sink.id,
        nodeIds: [flow.sourceId, ...flow.relationships.map(({ to }) => to)],
        routeIds: input.getRouteIdsForFlow(flow.sourceId, sink.id),
        title: 'Synthetic sink role evidence', evidence: 'A test verified the selected argument.',
        severity: 'LOW', confidence: 'LOW'
      }];
    }
  }]);
  model.findings = buildInternalFindings(model, registry.execute(context));
  const synthetic = model.toOutput(['OPEN_REDIRECT']);
  assert.equal(synthetic.findings[0].sink, 'reply.redirect');
  assert.deepEqual(synthetic.findings[0].routeIds, [output.routes[0].id]);
});

test('resolves MongoDB and Mongoose receivers and restricts NoSQL detection to the filter', () => {
  const { output, sinks } = analyze(`
    const { MongoClient } = require('mongodb');
    const client = new MongoClient('fixture');
    const collection = client.db('fixture').collection('documents');
    const mongoose = require('mongoose');
    const model = mongoose.model('Fixture', {});
    collection.findOne(req.body.filter);
    model.updateOne({ key: 'fixed' }, req.body.update);
  `);
  assert.deepEqual(sinks.map(({ signature }) => [signature.api.module, signature.api.instance]),
    [['mongodb', 'mongo-collection'], ['mongoose', 'mongoose-model']]);
  assert.deepEqual(sinks[1].signature.roles.map(({ role, index }) => [role, index]),
    [['query-filter', 0], ['record-fields', 1]]);
  assert.equal(sinks[0].taint.isTainted, true);
  assert.deepEqual(sinks[1].taint.roles.map(({ role, isTainted }) => [role, isTainted]),
    [['query-filter', false], ['record-fields', true]]);
  assert.deepEqual(output.findings.map(({ type, source }) => [type, source]),
    [['NOSQL_INJECTION', 'req.body.filter']]);
});

test('does not give unrelated, shadowed, reassigned or unknown calls API signatures', () => {
  const input = `
    const { exec } = require('unrelated-library');
    const local = { query() {}, find() {}, redirect() {}, send() {} };
    const fs = require('node:fs');
    let runner = require('node:child_process');
    if (flag) runner = local;
    function sample(fs) { fs.readFile('fixture'); }
    const unknown = getService();
    exec(); local.query(); local.find(); local.redirect(); local.send();
    runner.exec(); unknown.readFile();
    fs.readFile('fixture'); fs.readFile('fixture');
  `;
  const { output, sinks } = analyze(input);
  assert.deepEqual(output, analyze(input).output);
  assert.deepEqual(sinks.map(({ id, signature }) => [id, signature.method]),
    [['sink_001', 'readFile'], ['sink_002', 'readFile']]);
  assert.equal(sinks[0].line, sinks[1].line);
  assert.deepEqual(output.findings, []);
});
