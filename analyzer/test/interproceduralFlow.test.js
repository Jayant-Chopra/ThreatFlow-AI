const assert = require('node:assert/strict');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { createAnalysisContext } = require('../model/analysisContext');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function analyze(files) {
  const parsedFiles = Object.entries(files).map(([file, source]) =>
    parseSource(file, source.includes('exec(') ? "import { exec } from 'node:child_process'; " + source : source));
  assert.ok(parsedFiles.every(({ ast }) => ast));
  const model = buildProgramModel(parsedFiles);
  const taint = analyzeTaint(model);
  const context = createAnalysisContext({ programModel: model, parsedFiles, taintResult: taint });
  model.findings = buildInternalFindings(model, collectFindingCandidates(model, taint, parsedFiles));
  return { context, output: model.toOutput(IMPLEMENTED_RULE_IDS) };
}

test('maps positional parameters without mixing a safe and a tainted call to the same sink', () => {
  const files = { 'app.js': [
    'function helper(first, second) { exec(first); exec(second); }',
    "helper('constant', req.query.right);",
    "helper(req.query.left, 'constant');",
    "helper('constant', 'constant');"
  ].join('\n') };
  const { context, output } = analyze(files);
  assert.deepEqual(output, analyze(files).output);
  assert.deepEqual(output.findings.map(({ sink, source }) => [sink, source]),
    [['exec', 'req.query.left'], ['exec', 'req.query.right']]);
  for (const finding of output.findings) {
    const parameter = context.getBindingDetails(finding.flow.nodeIds[1]);
    assert.equal(parameter.kind, 'PARAMETER');
    assert.equal(parameter.callSite.line, finding.source.endsWith('left') ? 3 : 2);
  }
  const body = context.getParsedFile('app.js').ast.program.body.slice(1);
  const safe = context.getCallDetails('app.js', body[3].expression)[0];
  assert.equal(safe.status, 'resolved');
  assert.ok(safe.parameterIds.every((id) => output.findings.every(({ flow }) => !flow.nodeIds.includes(id))));
});

test('tracks nested calls, scalar returns, simple aliases, and known constant-return helpers', () => {
  const { context, output } = analyze({ 'app.js': [
    'const inner = (input) => `SELECT ${input}`;',
    'const alias = inner;',
    'const outer = function (input) { return alias(input); };',
    'db.query(outer(req.query.value));',
    "db.query(outer('constant'));",
    "function fixed(value) { return 'constant'; }",
    'exec(fixed(req.query.ignored));',
    'exec(fixed(req.query.other));'
  ].join('\n') });
  assert.deepEqual(output.findings.map(({ type, line, source }) => [type, line, source]),
    [['SQL_INJECTION', 4, 'req.query.value']]);
  assert.match(output.findings[0].evidence, /template literal/);
  const body = context.getParsedFile('app.js').ast.program.body.slice(1);
  assert.equal(context.getCallDetails('app.js', body[6].expression.arguments[0])[0].status, 'constant-summary');
  assert.equal(context.getCallDetails('app.js', body[7].expression.arguments[0])[0].status, 'constant-summary');
});

test('tracks an identifiable object method and leaves mutated or escaped receivers unresolved', () => {
  const { context, output } = analyze({ 'app.js': [
    'const stable = { value(input) { return input; } };',
    'exec(stable.value(req.query.one));',
    'const escaped = { value(input) { return input; } };',
    'const alias = escaped; alias.value = other;',
    'exec(escaped.value(req.query.unknown));',
    'exec(unknown(req.query.unresolved));'
  ].join('\n') });
  assert.deepEqual(output.findings.map(({ line, source }) => [line, source]), [[2, 'req.query.one']]);
  const body = context.getParsedFile('app.js').ast.program.body.slice(1);
  for (const index of [5, 6]) {
    assert.equal(context.getCallDetails('app.js', body[index].expression.arguments[0])[0].status, 'unresolved');
  }
});

test('resolves CommonJS and ESM helper aliases and preserves cross-file locations and route references', () => {
  const { context, output } = analyze({
    'app.js': [
      "import { send as firstHelper } from './first.js';",
      "const { forward: secondHelper } = require('./second');",
      "const app = require('express')();",
      "app.get('/first', (request) => { firstHelper(request.query.left); });",
      "app.get('/second', (request) => { secondHelper(request.query.right); });",
      "app.get('/safe', () => { firstHelper('constant'); });"
    ].join('\n'),
    'first.js': 'export function send(value) { exec(value); }',
    'second.js': "const { send } = require('./first'); function forward(value) { send(value); } module.exports = { forward };"
  });
  assert.deepEqual(output.findings.map(({ file, route, source }) => [file, route, source]), [
    ['first.js', 'GET /first', 'request.query.left'],
    ['first.js', 'GET /second', 'request.query.right']
  ]);
  for (const finding of output.findings) {
    const { nodeIds, sinkId } = finding.flow;
    assert.equal(context.getEntity(sinkId).file, 'first.js');
    assert.ok(nodeIds.slice(1).every((to, index) =>
      output.relationships.some((edge) => edge.from === nodeIds[index] && edge.to === to)));
  }
});

test('leaves route IDs empty when the source belongs to an unregistered helper', () => {
  const { output } = analyze({ 'app.js': [
    "const app = require('express')();",
    'function read(req) { return req.query.value; }',
    "app.get('/fixture', (request) => { exec(read(request)); });"
  ].join('\n') });
  assert.equal(output.findings.length, 1);
  assert.deepEqual(output.findings[0].routeIds, []);
  assert.equal(output.findings[0].route, null);
});

test('returns verified values through cross-file aliases and leaves unsupported async calls unresolved', () => {
  const { context, output } = analyze({
    'app.js': [
      "import { select as alias, delayed } from './helper.js';",
      'exec(alias(req.query.value));',
      "exec(alias('constant'));",
      'exec(delayed(req.query.unknown));'
    ].join('\n'),
    'helper.js': [
      'export const select = (value) => value;',
      'export async function delayed(value) { return value; }'
    ].join('\n')
  });
  assert.deepEqual(output.findings.map(({ file, line, source }) => [file, line, source]),
    [['app.js', 2, 'req.query.value']]);
  const [, parameterId] = output.findings[0].flow.nodeIds;
  assert.equal(context.getEntity(parameterId).file, 'helper.js');
  const unsupported = context.getParsedFile('app.js').ast.program.body.slice(1)[3].expression.arguments[0];
  assert.equal(context.getCallDetails('app.js', unsupported)[0].status, 'unsupported');
});

test('returns partial coverage on recursion, mutual recursion and bounded depth with no invented return flow', () => {
  const chain = Array.from({ length: 12 }, (_, index) =>
    `function f${index}(value) { return ${index === 11 ? 'value' : `f${index + 1}(value)`}; }`);
  const { context, output } = analyze({ 'app.js': [
    'function recur(value) { return recur(value); }',
    'function first(value) { return second(value); }',
    'function second(value) { return first(value); }',
    'const named = function self(value) { return self(value); };',
    ...chain,
    'exec(recur(req.query.one)); exec(first(req.query.two)); exec(f0(req.query.three)); exec(named(req.query.four));'
  ].join('\n') });
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.deepEqual(output.diagnostics.map(({ file, code }) => [file, code]), [['app.js', 'CALL_ANALYSIS_LIMIT']]);
  assert.deepEqual(output.findings, []);
  const statements = context.getParsedFile('app.js').ast.program.body.slice(1);
  const recorded = statements.filter((node) => node.type === 'FunctionDeclaration' && node.id.name !== 'f11')
    .flatMap((node) => context.getCallDetails('app.js', node.body.body[0].argument) ?? []);
  assert.ok(recorded.some(({ reason }) => reason === 'recursion'));
  assert.ok(recorded.some(({ reason }) => reason === 'depth'));
  const selfCall = statements[3].declarations[0].init.body.body[0].argument;
  assert.ok(context.getCallDetails('app.js', selfCall).some(({ reason }) => reason === 'recursion'));
});

test('stops expanding call contexts at the scan-wide limit', () => {
  const { context, output } = analyze({ 'app.js': [
    'function pass(value) { return value; }',
    ...Array.from({ length: 130 }, () => "pass('constant');")
  ].join('\n') });
  assert.equal(output.coverage.status, 'PARTIAL');
  const calls = context.getParsedFile('app.js').ast.program.body.slice(1);
  const records = calls.map(({ expression }) => context.getCallDetails('app.js', expression)[0]);
  assert.equal(records.filter(({ status }) => status === 'resolved').length, 128);
  assert.deepEqual(records.slice(-2).map(({ reason }) => reason), ['contexts', 'contexts']);
});
