const assert = require('node:assert/strict');
const test = require('node:test');
const { collectFindingCandidates } = require('../analyzer');
const { createAnalysisContext } = require('../model/analysisContext');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function analyze(lines) {
  const parsedFiles = [parseSource('local.js', "import { exec } from 'node:child_process'; " + lines.join('\n'))];
  const model = buildProgramModel(parsedFiles);
  const taintResult = analyzeTaint(model);
  const context = createAnalysisContext({ programModel: model, parsedFiles, taintResult });
  model.findings = buildInternalFindings(model, collectFindingCandidates(model, taintResult, parsedFiles));
  return { context, output: model.toOutput(IMPLEMENTED_RULE_IDS) };
}

const locations = (output) => output.findings.map(({ line, source }) => [line, source]);

test('tracks chained assignments by binding and does not taint earlier or shadowed uses', () => {
  const { output, context } = analyze([
    "let a = 'safe'; var b;",
    'exec(a);',
    'a = b = req.query.first;',
    'const chain = a;',
    'exec(chain);',
    "{ let a = 'local'; exec(a); }",
    'function other() { const chain = req.body.other; exec(chain); }'
  ]);
  assert.deepEqual(locations(output), [[5, 'req.query.first'], [7, 'req.body.other']]);
  const base = output.variables.find(({ name, line }) => name === 'a' && line === 1);
  const write = output.variables.find(({ name, line }) => name === 'a' && line === 3);
  assert.equal(context.getBindingDetails(write.id).bindingId, base.id);
  assert.notEqual(base.id, write.id);
  assert.equal(context.getSinkTaint(output.sinks[0].id).isTainted, false);
});

test('keeps statement-order overwrites local and retains taint at joins with a possible tainted branch', () => {
  const { output } = analyze([
    'let value = req.query.first;',
    'exec(value);',
    "value = 'constant';",
    'exec(value);',
    'value = req.query.second;',
    "if (flag) { value = 'constant'; }",
    'exec(value);',
    "if (flag) { value = 'first'; } else { value = 'second'; }",
    'exec(value);',
    'var redeclared = req.query.third;',
    "var redeclared = 'constant';",
    'exec(redeclared);'
  ]);
  assert.deepEqual(locations(output), [[2, 'req.query.first'], [7, 'req.query.second']]);
});

test('preserves operation provenance across conditional values and compound assignments', () => {
  const { output } = analyze([
    'const first = req.query.first; const second = req.query.second;',
    "const sql = flag ? 'SELECT ' + first : second;",
    'db.query(sql);',
    'const template = flag && `SELECT ${second}`;',
    'db.query(template);',
    "let append = 'SELECT ';",
    'append += first;',
    'db.query(append);',
    "append = 'constant';",
    'db.query(append);'
  ]);
  assert.deepEqual(locations(output), [[3, 'req.query.first'], [5, 'req.query.second'], [8, 'req.query.first']]);
  assert.match(output.findings[1].evidence, /template literal/);
});

test('keeps nested object and array fields independent across aliases and overwrites', () => {
  const { output } = analyze([
    "const state = { detail: { dirty: req.query.first, clean: 'constant' } };",
    'const alias = state.detail;',
    'exec(alias.clean);',
    'exec(state.detail.dirty);',
    'alias.dirty = req.query.second;',
    'exec(state.detail.dirty);',
    "state.detail.dirty = 'constant';",
    'exec(alias.dirty);',
    "const args = ['constant', req.query.third];",
    'exec(args[0]); exec(args[1]);'
  ]);
  assert.deepEqual(locations(output), [[4, 'req.query.first'], [6, 'req.query.second'], [10, 'req.query.third']]);
  for (const line of [3, 8]) {
    const sink = output.sinks.find((item) => item.line === line);
    const taintedVariables = output.findings.flatMap(({ flow }) => flow.nodeIds.slice(1, -1));
    assert.ok(output.relationships.every(({ from, to }) => to !== sink.id || !taintedVariables.includes(from)));
  }
});

test('uses the receiver evaluated before the right side of a property assignment', () => {
  const { output } = analyze([
    "const first = { value: 'first' }; const second = { value: 'second' };",
    'let target = first;',
    'target.value = (target = second, req.query.value);',
    'exec(first.value);',
    'exec(second.value);'
  ]);
  assert.deepEqual(locations(output), [[4, 'req.query.value']]);
});

test('tracks object and array destructuring, including assignment to existing bindings', () => {
  const { output } = analyze([
    "const original = { nested: { a: req.body.first, b: 'constant' }, pair: ['constant', req.body.second] };",
    'const { nested: { a: picked, b: safe }, pair } = original;',
    'const [indexZero, indexOne] = pair;',
    'let assigned;',
    '({ a: assigned } = original.nested);',
    'exec(picked); exec(safe);',
    'exec(indexZero); exec(indexOne);',
    'exec(assigned);'
  ]);
  assert.deepEqual(locations(output), [[6, 'req.body.first'], [7, 'req.body.second'], [8, 'req.body.first']]);
});

test('unions dynamic fields conservatively without treating the key itself as the returned value', () => {
  const { output } = analyze([
    "const data = { a: 'constant', b: req.query.value };",
    'exec(data[unknownKey]);',
    "data[unknownKey] = 'constant';",
    'exec(data.b);',
    'data[unknownKey] = req.query.wildcard;',
    'exec(data.a);',
    "const clean = { a: 'constant', b: 'constant' };",
    'exec(clean[req.query.key]);'
  ]);
  assert.deepEqual(locations(output), [[2, 'req.query.value'], [4, 'req.query.value'], [6, 'req.query.wildcard']]);
});

test('does not treat writes inside unsupported control or a closure as an unconditional safe overwrite', () => {
  const { output } = analyze([
    'let value;',
    "try { value = req.query.first; mayThrow(); value = 'constant'; } catch {}",
    'exec(value);',
    "while (flag) { value = 'constant'; }",
    'exec(value);',
    "function later() { value = 'constant'; }",
    'exec(value);'
  ]);
  assert.deepEqual(locations(output), [[3, 'req.query.first'], [5, 'req.query.first'], [7, 'req.query.first']]);
});

test('exposes deterministic binding and expression facts and preserves valid relationship references', () => {
  const source = [
    'const record = {',
    '  value: req.query.first',
    '};',
    'exec(record.value);'
  ];
  const { output, context } = analyze(source);
  assert.deepEqual(output, analyze(source).output);
  const call = context.getParsedFile('local.js').ast.program.body[2].expression;
  const info = context.getExpressionDetails('local.js', call.arguments[0]);
  assert.deepEqual([info.file, info.line, info.column], ['local.js', 4, 6]);
  const [id] = info.variableIds;
  assert.equal(context.getEntity(id).name, 'record.value');
  assert.deepEqual(context.getBindingDetails(id), {
    bindingId: output.variables[0].id, kind: 'PROPERTY', file: 'local.js', line: 2, column: 3
  });
  assert.equal(Object.isFrozen(info.variableIds), true);
  const flow = output.findings[0].flow;
  assert.ok(flow.nodeIds.slice(1).every((to, index) =>
    output.relationships.some(({ from, to: end }) => from === flow.nodeIds[index] && end === to)));
});
