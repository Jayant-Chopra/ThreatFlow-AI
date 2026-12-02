const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject, collectFindingCandidates } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { createAnalysisContext } = require('../model/analysisContext');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseSource } = require('../parser');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function build(files) {
  const parsedFiles = Object.entries(files).map(([file, source]) => parseSource(file, source));
  assert.ok(parsedFiles.every(({ ast }) => ast));
  return { parsedFiles, programModel: buildProgramModel(parsedFiles) };
}

function analyze(files) {
  const { parsedFiles, programModel } = build(files);
  const taintResult = analyzeTaint(programModel);
  programModel.diagnostics.push(...(taintResult.diagnostics ?? []));
  const context = createAnalysisContext({ parsedFiles, programModel, taintResult });
  programModel.findings = buildInternalFindings(programModel,
    collectFindingCandidates(programModel, taintResult, parsedFiles), 1, { requireVerifiedFlow: true });
  const output = programModel.toOutput(IMPLEMENTED_RULE_IDS);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  return { output, context };
}

test('integrates cross-file returns, call-site isolation, property flow, joins and scoped safety', () => {
  const files = {
    'app.js': [
      "import { copy } from './helper.js';",
      "import { exec } from 'node:child_process';",
      "import escape from 'escape-html';",
      'const input = { risky: req.query.left, constant: "fixed" };',
      'const { risky, constant } = input;',
      'exec(copy(constant));',
      'let value = copy(risky);',
      'if (condition) value = req.query.right;',
      'exec(value);',
      'eval(escape(value));',
      'value = "fixed";',
      'exec(value);'
    ].join('\n'),
    'helper.js': 'export function copy(input) { return input; }'
  };
  const { output, context } = analyze(files);
  assert.deepEqual(output, analyze(files).output);
  assert.deepEqual(output.findings.map(({ type, source }) => [type, source]), [
    ['COMMAND_INJECTION', 'req.query.left'], ['COMMAND_INJECTION', 'req.query.right'],
    ['CODE_EXECUTION', 'req.query.left'], ['CODE_EXECUTION', 'req.query.right']
  ]);
  const [safe, joined, encoded, overwritten] = output.sinks.map(({ id }) => context.getSinkTaint(id));
  assert.equal(safe.isTainted, false);
  assert.equal(overwritten.isTainted, false);
  assert.equal(joined.sourceIds.length, 2);
  assert.deepEqual(encoded.sourceIds, joined.sourceIds);
  assert.equal(encoded.roles[0].safety[0].context, 'html-text');
  assert.ok(Object.isFrozen(encoded.roles[0].safety));
  const left = joined.roles[0].paths.find(({ sourceId }) => sourceId === joined.sourceIds[0]);
  assert.ok(left.relationships.some(({ to }) => context.getBindingDetails(to)?.file === 'helper.js'));
});

test('walks actual edges, terminates on a graph cycle and rejects a missing final edge', () => {
  const { programModel: model } = build({ 'app.js': "import { exec } from 'node:child_process'; const a = req.query.value; const b = a; exec(b);" });
  const [a, b] = model.variables;
  model.relationships.push({ from: b.id, to: a.id, type: 'VARIABLE_TO_VARIABLE' });
  assert.equal(analyzeTaint(model).sinks[0].arguments[0].paths.length, 1);
  model.relationships = model.relationships.filter(({ to }) => to !== model.sinks[0].id);
  assert.equal(analyzeTaint(model).sinks[0].isTainted, false);
});

test('bounds branching path enumeration while deduplicating verified findings', () => {
  const lines = ["import { exec } from 'node:child_process'; const v0 = req.query.value;"];
  for (let i = 0; i < 13; i++) {
    lines.push(`const a${i} = v${i}; const b${i} = v${i};`,
      `const v${i + 1} = condition ? a${i} : b${i};`);
  }
  lines.push('exec(v13);');
  const { context, output } = analyze({ 'app.js': lines.join('\n') });
  assert.equal(context.coverage.status, 'PARTIAL');
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.equal(context.taintResult.diagnostics[0].code, 'RULE_INCOMPLETE');
  assert.equal(output.findings.length, 1);
  assert.equal(output.findings[0].source, 'req.query.value');
  const { paths } = context.getSinkTaint(output.sinks[0].id).arguments[0];
  assert.ok(paths.length > 1 && paths.length < 4096);
});

test('production scan retains verified findings and reports incomplete paths and opaque returns', (t) => {
  const root = fs.mkdtempSync(path.join(__dirname, '.taint-integration-'));
  t.after(() => {
    for (const file of ['deep.js', 'opaque.js', 'recursive.js', 'verified.js']) {
      fs.unlinkSync(path.join(root, file));
    }
    fs.rmdirSync(root);
  });
  const chain = Array.from({ length: 130 }, (_, index) => `const v${index + 1} = v${index};`);
  fs.writeFileSync(path.join(root, 'deep.js'), ["import { exec } from 'node:child_process'; const v0 = req.query.deep;", ...chain, 'exec(v130);'].join('\n'));
  fs.writeFileSync(path.join(root, 'opaque.js'), 'eval(opaque(req.query.unknown));');
  fs.writeFileSync(path.join(root, 'recursive.js'), 'function again(value) { return again(value); } again(req.query.loop);');
  fs.writeFileSync(path.join(root, 'verified.js'), "import { exec } from 'node:child_process'; exec(req.query.verified);");
  const output = analyzeProject(root);
  assert.deepEqual(output, analyzeProject(root));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.equal(output.coverage.status, 'PARTIAL');
  assert.deepEqual(output.diagnostics.map(({ file, code }) => [file, code]).sort(), [
    ['deep.js', 'RULE_INCOMPLETE'], ['opaque.js', 'RULE_INCOMPLETE'], ['recursive.js', 'CALL_ANALYSIS_LIMIT']
  ]);
  assert.deepEqual(output.findings.map(({ source }) => source), ['req.query.verified']);
});
