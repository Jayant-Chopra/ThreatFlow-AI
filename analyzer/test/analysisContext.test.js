const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const traverse = require('@babel/traverse').default;
const { buildProgramModel } = require('../model/programModel');
const { createAnalysisContext } = require('../model/analysisContext');
const { parseDiscoveredFiles } = require('../parser');
const { createRuleRegistry } = require('../rules/ruleRegistry');
const { scanProject } = require('../scanner');
const { analyzeTaint } = require('../taint/taintAnalyzer');

function fixtureInputs(name) {
  const directory = path.join(__dirname, 'fixtures', name);
  const parsedFiles = parseDiscoveredFiles(scanProject(directory));
  const programModel = buildProgramModel(parsedFiles, { name, path: directory });
  return { programModel, parsedFiles, taintResult: analyzeTaint(programModel) };
}

test('indexes existing model entities, ASTs and evidence without reparsing or recomputing taint', () => {
  const inputs = fixtureInputs('pipeline-vulnerable');
  const context = createAnalysisContext(inputs);
  const model = context.programModel;
  assert.equal(context.coverage.status, 'COMPLETE');
  assert.equal(context.discoveredFiles, model.files);
  assert.equal(context.getFile('app.js'), model.files[0]);
  assert.equal(context.getParsedFile('app.js'), context.parsedFiles[0]);
  assert.deepEqual(context.parsedFiles[0].ast, structuredClone(inputs.parsedFiles[0].ast));
  let visitedCalls = 0;
  traverse(context.parsedFiles[0].ast, { CallExpression() { visitedCalls += 1; } });
  assert.ok(visitedCalls > 0);
  assert.deepEqual(context.taintResult, inputs.taintResult);
  assert.deepEqual(model.relationships, inputs.programModel.relationships);
  for (const collection of [model.routes, model.functions, model.variables, model.sources, model.sinks]) {
    for (const entity of collection) {
      assert.equal(context.getEntity(entity.id), entity);
    }
  }
  const [sink] = model.sinks;
  const [source] = model.sources;
  assert.equal(context.getSinkTaint(sink.id), context.taintResult.sinks[0]);
  assert.ok(context.getSinkDetails(sink.id).arguments.length > 0);
  assert.ok(model.variables.some(({ id }) => context.getVariableValues(id)?.length > 0));
  assert.deepEqual(context.getRouteIdsForFlow(source.id, sink.id), [model.routes[0].id]);
  assert.equal(Object.hasOwn(model.project, 'path'), false);
});

test('distinguishes unavailable analysis from empty analysis and unknown lookups', () => {
  const programModel = buildProgramModel([]);
  const unavailable = createAnalysisContext({ programModel });
  assert.equal(unavailable.parsedFiles, null);
  assert.equal(unavailable.taintResult, null);
  const empty = createAnalysisContext({ programModel, parsedFiles: [], taintResult: analyzeTaint(programModel) });
  assert.deepEqual(empty.parsedFiles, []);
  assert.deepEqual(empty.taintResult, { sinks: [] });
  assert.deepEqual(empty.diagnostics, []);
  for (const lookup of ['getFile', 'getParsedFile', 'getEntity', 'getSinkTaint', 'getSinkDetails', 'getVariableValues']) {
    assert.equal(empty[lookup]('unknown'), null);
  }
  assert.deepEqual(empty.getRouteIdsForFlow('unknown', 'unknown'), []);
});

test('keeps failed files and safe diagnostics while exposing only successfully parsed ASTs', () => {
  const inputs = fixtureInputs('pipeline-malformed');
  const context = createAnalysisContext(inputs);
  assert.equal(context.coverage.status, 'PARTIAL');
  assert.deepEqual(context.discoveredFiles.map(({ path, status }) => [path, status]), [
    ['broken.js', 'FAILED'], ['valid.js', 'PARSED']
  ]);
  assert.equal(context.getParsedFile('broken.js'), null);
  assert.deepEqual(context.parsedFiles.map(({ file }) => file), ['valid.js']);
  assert.deepEqual(Object.keys(context.getParsedFile('valid.js')).sort(), ['ast', 'file']);
  assert.deepEqual(context.diagnostics, inputs.programModel.diagnostics);
  assert.equal(context.diagnostics[0].code, 'PARSE_ERROR');
  assert.deepEqual(Object.keys(context.diagnostics[0]).sort(), ['code', 'file', 'message']);
  assert.ok(context.taintResult.sinks.length > 0);
});

test('shares one immutable context across registered rules without freezing the producer state', () => {
  const inputs = fixtureInputs('pipeline-vulnerable');
  const context = createAnalysisContext(inputs);
  const seen = [];
  const registry = createRuleRegistry([
    {
      id: 'SQL_INJECTION', detectionMethod: 'TAINT', requires: ['taintResult'],
      run(analysis) {
        seen.push(analysis);
        assert.throws(() => analysis.programModel.relationships.pop(), TypeError);
        assert.throws(() => analysis.taintResult.sinks[0].arguments.pop(), TypeError);
        assert.throws(() => analysis.parsedFiles[0].ast.program.body.pop(), TypeError);
        return [];
      }
    },
    {
      id: 'DISABLED_TLS_VERIFICATION', detectionMethod: 'CONFIGURATION', requires: ['parsedFiles'],
      run(analysis) { seen.push(analysis); return []; }
    }
  ]);
  assert.deepEqual(registry.execute(context), []);
  assert.equal(seen.length, 2);
  assert.ok(seen.every((analysis) => analysis === context));
  assert.equal(Object.isFrozen(inputs.programModel.relationships), false);
  assert.equal(Object.isFrozen(inputs.parsedFiles[0].ast.program.body), false);
  assert.equal(Object.isFrozen(inputs.taintResult.sinks[0].arguments), false);
  inputs.programModel.files[0].status = 'FAILED';
  assert.equal(context.getFile('app.js').status, 'PARSED');
});
