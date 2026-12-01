const assert = require('node:assert/strict');
const test = require('node:test');
const traverse = require('@babel/traverse').default;
const { createAnalysisContext } = require('../model/analysisContext');
const { buildProgramModel } = require('../model/programModel');
const { parseDiscoveredFiles, parseSource } = require('../parser');
const { scanProject } = require('../scanner');
const path = require('node:path');

function analyze(files) {
  const parsedFiles = Object.entries(files).map(([file, source]) => parseSource(file, source));
  assert.ok(parsedFiles.every(({ ast }) => ast));
  const programModel = buildProgramModel(parsedFiles);
  return createAnalysisContext({ programModel, parsedFiles });
}

function calls(context, file, names) {
  const origins = [];
  traverse(context.getParsedFile(file).ast, {
    CallExpression({ node }) {
      const name = node.callee.name ?? node.callee.object?.name;
      if (names.includes(name)) {
        origins.push(context.getApiProvenance(file, node));
      }
    }
  });
  return origins;
}

const originsOf = (records) => records.map(({ kind, module, memberPath }) => [kind, module, memberPath]);

test('resolves CommonJS module members, destructuring, aliases and straight-line assignment', () => {
  const context = analyze({ 'app.js': `
    const cp = require('node:child_process');
    const { exec: imported } = require('child_process');
    const alias = cp.exec;
    let assigned;
    assigned = imported;
    cp['exec'](); imported(); alias(); assigned();
  ` });
  const origins = calls(context, 'app.js', ['cp', 'imported', 'alias', 'assigned']);
  assert.deepEqual(originsOf(origins), Array.from({ length: 4 }, () => ['builtin', 'child_process', ['exec']]));
  assert.equal(origins[0].specifier, 'node:child_process');
  assert.equal(origins[1].specifier, 'child_process');
  assert.ok(Object.isFrozen(origins[0].memberPath));
});

test('resolves ESM default, named, renamed and namespace bindings without loading packages', () => {
  const context = analyze({ 'app.js': `
    import appFactory from 'express';
    import { exec, spawn as launch } from 'node:child_process';
    import * as fileApi from 'node:fs/promises';
    appFactory(); exec(); launch(); fileApi.readFile();
  ` });
  assert.deepEqual(originsOf(calls(context, 'app.js', ['appFactory', 'exec', 'launch', 'fileApi'])), [
    ['package', 'express', ['default']],
    ['builtin', 'child_process', ['exec']],
    ['builtin', 'child_process', ['spawn']],
    ['builtin', 'fs/promises', ['readFile']]
  ]);
});

test('keeps shadowed and same-named local APIs separate from imported ones', () => {
  const context = analyze({ 'app.js': `
    import { exec } from 'node:child_process';
    exec();
    function byParameter(exec) { exec(); }
    function byLocal() { const exec = () => 0; exec(); }
    function byDeclaration() { function exec() {} exec(); }
    function shadowedLoader(require) {
      const local = require('node:child_process');
      local.exec();
    }
  ` });
  assert.deepEqual(calls(context, 'app.js', ['exec', 'local']).map(({ kind }) => kind),
    ['builtin', 'local-binding', 'local-binding', 'local-binding', 'unresolved']);
  assert.deepEqual(context.programModel.sinks.filter(({ name }) => name === 'exec')
    .map(({ id }) => context.getSinkProvenance(id).kind), ['builtin', 'local-binding', 'local-binding', 'local-binding']);
});

test('resolves scanned local CommonJS and ESM function exports and route handlers', () => {
  const fixture = {
    'routes/app.js': `
      const cjs = require('../handlers');
      const { extra: alias } = require('../handlers');
      const direct = require('../direct');
      import fallback, { named as renamed } from '../esm.js';
      import * as handlers from '../esm.js';
      app.get('/cjs', cjs.handle);
      app.get('/alias', alias);
      app.get('/direct', direct);
      app.get('/default', fallback);
      app.get('/renamed', renamed);
      app.get('/namespace', handlers.named);
      cjs.handle(); alias(); direct(); fallback(); renamed(); handlers.named();
    `,
    'handlers/index.js': 'function handle() {} exports.handle = handle; module.exports.extra = () => 1;',
    'direct.js': 'module.exports = function direct() {};',
    'esm.js': 'export default function fallback() {} const local = () => 1; export { local as named };'
  };
  const context = analyze(fixture);
  const callNames = ['cjs', 'alias', 'direct', 'fallback', 'renamed', 'handlers'];
  const origins = calls(context, 'routes/app.js', callNames);
  assert.deepEqual(origins, calls(analyze(fixture), 'routes/app.js', callNames));
  assert.deepEqual(origins.map(({ resolvedFile }) => resolvedFile),
    ['handlers/index.js', 'handlers/index.js', 'direct.js', 'esm.js', 'esm.js', 'esm.js']);
  const routeEdges = context.programModel.relationships.filter(({ type }) => type === 'ROUTE_TO_FUNCTION');
  assert.deepEqual(routeEdges.map(({ to }) => to), origins.map(({ functionId }) => functionId));
  assert.ok(origins.every(({ kind, functionId }) => kind === 'local-module' && context.getEntity(functionId)));
});

test('does not guess dynamic imports, unresolved aliases, mutated members, or out-of-scan files', () => {
  const context = analyze({
    'app.js': `
      const dynamic = require(target); dynamic.exec();
      const delayed = import('./inside.js'); delayed.exec();
      const unknown = require('node:phase32-unknown'); unknown.exec();
      const outside = require('../outside'); outside.exec();
      const excluded = require('./node_modules/phase32-test'); excluded.exec();
      const missing = require('./undiscovered'); missing.exec();
      const library = require('node:child_process'); library[key]();
      let ambiguous = library.exec; if (flag) ambiguous = alternative; ambiguous();
      const changed = require('node:child_process'); changed.exec = alternative; changed.exec();
      const local = require('./inside'); local.notExported();
    `,
    '../outside.js': 'exports.exec = () => 1;',
    'inside.js': 'exports.available = () => 1;'
  });
  const names = ['dynamic', 'delayed', 'unknown', 'outside', 'excluded', 'missing', 'library', 'ambiguous', 'changed', 'local'];
  const result = calls(context, 'app.js', names);
  assert.deepEqual(result.slice(0, 9).map(({ reason }) => reason), [
    'dynamic-require', 'dynamic-import', 'unsupported-module-specifier', 'outside-or-unavailable-local-module',
    'outside-or-unavailable-local-module', 'outside-or-unavailable-local-module', 'dynamic-member',
    'unknown-binding-value', 'cyclic-or-mutated-binding'
  ]);
  assert.equal(result[9].kind, 'local-module');
  assert.equal(result[9].functionId, null);
});

test('uses scanner discovery as the only local module inventory', () => {
  const scan = scanProject(path.join(__dirname, 'fixtures/scanner-project'));
  const parsedFiles = [
    ...parseDiscoveredFiles(scan),
    parseSource('probe.js', `
      const inside = require('./lib/nested');
      const vendor = require('./vendor/library');
      const generated = require('./generated/client');
      inside.run(); vendor.run(); generated.run();
    `)
  ];
  const context = createAnalysisContext({ programModel: buildProgramModel(parsedFiles), parsedFiles });
  const [inside, vendor, generated] = calls(context, 'probe.js', ['inside', 'vendor', 'generated']);
  assert.equal(inside.resolvedFile, 'lib/nested.js');
  assert.equal(vendor.kind, 'unresolved');
  assert.equal(generated.kind, 'unresolved');
});

test('does not claim a function target for ambiguous export writes or reassigned ESM bindings', () => {
  const context = analyze({
    'app.js': `
      const obj = require('./common');
      const spread = require('./spread');
      import { run as esm } from './esm.js';
      obj.run(); spread.run(); esm();
    `,
    'common.js': 'exports.run = () => 1; if (flag) exports.run = replacement;',
    'spread.js': 'module.exports = { run() {}, ...unknown };',
    'esm.js': 'export function run() {} run = alternative;'
  });
  const records = calls(context, 'app.js', ['obj', 'spread', 'esm']);
  assert.ok(records.every(({ kind, functionId }) => kind === 'local-module' && functionId === null));
});

test('bundled local command and SQL stubs have local provenance', () => {
  const parsedFiles = parseDiscoveredFiles(scanProject(path.join(__dirname, '../test-project')));
  const context = createAnalysisContext({ programModel: buildProgramModel(parsedFiles), parsedFiles });
  const stubs = context.programModel.sinks.filter(({ file, name }) =>
    file === 'controllers/userController.js' && ['db.query', 'exec'].includes(name));
  assert.equal(stubs.length, 2);
  assert.ok(stubs.every(({ id }) => context.getSinkProvenance(id)?.kind === 'local-binding'));
  assert.equal(context.getSinkProvenance('unknown'), null);
});
