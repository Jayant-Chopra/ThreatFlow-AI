const assert = require('node:assert/strict');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');

test('advanced fixture analysis leaves runtime prototypes alone and never loads scanned dependencies', (t) => {
  const fixtureDependencies = new Set(['express', 'multer', 'js-yaml', 'js-yaml-js-types', 'mongoose']);
  const attempted = [];
  const load = Module._load;
  t.mock.method(Module, '_load', function (request, ...args) {
    if (fixtureDependencies.has(request)) {
      attempted.push(request);
      throw new Error('Static scan attempted to load a fixture dependency.');
    }
    return load.call(this, request, ...args);
  });
  const before = Object.getOwnPropertyDescriptors(Object.prototype);
  const scan = analyzeProject(path.join(__dirname, 'fixtures', 'phase6-mixed-vulnerable'));
  assert.equal(scan.findings.length, 20);
  assert.deepEqual(attempted, []);
  assert.deepEqual(Object.getOwnPropertyDescriptors(Object.prototype), before);
});
