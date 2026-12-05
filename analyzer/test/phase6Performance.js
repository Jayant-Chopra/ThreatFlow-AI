const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { spawnSync } = require('node:child_process');
const { parseSource } = require('../parser');
const { buildProgramModel } = require('../model/programModel');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { collectFindingCandidates } = require('../analyzer');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

const fixture = path.join(__dirname, 'fixtures', 'phase6-mixed-vulnerable');
const scanner = path.join(__dirname, '../scanner.js');
const source = fs.readFileSync(path.join(fixture, 'advanced.js'), 'utf8');
const median = (samples) => Number(samples.sort((a, b) => a - b)[3].toFixed(2));

function measure(run) {
  const times = [];
  const rss = [];
  for (let index = 0; index < 10; index++) {
    const start = performance.now();
    run();
    const elapsed = performance.now() - start;
    if (index >= 3) {
      times.push(elapsed);
      rss.push(process.memoryUsage().rss / 1024 ** 2);
    }
  }
  return { medianMs: median(times), medianParentRssMiB: median(rss) };
}

const cli = measure(() => {
  const run = spawnSync(process.execPath, [scanner, fixture], { encoding: 'utf8', timeout: 30000 });
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).summary.findingsFound, 20);
});
const files = 64;
const inProcess = measure(() => {
  const parsed = Array.from({ length: files }, (_, index) => parseSource(`fixture${index}.js`, source));
  const model = buildProgramModel(parsed);
  const taint = analyzeTaint(model);
  assert.deepEqual(model.diagnostics, []);
  assert.deepEqual(taint.diagnostics ?? [], []);
  assert.equal(collectFindingCandidates(model, taint, parsed).length, files * 5);
});
const cliBytes = fs.readdirSync(fixture).reduce((sum, name) => sum + fs.statSync(path.join(fixture, name)).size, 0);
console.log(JSON.stringify({ node: process.version, platform: process.platform, arch: process.arch,
  enabled: IMPLEMENTED_RULE_IDS.length, warmups: 3, samples: 7,
  cli: { files: fs.readdirSync(fixture).length, bytes: cliBytes, ...cli },
  inProcess: { files, bytes: Buffer.byteLength(source) * files, ...inProcess } }));
