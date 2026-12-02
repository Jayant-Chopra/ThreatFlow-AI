const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { analyzeProject, analyzeProjectWithVulnerabilityContext, selectEvidenceContext } = require('../analyzer');

const warmups = 3;
const samples = 9;
const bytes = (value) => Buffer.byteLength(JSON.stringify(value));
const median = (values) => Number(values.sort((a, b) => a - b)[Math.floor(values.length / 2)].toFixed(3));

function measure(run) {
  const timings = [];
  let result;
  for (let index = 0; index < warmups + samples; index++) {
    const start = performance.now();
    result = run();
    if (index >= warmups) timings.push(performance.now() - start);
  }
  return { medianMs: median(timings), result };
}

function sourceBytes(directory) {
  return fs.readdirSync(directory, { withFileTypes: true }).reduce((total, entry) => {
    const name = path.join(directory, entry.name);
    return total + (entry.isDirectory() ? sourceBytes(name) : entry.name.endsWith('.js') ? fs.statSync(name).size : 0);
  }, 0);
}

function benchmark(name, directory) {
  const normal = measure(() => analyzeProject(directory));
  const optIn = measure(() => analyzeProjectWithVulnerabilityContext(directory));
  const scan = optIn.result;
  assert.deepEqual(scan.output, normal.result);
  assert.equal(scan.output.coverage.enabledRuleIds.length, 20);
  const findingIds = scan.output.findings.slice(0, 8).map(({ id }) => id);
  const detail = (ids) => measure(() => selectEvidenceContext(scan, { purpose: 'explanation', findingIds: ids }));
  const single = detail(findingIds.slice(0, 1));
  const multiple = detail(findingIds);
  const capped = measure(() => selectEvidenceContext(scan, { purpose: 'report', limits: { maxFindings: 1, maxEvidenceItems: 0 } }));
  assert.notEqual(capped.result.status, 'unavailable');
  const items = Object.values(scan.evidenceByFinding).flat();
  const itemBytes = items.reduce((total, item) => total + bytes(item), 0);
  assert.ok(itemBytes <= 32 * 1024);
  console.log(JSON.stringify({ name, files: scan.output.files.length, sourceBytes: sourceBytes(directory),
    findings: scan.output.findings.length, evidenceAssociations: items.length, uniqueEvidence: new Set(items.map(({ id }) => id)).size,
    evidenceItemBytes: itemBytes, evidenceMapBytes: bytes(scan.evidenceByFinding), normalMs: normal.medianMs, optInMs: optIn.medianMs,
    singleMs: single.medianMs, multipleMs: multiple.medianMs, cappedMs: capped.medianMs }));
}

if (require.main === module) {
  const parent = path.join(__dirname, 'fixtures');
  const temp = fs.mkdtempSync(path.join(__dirname, '.phase7-benchmark-'));
  const file = path.join(temp, 'app.js');
  try {
    console.log(JSON.stringify({ node: process.version, platform: process.platform, arch: process.arch, warmups, samples }));
    benchmark('mixed-twenty', path.join(parent, 'phase6-mixed-vulnerable'));
    fs.writeFileSync(file, Array.from({ length: 180 }, (_, index) => `eval(req.query.field${index});`).join('\n'));
    benchmark('many-findings', temp);
    fs.writeFileSync(file, `/* ${'x'.repeat(300 * 1024)} */\neval(req.query.value);`);
    benchmark('oversized-source', temp);
  } finally {
    if (fs.existsSync(file)) fs.unlinkSync(file);
    fs.rmdirSync(temp);
  }
}
