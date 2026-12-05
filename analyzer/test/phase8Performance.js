const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { analyzeProject, analyzeProjectWithVulnerabilityContext, selectEvidenceContext } = require('../analyzer');

function measure(run) {
  for (let index = 0; index < 2; index++) run();
  const times = [];
  for (let index = 0; index < 5; index++) {
    const start = performance.now();
    run();
    times.push(performance.now() - start);
  }
  return Number(times.sort((left, right) => left - right)[2].toFixed(2));
}

console.log(JSON.stringify({ node: process.version, platform: process.platform, arch: process.arch, warmups: 2, samples: 5 }));
const seed = path.join(__dirname, 'fixtures', 'phase6-mixed-vulnerable');
for (const size of [5, 32, 64, 128, 256]) {
  const root = fs.mkdtempSync(path.join(__dirname, '.phase8-performance-'));
  try {
    fs.cpSync(seed, root, { recursive: true });
    for (let index = 5; index < size; index++) {
      fs.writeFileSync(path.join(root, `inventory-${index}.js`),
        'const app = require("express")(); app.get("/inventory", (req, res) => res.json({ label: req.query.label }));');
    }
    const scan = analyzeProjectWithVulnerabilityContext(root);
    const encode = (value) => Buffer.byteLength(JSON.stringify(value));
    const selection = () => selectEvidenceContext(scan, { purpose: 'report' });
    console.log(JSON.stringify({
      files: scan.output.files.length,
      findings: scan.output.findings.length,
      coverage: scan.output.coverage.status,
      normalMs: measure(() => analyzeProject(root)),
      evidenceMs: measure(() => analyzeProjectWithVulnerabilityContext(root)),
      reportSelectionMs: measure(selection),
      outputBytes: encode(scan.output),
      evidenceWrapperBytes: encode(scan),
      reportBytes: encode(selection())
    }));
  } finally {
    fs.rmSync(root, { recursive: true });
  }
}
