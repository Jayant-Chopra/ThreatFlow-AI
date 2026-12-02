const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const Ajv2020 = require('ajv/dist/2020');
const { analyzeProjectWithVulnerabilityContext } = require('../analyzer');
const { readContractJson } = require('../contracts/sharedContract');
const { directory, generateExamples, serialize } = require('./phase7Examples');

test('retains deterministic production evidence and validates its authoritative AI input fields', () => {
  const { examples, scans } = generateExamples();
  assert.deepEqual(examples, generateExamples().examples);
  const ajv = new Ajv2020();
  const ai = readContractJson('schemas/ai-input.schema.json');
  const { finding, codeEvidence } = ai.properties.findings.items.properties;
  const checkFinding = ajv.compile(finding);
  const checkCoverage = ajv.compile(ai.properties.coverage);
  const checkEvidence = ajv.compile(codeEvidence);
  for (const scan of scans.values()) {
    assert.ok(checkCoverage(scan.output.coverage));
    for (const entry of scan.output.findings) {
      assert.ok(checkFinding(entry), JSON.stringify(checkFinding.errors));
      assert.ok(checkEvidence(scan.evidenceByFinding[entry.id]), JSON.stringify(checkEvidence.errors));
    }
  }
  for (const [name, example] of Object.entries(examples)) {
    const retained = fs.readFileSync(path.join(directory, `${name}.json`), 'utf8').replace(/\r\n/g, '\n');
    assert.equal(retained, serialize(example));
    const pool = new Map(example.evidence.map((item) => [item.id, item]));
    assert.equal(pool.size, example.evidence.length);
    for (const row of example.findings) {
      assert.ok(checkFinding(row.facts.finding));
      assert.ok(row.evidenceIds.every((id) => pool.has(id)));
      assert.ok(checkEvidence(row.evidenceIds.map((id) => pool.get(id))));
    }
  }
  assert.equal(examples['mixed-vulnerable'].summary.findingsFound, 20);
  assert.equal(examples['mixed-vulnerable'].findings.length, 20);
  assert.equal(examples['mixed-partial'].coverage.status, 'PARTIAL');
  assert.ok(examples['mixed-partial'].diagnostics.length);
  assert.ok(examples['cross-file-witness'].findings[0].evidenceSupport.steps.some((step) => step.crossesFileBoundary));
  assert.ok(examples['standalone-credential'].findings[0].remediationKnowledge);
  for (const name of ['standalone-credential', 'standalone-upload']) {
    assert.equal(examples[name].findings[0].facts.finding.flow, null);
    assert.equal(examples[name].findings[0].evidenceSupport.graphPathStatus, 'not-applicable');
  }
  assert.equal(examples['standalone-upload'].findings[0].facts.routes.length, 1);
  assert.ok(examples['shared-evidence'].findings[0].evidenceIds.some((id) => examples['shared-evidence'].findings[1].evidenceIds.includes(id)));
  assert.equal(examples['budget-limited'].status, 'bounded');
  assert.equal(examples['budget-limited'].summary.findingsFound, 20);
  assert.deepEqual(examples['budget-limited'].evidence, []);
  assert.equal(examples['sensitive-data-regression'].coverage.status, 'PARTIAL');
  assert.equal(examples['sensitive-data-regression'].summary.findingsFound, 6);
});

test('validates a fixture-assisted empty AI envelope and the shared AI lifecycle fixtures', () => {
  const ajv = new Ajv2020();
  const validateInput = ajv.compile(readContractJson('schemas/ai-input.schema.json'));
  const validateOutput = ajv.compile(readContractJson('schemas/ai-output.schema.json'));
  const fixtureInput = readContractJson('fixtures/ai-input.json');
  const graph = readContractJson('fixtures/graph-safe.json');
  const validateGraph = ajv.compile(readContractJson('schemas/graph.schema.json'));
  assert.ok(validateGraph(graph));
  assert.ok(validateGraph(readContractJson('fixtures/graph-mixed.json')));
  assert.ok(validateInput(fixtureInput));
  const safe = analyzeProjectWithVulnerabilityContext(path.join(__dirname, 'fixtures/phase6-mixed-safe')).output;
  assert.equal(safe.summary.findingsFound, graph.riskSummary.findingCount);
  // Borrow only the envelope version and ID and the compatible zero-risk graph summary.
  const fixtureAssisted = { schemaVersion: fixtureInput.schemaVersion, scanId: fixtureInput.scanId,
    coverage: safe.coverage, riskSummary: graph.riskSummary, findings: safe.findings };
  assert.ok(validateInput(fixtureAssisted), JSON.stringify(validateInput.errors));
  for (const name of ['ai-completed', 'ai-failed', 'ai-queued']) {
    assert.ok(validateOutput(readContractJson(`fixtures/${name}.json`)), JSON.stringify(validateOutput.errors));
  }
});
