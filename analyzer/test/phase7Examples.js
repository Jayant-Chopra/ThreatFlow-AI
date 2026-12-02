const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { analyzeProjectWithVulnerabilityContext, selectEvidenceContext } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { validateEvidenceReferences } = require('../contracts/validateEvidenceReferences');

const directory = path.join(__dirname, '../contracts/examples/ai-evidence');
const sensitive = /fixture-only-(?:mixed-secret|cross-secret|partial-secret|upload-storage|redaction)|fixture-privacy-(?:A-value|encoded|marker|auth-42|uri|inert-key-body|url-pass|url-tail|local|posix|malformed-secret)|eyJfixture_Header|[a-z]:[\\/]+users[\\/]/i;

function generateExamples() {
  const scans = new Map();
  function load(name) {
    if (!scans.has(name)) {
      const source = analyzeProjectWithVulnerabilityContext(path.join(__dirname, 'fixtures', name));
      assert.ok(validateAnalyzerOutput(source.output).valid);
      assert.ok(validateEvidenceReferences(source).valid);
      assert.equal(source.output.coverage.enabledRuleIds.length, 20);
      assert.doesNotMatch(JSON.stringify(source), sensitive);
      scans.set(name, source);
    }
    return scans.get(name);
  }
  const mixed = load('phase6-mixed-vulnerable');
  const shared = load('phase6-cross-rules');
  const upload = load('upload-vulnerable');
  const adversarial = load('phase7-adversarial');
  const redaction = load('phase5-redaction');
  const ids = (scan, predicate) => scan.output.findings.filter(predicate).map(({ id }) => id);
  const type = (name) => (finding) => finding.type === name;
  const cases = {
    'mixed-vulnerable': [mixed, { purpose: 'report', limits: { maxFindings: 20 } }],
    'mixed-safe': [load('phase6-mixed-safe'), { purpose: 'report' }],
    'mixed-partial': [load('phase6-mixed-partial'), { purpose: 'report' }],
    'flow-explanation': [mixed, { purpose: 'explanation', findingIds: ids(mixed, type('SQL_INJECTION')) }],
    'cross-file-witness': [mixed, { purpose: 'attack-path', findingIds: ids(mixed, type('SSRF')) }],
    'standalone-credential': [mixed, { purpose: 'remediation', findingIds: ids(mixed, type('HARDCODED_CREDENTIALS')) }],
    'standalone-upload': [upload, { purpose: 'explanation', findingIds: ids(upload, (finding) => finding.route === 'POST /documents') }],
    'shared-evidence': [shared, { purpose: 'explanation', findingIds: ids(shared, ({ file, line }) => file === 'model.js' && line === 20) }],
    'budget-limited': [mixed, { purpose: 'report', limits: { maxFindings: 1, maxEvidenceItems: 0 } }],
    'adversarial-redaction': [adversarial, { purpose: 'explanation', findingIds: ids(adversarial, ({ source }) => source?.includes('evidence_fake')) }],
    'sensitive-data-regression': [redaction, { purpose: 'report' }]
  };
  const examples = Object.fromEntries(Object.entries(cases).map(([name, [scan, request]]) => {
    const selected = selectEvidenceContext(scan, request);
    assert.notEqual(selected.status, 'unavailable');
    assert.doesNotMatch(JSON.stringify(selected), sensitive);
    return [name, selected];
  }));
  return { examples, scans };
}

function serialize(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

if (require.main === module) {
  if (process.argv[2] !== '--write') throw new Error('Pass --write to regenerate analyzer evidence examples.');
  const { examples } = generateExamples();
  fs.mkdirSync(directory, { recursive: true });
  for (const [name, value] of Object.entries(examples)) fs.writeFileSync(path.join(directory, `${name}.json`), serialize(value));
}

module.exports = { directory, generateExamples, serialize };
