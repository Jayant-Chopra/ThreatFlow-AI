const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const dataset = require('./fixtures/phase4-accuracy');

test('evaluates the independently labeled Phase 4 cases using production analysis', (t) => {
  const directory = fs.mkdtempSync(path.join(__dirname, '.phase4-accuracy-'));
  const file = path.join(directory, 'fixture.js');
  t.after(() => {
    if (fs.existsSync(file)) fs.unlinkSync(file);
    fs.rmdirSync(directory);
  });
  const ruleIds = Object.keys(dataset);
  const totals = {};
  const failures = [];
  for (const [rule, { setup, cases }] of Object.entries(dataset)) {
    const counts = { TP: 0, FP: 0, TN: 0, FN: 0, unsupported: 0 };
    totals[rule] = counts;
    for (const [name, expected, snippet, reason] of cases) {
      const id = `${rule}/${name}`;
      fs.writeFileSync(file, [
        "const app = require('express')();", setup,
        "app.post('/fixture', (request, response) => {", snippet, '});',
        'throw new Error("Static fixture must never execute");'
      ].join('\n'));
      const output = analyzeProject(directory);
      assert.deepEqual(output.coverage.enabledRuleIds, [...ruleIds, 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'], id);
      assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] }, id);
      const matching = output.findings.filter(({ type }) => type === rule);
      const otherRules = output.findings.filter(({ type }) => type !== rule).map(({ type }) => type);
      const detected = matching.length > 0;
      const coverage = output.coverage.status;
      const outcome = expected === null || (!detected && coverage !== 'COMPLETE') ? 'unsupported' :
        expected ? (detected ? 'TP' : 'FN') : (detected ? 'FP' : 'TN');
      counts[outcome]++;
      t.diagnostic(JSON.stringify({ id, fixture: 'fixture.js', expected, reason, detected, otherRules, coverage, outcome }));
      if (expected !== null && (outcome === 'FP' || outcome === 'FN' || outcome === 'unsupported')) {
        failures.push(id);
      }
    }
  }
  t.diagnostic(JSON.stringify({ totals }));
  assert.deepEqual(failures, []);
});
