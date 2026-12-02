const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const phase4 = require('./fixtures/phase4-accuracy');
const phase5 = require('./fixtures/phase5-accuracy');

function metric(numerator, denominator) {
  return denominator ? numerator / denominator : null;
}

function summarize({ TP, FP, TN, FN, unsupported }) {
  return {
    TP, FP, TN, FN, unsupported,
    precision: metric(TP, TP + FP),
    recall: metric(TP, TP + FN),
    f1: metric(2 * TP, 2 * TP + FP + FN)
  };
}

test('evaluates the expanded Phase 5 manual labels using all fifteen production rules', (t) => {
  const root = fs.mkdtempSync(path.join(__dirname, '.phase5-accuracy-'));
  const file = path.join(root, 'fixture.js');
  t.after(() => {
    if (fs.existsSync(file)) fs.unlinkSync(file);
    fs.rmdirSync(root);
  });
  const groups = { ...phase4, ...phase5 };
  const pooled = { TP: 0, FP: 0, TN: 0, FN: 0, unsupported: 0 };
  const perRule = {};
  const mismatches = [];
  for (const [rule, { setup, cases }] of Object.entries(groups)) {
    const counts = { TP: 0, FP: 0, TN: 0, FN: 0, unsupported: 0 };
    const dataset = Object.hasOwn(phase4, rule) ? 'phase4-accuracy.js' : 'phase5-accuracy.js';
    const route = Object.hasOwn(phase4, rule) ? '/fixture' : '/login';
    for (const [name, expected, snippet, reason] of cases) {
      const id = `${rule}/${name}`;
      fs.writeFileSync(file, [
        "const app = require('express')();", setup,
        `app.post('${route}', (request, response) => {`, snippet, '});',
        'throw new Error("Static fixture must never execute");'
      ].join('\n'));
      const output = analyzeProject(root);
      assert.deepEqual(output.coverage.enabledRuleIds, [...Object.keys(groups), 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'], id);
      assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] }, id);
      const hits = output.findings.filter(({ type }) => type === rule);
      const coverage = output.coverage.status;
      const detected = hits.length > 0;
      const outcome = expected === null || (!detected && coverage !== 'COMPLETE') ? 'unsupported' :
        expected ? (detected ? 'TP' : 'FN') : (detected ? 'FP' : 'TN');
      counts[outcome]++;
      pooled[outcome]++;
      const findings = hits.map(({ flow }) => flow === null ? 'standalone' : 'flow');
      t.diagnostic(JSON.stringify({
        id, fixture: `fixtures/${dataset}`, expected, reason, detected, coverage, findings,
        otherRules: output.findings.filter(({ type }) => type !== rule).map(({ type }) => type), outcome
      }));
      if (expected !== null && !['TP', 'TN'].includes(outcome)) mismatches.push(id);
      assert.ok(findings.every((kind) => kind === (dataset === 'phase4-accuracy.js' ? 'flow' : 'standalone')), id);
    }
    perRule[rule] = summarize(counts);
  }
  assert.ok(Object.values(perRule).every(({ TP, FP, TN, FN, unsupported }) => TP + FN >= 5 && TN + FP >= 5 && unsupported >= 1));
  t.diagnostic(JSON.stringify({ perRule, pooled: summarize(pooled) }));
  assert.deepEqual(mismatches, []);
});
