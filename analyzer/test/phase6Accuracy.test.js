const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { readContractJson } = require('../contracts/sharedContract');
const phase4 = require('./fixtures/phase4-accuracy');
const phase5 = require('./fixtures/phase5-accuracy');
const { groups, holdout } = require('./fixtures/phase6-accuracy');

const registry = readContractJson('rule-registry.json');
const inventory = registry.map(({ type }) => type).sort();
const empty = () => ({ TP: 0, FP: 0, TN: 0, FN: 0, unsupported: 0 });
const divide = (n, d) => d === 0 ? null : n / d;

function summarize({ TP, FP, TN, FN, unsupported }) {
  return { TP, FP, TN, FN, unsupported,
    precision: divide(TP, TP + FP), recall: divide(TP, TP + FN), f1: divide(2 * TP, 2 * TP + FP + FN),
    unsupportedShare: divide(unsupported, TP + FP + TN + FN + unsupported) };
}

function evaluate(t, fixtureGroups, dataset) {
  const root = fs.mkdtempSync(path.join(__dirname, '.phase6-evaluation-'));
  const fixture = path.join(root, 'fixture.js');
  t.after(() => {
    if (fs.existsSync(fixture)) fs.unlinkSync(fixture);
    fs.rmdirSync(root);
  });
  const total = empty();
  const perRule = {};
  const mismatches = [];
  for (const [rule, { setup, cases, routeBody = true }] of Object.entries(fixtureGroups)) {
    const counts = empty();
    const phase = Object.hasOwn(phase4, rule) ? 4 : Object.hasOwn(phase5, rule) ? 5 : 6;
    const route = phase === 5 ? '/login' : '/fixture';
    for (const [name, expected, snippet, reason] of cases) {
      const id = `${rule}/${name}`;
      const body = routeBody ? [`app.post('${route}', (request, response) => {`, snippet, '});']
        : ['function done(request, response) { response.json({ accepted: true }); }', snippet];
      fs.writeFileSync(fixture, ["const app = require('express')();", setup, ...body,
        'throw new Error("Static fixture must never execute");'].join('\n'));
      const output = analyzeProject(root);
      assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] }, id);
      assert.deepEqual([...output.coverage.enabledRuleIds].sort(), inventory, id);
      const hits = output.findings.filter(({ type }) => rule === type);
      const detected = hits.length > 0;
      const coverage = output.coverage.status;
      const outcome = expected === null || (!detected && coverage !== 'COMPLETE') ? 'unsupported'
        : expected ? (detected ? 'TP' : 'FN') : (detected ? 'FP' : 'TN');
      if (expected !== null && !['TP', 'TN'].includes(outcome)) mismatches.push(id);
      counts[outcome]++;
      total[outcome]++;
      t.diagnostic(JSON.stringify({ dataset, id, rule, fixture: `fixtures/phase${phase}-accuracy.js`, expected,
        reason, detected, coverage, representation: hits.map(({ flow }) => flow ? 'flow' : 'standalone'),
        otherRules: output.findings.filter(({ type }) => type !== rule).map(({ type }) => type), outcome }));
    }
    perRule[rule] = summarize(counts);
  }
  t.diagnostic(JSON.stringify({ dataset, perRule, pooled: summarize(total), mismatches }));
  return { total, mismatches };
}

test('evaluates the frozen twenty-rule Phase 6 controlled dataset', (t) => {
  const all = { ...phase4, ...phase5, ...groups };
  assert.deepEqual(Object.keys(all).sort(), inventory);
  assert.ok(Object.values(all).every(({ cases }) => cases.filter(([, expected]) => expected !== null).length >= 10));
  const { mismatches } = evaluate(t, all, 'phase6-controlled');
  assert.deepEqual(mismatches, []);
});

test('measures separately selected same-development Phase 6 holdout cases', (t) => {
  const heldGroups = Object.fromEntries(Object.entries(holdout)
    .map(([rule, cases]) => [rule, { ...groups[rule], cases }]));
  const { mismatches } = evaluate(t, heldGroups, 'phase6-preliminary-holdout');
  assert.deepEqual(mismatches, []);
});
