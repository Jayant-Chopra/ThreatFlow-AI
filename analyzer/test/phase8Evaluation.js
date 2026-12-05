const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { analyzeProjectWithVulnerabilityContext } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { readContractJson } = require('../contracts/sharedContract');

const variant = process.argv[2] ?? 'safe';
assert.ok(['safe', 'vulnerable', 'combined', 'final'].includes(variant));
const readManifest = (name) => Buffer.from(
  fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8').replace(/\r\n/g, '\n')
);
const safe = variant === 'vulnerable' ? null : readManifest('phase8-unfamiliar.json');
const vulnerable = variant === 'safe' ? null : readManifest('phase8-unfamiliar-vulnerable.json');
const supplement = variant === 'final' ? readManifest('phase8-unfamiliar-supplement.json') : null;
const manifests = [safe, vulnerable, supplement].filter(Boolean);
const manifest = Buffer.concat(manifests);
const cases = manifests.flatMap((input) => JSON.parse(input));
const inventory = readContractJson('rule-registry.json').map(({ type }) => type).sort();
assert.deepEqual([...new Set(cases.map(({ rule }) => rule))].sort(), inventory);
assert.equal(new Set(cases.map(({ id }) => id)).size, cases.length);
const root = fs.mkdtempSync(path.join(__dirname, '.phase8-evaluation-'));
const records = [];
try {
  for (const { id, rule, expected, source } of cases) {
    assert.ok(['non-vulnerable', 'vulnerable'].includes(expected));
    fs.writeFileSync(path.join(root, 'inventory.js'), source);
    const scan = analyzeProjectWithVulnerabilityContext(root);
    assert.deepEqual(scan, analyzeProjectWithVulnerabilityContext(root), id);
    const { output } = scan;
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] }, id);
    assert.deepEqual([...output.coverage.enabledRuleIds].sort(), inventory, id);
    const findings = output.findings.map(({ type, file, line, flow }) => ({
      rule: type, location: { file, line }, representation: flow ? 'flow' : 'standalone'
    }));
    const coverage = output.coverage.status;
    const hit = findings.some((finding) => finding.rule === rule);
    let outcome = 'inconclusive';
    if (expected === 'vulnerable') {
      if (hit) outcome = 'TP';
      else if (coverage === 'COMPLETE') outcome = 'FN';
    } else if (hit) outcome = 'FP';
    else if (coverage === 'COMPLETE') outcome = 'TN';
    records.push({ id, rule, coverage, outcome, findings });
  }
} finally {
  fs.rmSync(root, { recursive: true });
}
const divide = (n, d) => d ? n / d : null;
function summarize(rows) {
  const count = (value) => rows.filter(({ outcome }) => outcome === value).length;
  const TP = count('TP'), FP = count('FP'), TN = count('TN'), FN = count('FN');
  return { TP, FP, TN, FN, inconclusive: count('inconclusive'),
    precision: divide(TP, TP + FP), recall: divide(TP, TP + FN),
    f1: divide(2 * TP, 2 * TP + FP + FN) };
}
console.log(JSON.stringify({
  manifestSha256: createHash('sha256').update(manifest).digest('hex'),
  records,
  ...(variant === 'safe' ? {} : { perRule: Object.fromEntries(inventory.map((rule) =>
    [rule, summarize(records.filter((record) => record.rule === rule))])) }),
  pooled: summarize(records)
}, null, 2));
