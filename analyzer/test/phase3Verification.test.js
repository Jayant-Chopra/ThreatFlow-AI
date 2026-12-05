const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');

const productionIds = ['SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION'];
const sql = "const database = require('mysql2').createPool({});";
const processApi = "const { exec, spawn } = require('node:child_process');";
const cases = [
  ['sql-direct', 0, 'TP', sql, "database.query('SELECT ' + request.query.value);"],
  ['sql-helper', 0, 'TP', sql, 'const build = value => `SELECT ${value}`; database.query(build(request.query.value), []);'],
  ['sql-bound', 0, 'TN', sql, "database.execute('SELECT ?', [request.query.value]);"],
  ['sql-lookalike', 0, 'TN', '', "const unrelated = { query(value) { return value; } }; unrelated.query('SELECT ' + request.query.value);"],
  ['sql-raw-text', 0, 'FN', sql, 'database.query(request.query.value);'],
  ['command-direct', 1, 'TP', processApi, 'exec(request.query.value);'],
  ['command-shell-array', 1, 'TP', processApi, "const argument = request.query.value; spawn('fixture', [argument], { shell: true });"],
  ['command-direct-array', 1, 'TN', processApi, "spawn('fixture', [request.query.value], { shell: false });"],
  ['command-lookalike', 1, 'FP', '', 'function exec(value) { return value; } exec(request.query.value);'],
  ['command-dynamic-options', 1, 'UNSUPPORTED', processApi, "spawn('fixture', [request.query.value], getOptions());"],
  ['code-direct', 2, 'TP', '', 'eval(request.query.value);'],
  ['code-conversion', 2, 'TP', '', 'const copy = value => value; eval(String(copy(request.query.value)));'],
  ['code-overwrite', 2, 'TN', '', 'let value = request.query.value; value = "1"; eval(value);'],
  ['code-shadowed', 2, 'TN', '', 'const Function = value => value; Function(request.query.value);'],
  ['code-opaque-return', 2, 'UNSUPPORTED', '', 'eval(opaque(request.query.value));']
];

// Keep the Phase 3 case definitions and baseline outcomes. TP/FN are positive
// ground truth; TN/FP are negative. Unsupported cases stay outside the matrix.
test('Phase 4.0 corrects the labeled Phase 3 misses without changing the case labels', (t) => {
  const root = fs.mkdtempSync(path.join(__dirname, '.phase3-verification-'));
  const file = path.join(root, 'fixture.js');
  t.after(() => {
    if (fs.existsSync(file)) fs.unlinkSync(file);
    fs.rmdirSync(root);
  });
  const totals = { TP: 0, TN: 0, FP: 0, FN: 0, UNSUPPORTED: 0 };
  for (const [name, ruleIndex, label, imports, body] of cases) {
    fs.writeFileSync(file, [
      "const app = require('express')();", imports,
      "app.get('/fixture', (request, response) => {", body, '});',
      'throw new Error("Static fixture must never execute");'
    ].join('\n'));
    const output = analyzeProject(root);
    assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] }, name);
    assert.deepEqual(output.coverage.enabledRuleIds,
      [...productionIds, 'OPEN_REDIRECT', 'PATH_TRAVERSAL', 'SSRF', 'XSS', 'NOSQL_INJECTION', 'HARDCODED_CREDENTIALS', 'WEAK_CRYPTOGRAPHY', 'INSECURE_COOKIE_CONFIGURATION', 'INSECURE_JWT_VERIFICATION', 'ERROR_INFORMATION_EXPOSURE', 'INSECURE_RANDOMNESS', 'DISABLED_TLS_VERIFICATION', 'PROTOTYPE_POLLUTION', 'REDOS', 'MASS_ASSIGNMENT', 'UNSAFE_DESERIALIZATION', 'UNRESTRICTED_FILE_UPLOAD'], name);
    const vulnerable = label === 'TP' || label === 'FN';
    const observed = output.findings.map(({ type }) => type);
    assert.deepEqual(observed, vulnerable ? [productionIds[ruleIndex]] : [], name);
    if (label === 'UNSUPPORTED') {
      assert.equal(output.coverage.status, 'PARTIAL', name);
      assert.deepEqual(output.diagnostics.map(({ file, code }) => [file, code]), [['fixture.js', 'RULE_INCOMPLETE']]);
      totals.UNSUPPORTED++;
    } else {
      totals[vulnerable ? (observed.length ? 'TP' : 'FN') : (observed.length ? 'FP' : 'TN')]++;
    }
  }
  assert.deepEqual(totals, { TP: 7, TN: 6, FP: 0, FN: 0, UNSUPPORTED: 2 });
});
