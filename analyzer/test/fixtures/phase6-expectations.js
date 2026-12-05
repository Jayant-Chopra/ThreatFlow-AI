// Reviewed from the source fixtures. Rows are rule, finding file and line,
// fallback severity, route, witness (file/direct/null), and optional source expression.
const phase5 = require('./phase5-expectations.json');
const advanced = [
  ['PROTOTYPE_POLLUTION', 'advanced.js', 9, 'HIGH', 'POST /advanced', 'direct', 'request.body.field'],
  ['REDOS', 'advanced.js', 10, 'MEDIUM', 'POST /advanced', 'direct', 'request.body.text'],
  ['MASS_ASSIGNMENT', 'advanced.js', 11, 'HIGH', 'POST /advanced', 'direct', 'request.body.record'],
  ['UNSAFE_DESERIALIZATION', 'advanced.js', 12, 'HIGH', 'POST /advanced', 'direct', 'request.body.document'],
  ['UNRESTRICTED_FILE_UPLOAD', 'advanced.js', 15, 'HIGH', 'POST /receive', null]
];

module.exports = {
  'phase6-mixed-vulnerable': {
    counts: [20, 12, 8], diagnostics: [],
    findings: [...phase5['phase5-mixed-vulnerable'].findings, ...advanced]
  },
  'phase6-mixed-safe': { counts: [0, 0, 0], diagnostics: [], findings: [] },
  'phase6-mixed-partial': {
    counts: [7, 5, 2], diagnostics: [['broken.js', 'PARSE_ERROR'], ['oversized.js', 'RULE_INCOMPLETE']],
    findings: [...phase5['phase5-mixed-partial'].findings, ...advanced]
  },
  'phase6-cross-rules': {
    counts: [17, 14, 3], diagnostics: [],
    findings: [
      ...phase5['phase5-cross-strategy'].findings.map(([type, , line, severity, route, witness]) =>
        [type, 'auth.js', line, severity, route, witness === 'app.js' ? 'auth.js' : witness]),
      ['PATH_TRAVERSAL', 'files.js', 5, 'HIGH', 'POST /files', 'direct', 'request.query.file'],
      ['UNRESTRICTED_FILE_UPLOAD', 'files.js', 4, 'HIGH', 'POST /files', null],
      ['NOSQL_INJECTION', 'model.js', 20, 'HIGH', 'POST /records', 'direct', 'request.body.filter'],
      ['PROTOTYPE_POLLUTION', 'model.js', 22, 'HIGH', 'POST /records', 'model.js', 'request.body.field'],
      ['MASS_ASSIGNMENT', 'model.js', 17, 'HIGH', 'POST /records', 'direct', 'request.body'],
      ['MASS_ASSIGNMENT', 'model.js', 18, 'HIGH', 'POST /records', 'model.js', 'request.body'],
      ['MASS_ASSIGNMENT', 'model.js', 20, 'HIGH', 'POST /records', 'model.js', 'request.body.changes'],
      ['MASS_ASSIGNMENT', 'model.js', 23, 'HIGH', 'POST /records', 'model.js', 'request.body.field'],
      ['CODE_EXECUTION', 'parsing.js', 17, 'HIGH', 'POST /documents', 'direct', 'request.body.script'],
      ['UNSAFE_DESERIALIZATION', 'parsing.js', 9, 'HIGH', 'POST /documents', 'parsing.js', 'request.body.document'],
      ['UNSAFE_DESERIALIZATION', 'parsing.js', 16, 'HIGH', 'POST /documents', 'direct', 'request.body.otherDocument'],
      ['REDOS', 'regex.js', 8, 'MEDIUM', 'POST /check', 'regex.js', 'request.body.text'],
      ['REDOS', 'regex.js', 9, 'MEDIUM', 'POST /check', 'regex.js', 'request.body.text']
    ]
  },
  'phase6-limits': {
    counts: [0, 0, 0], diagnostics: [['calls.js', 'CALL_ANALYSIS_LIMIT'], ['oversized.js', 'RULE_INCOMPLETE']], findings: []
  },
  'phase6-redaction': {
    counts: [7, 3, 4], diagnostics: [['[REDACTED]-file-1.js', 'PARSE_ERROR']],
    findings: [
      ...phase5['phase5-redaction'].findings,
      ['UNRESTRICTED_FILE_UPLOAD', 'upload.js', 3, 'HIGH', 'POST /redaction-upload', null]
    ]
  }
};
