const { TARGET_OUTPUT_SCHEMA_VERSION } = require('../contracts/sharedContract');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { redactAnalyzerOutput } = require('./safeEvidence');

function serializeAnalyzerOutput(model, enabledRuleIds, redactEvidence) {
  const { files, routes, functions, sources, sinks, variables, relationships, diagnostics } = model;
  const findings = model.findings.map(({ functionId, legacyRoute, column, ...finding }) => {
    if (finding.detectionMethod === 'TAINT' && !finding.flow?.nodeIds) {
      throw new Error('Invalid analyzer output: finding lacks a verified taint path');
    }
    return finding;
  });
  const filesAnalyzed = files.filter(({ status }) => status === 'PARSED').length;
  const output = redactAnalyzerOutput({
    schemaVersion: TARGET_OUTPUT_SCHEMA_VERSION,
    project: { name: model.project.name },
    files,
    routes,
    functions,
    sources,
    sinks,
    variables,
    relationships,
    findings,
    diagnostics,
    coverage: { status: diagnostics.length || filesAnalyzed !== files.length ? 'PARTIAL' : 'COMPLETE', enabledRuleIds },
    summary: {
      filesAnalyzed,
      routesFound: routes.length,
      functionsFound: functions.length,
      sourcesFound: sources.length,
      sinksFound: sinks.length,
      variablesFound: variables.length,
      relationshipsFound: relationships.length,
      findingsFound: findings.length
    }
  }, redactEvidence);
  const result = validateAnalyzerOutput(output);
  if (!result.valid) {
    const details = result.errors.map(({ instancePath, message, params }) => (
      `${instancePath || '/'} ${message}${params?.missingProperty ? ` (${params.missingProperty})` : ''}`
    ));
    throw new Error(`Invalid analyzer output: ${redactEvidence ? redactEvidence(details.join(', ')) : details.join(', ')}`);
  }
  return output;
}

module.exports = { serializeAnalyzerOutput };
