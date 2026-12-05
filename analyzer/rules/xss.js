const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod, severity } = getImplementedRuleMetadata(RULE_IDS.XSS);
const SAFE_HTML_TEXT = new Set(['escaped-html-text', 'encoded-html-text-wrapper']);

function run({ programModel, getSinkDetails, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (sink.type !== 'HTML_RESPONSE' || getSinkDetails(sink.id)?.signature?.htmlContext !== 'explicit-html') {
      continue;
    }
    const body = getSinkTaint(sink.id)?.roles?.find(({ role }) => role === 'html-body');
    if (!body?.isTainted || body.safety?.some(({ kind, context, guarantee }) =>
      kind === 'encoding' && context === 'html-text' && SAFE_HTML_TEXT.has(guarantee))) {
      continue;
    }
    for (const { sourceId, relationships } of body.paths) {
      candidates.push({
        sourceId,
        sinkId: sink.id,
        nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
        routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
        severity,
        confidence: 'MEDIUM',
        title: 'Potential Reflected Cross-Site Scripting',
        evidence: 'Tainted HTTP input reaches an explicit Express HTML response without verified encoding for the output context.'
      });
    }
  }
  return candidates;
}

const xssRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { xssRule };
