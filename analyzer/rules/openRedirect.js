const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod, severity } = getImplementedRuleMetadata(RULE_IDS.OPEN_REDIRECT);

function run({ programModel, getSinkDetails, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (sink.type !== 'HTTP_REDIRECT') {
      continue;
    }
    const signature = getSinkDetails(sink.id)?.signature;
    if (signature?.api.kind !== 'framework' || signature.api.module !== 'express' ||
        signature.method !== 'redirect') {
      continue;
    }
    const destination = getSinkTaint(sink.id)?.roles?.find(({ role }) => role === 'redirect-destination');
    if (!destination?.isTainted || destination.safety?.some(({ kind, context, guarantee }) =>
      kind === 'validation' && context === 'redirect-destination' && guarantee === 'exact-relative-literal')) {
      continue;
    }
    for (const { sourceId, relationships } of destination.paths) {
      candidates.push({
        sourceId,
        sinkId: sink.id,
        nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
        routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
        severity,
        confidence: 'MEDIUM',
        title: 'Potential Open Redirect',
        evidence: 'Tainted HTTP input reaches an Express redirect destination without a verified relative destination guard.'
      });
    }
  }
  return candidates;
}

const openRedirectRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { openRedirectRule };
