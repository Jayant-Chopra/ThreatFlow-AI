const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod, severity } = getImplementedRuleMetadata(RULE_IDS.SSRF);

function run({ programModel, getSinkDetails, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (sink.type !== 'HTTP_REQUEST' || !getSinkDetails(sink.id)?.signature?.categories.includes(id)) {
      continue;
    }
    for (const input of getSinkTaint(sink.id)?.roles ?? []) {
      if (input.role !== 'destination' && input.role !== 'destination-option') {
        continue;
      }
      for (const { sourceId, relationships } of input.paths) {
        candidates.push({
          sourceId,
          sinkId: sink.id,
          nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
          routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
          severity,
          confidence: 'MEDIUM',
          title: 'Potential Server-Side Request Forgery',
          evidence: 'Tainted HTTP input reaches an outbound request destination.'
        });
      }
    }
  }
  return candidates;
}

const ssrfRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { ssrfRule };
