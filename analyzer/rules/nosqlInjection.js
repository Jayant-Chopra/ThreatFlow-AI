const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod, severity } = getImplementedRuleMetadata(RULE_IDS.NOSQL_INJECTION);

function run({ programModel, getSinkDetails, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (sink.type !== 'DOCUMENT_DATABASE' || !getSinkDetails(sink.id)?.signature?.categories.includes(id)) {
      continue;
    }
    const filter = getSinkTaint(sink.id)?.roles?.find(({ role }) => role === 'query-filter');
    for (const { sourceId, relationships } of filter?.queryRisk?.paths ?? []) {
      candidates.push({
        sourceId,
        sinkId: sink.id,
        nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
        routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
        severity,
        confidence: 'MEDIUM',
        title: 'Potential NoSQL Injection',
        evidence: 'Tainted HTTP input reaches a document database filter without verified scalar handling in a fixed value position.'
      });
    }
  }
  return candidates;
}

const nosqlInjectionRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { nosqlInjectionRule };
