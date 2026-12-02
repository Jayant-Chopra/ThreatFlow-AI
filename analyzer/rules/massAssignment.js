const { RULE_IDS, getImplementedRuleMetadata } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.MASS_ASSIGNMENT);

function run({ programModel, getSourceDetails, getSinkDetails, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (!getSinkDetails(sink.id)?.signature?.categories.includes(id)) continue;
    const fields = getSinkTaint(sink.id)?.roles?.find(({ role }) => role === 'record-fields');
    for (const { sourceId, relationships } of fields?.paths ?? []) {
      const source = getSourceDetails(sourceId);
      if (source?.trust !== 'express' || source.category !== 'body') continue;
      candidates.push({
        sourceId,
        sinkId: sink.id,
        nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
        routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
        title: 'Potential Mass Assignment',
        confidence: 'MEDIUM',
        evidence: 'Express request-body data can select fields in a Mongoose write payload without a modeled fixed-field projection.'
      });
    }
  }
  return candidates;
}

const massAssignmentRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { massAssignmentRule };
