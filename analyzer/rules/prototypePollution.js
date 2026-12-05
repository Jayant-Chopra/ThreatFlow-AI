const { RULE_IDS, getImplementedRuleMetadata } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.PROTOTYPE_POLLUTION);

function run({ programModel, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (sink.type !== 'PROTOTYPE_WRITE') continue;
    for (const input of getSinkTaint(sink.id)?.roles ?? []) {
      for (const { sourceId, relationships } of input.paths) {
        candidates.push({
          sourceId,
          sinkId: sink.id,
          nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
          routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
          title: 'Potential Prototype Pollution',
          confidence: 'HIGH',
          evidence: 'An untrusted property key reaches a write to the shared Object prototype.'
        });
      }
    }
  }
  return candidates;
}

const prototypePollutionRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { prototypePollutionRule };
