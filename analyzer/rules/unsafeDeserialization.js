const { RULE_IDS, getImplementedRuleMetadata } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.UNSAFE_DESERIALIZATION);

function run({ programModel, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (sink.type !== 'DESERIALIZATION') continue;
    const input = getSinkTaint(sink.id)?.roles?.find(({ role }) => role === 'serialized-input');
    for (const { sourceId, relationships } of input?.paths ?? []) {
      candidates.push({
        sourceId,
        sinkId: sink.id,
        nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
        routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
        title: 'Potential Unsafe Deserialization',
        confidence: 'MEDIUM',
        evidence: 'Untrusted input reaches js-yaml.load with an explicitly selected v4-style schema that includes function reconstruction.'
      });
    }
  }
  return candidates;
}

const unsafeDeserializationRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { unsafeDeserializationRule };
