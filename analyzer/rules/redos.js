const { RULE_IDS, getImplementedRuleMetadata } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.REDOS);

function run({ programModel, getSinkDetails, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    if (sink.type !== 'REGEX_EVALUATION') continue;
    const { shape, regexLine } = getSinkDetails(sink.id).signature;
    const structure = shape === 'nested' ? 'overlapping nested repetition' : 'overlapping repeated alternatives';
    for (const input of getSinkTaint(sink.id)?.roles ?? []) {
      for (const { sourceId, relationships } of input.paths) {
        candidates.push({
          sourceId,
          sinkId: sink.id,
          nodeIds: [sourceId, ...relationships.map(({ to }) => to)],
          routeIds: getRouteIdsForFlow(sourceId, sink.id, relationships),
          title: 'Potential Regular Expression Denial of Service',
          confidence: 'MEDIUM',
          evidence: `Untrusted input reaches ${sink.name} using a pattern at line ${regexLine} with ${structure}.`
        });
      }
    }
  }
  return candidates;
}

const redosRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { redosRule };
