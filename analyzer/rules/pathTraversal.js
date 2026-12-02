const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod, severity } = getImplementedRuleMetadata(RULE_IDS.PATH_TRAVERSAL);
const PATH_ROLES = new Set(['filesystem-path', 'destination-path', 'filesystem-root']);

function run({ programModel, getSinkDetails, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  for (const sink of programModel.sinks) {
    const signature = getSinkDetails(sink.id)?.signature;
    if (sink.type !== 'FILESYSTEM' || !signature?.categories.includes(id)) {
      continue;
    }
    for (const input of getSinkTaint(sink.id)?.roles ?? []) {
      if (!PATH_ROLES.has(input.role) || (signature.api.kind === 'builtin' &&
        input.safety?.some(({ kind, context, guarantee }) =>
          kind === 'validation' && context === 'filesystem-path' && guarantee === 'linux-lexical-containment'))) {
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
          title: 'Potential Path Traversal',
          evidence: 'Tainted HTTP input reaches a filesystem path without a verified lexical containment guard.'
        });
      }
    }
  }
  return candidates;
}

const pathTraversalRule = { id, detectionMethod, requires: ['taintResult'], run };

module.exports = { pathTraversalRule };
