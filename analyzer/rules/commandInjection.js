const { buildFindings } = require('../output/findingBuilder');
const { createAnalysisContext } = require('../model/analysisContext');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { RULE_IDS } = require('./ruleMetadata');

const COMMAND_SINK_NAMES = new Set(['exec', 'execSync', 'spawn', 'spawnSync']);

function describeCommandOperation(operations = []) {
  if (operations.includes('TEMPLATE_LITERAL')) {
    return 'a template literal command';
  }

  if (operations.includes('STRING_CONCATENATION')) {
    return 'string concatenation';
  }

  return 'a tainted command argument';
}

function run({ programModel, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  const findingKeys = new Set();

  for (const sink of programModel.sinks) {
    if (sink.type !== 'COMMAND_EXECUTION' || !COMMAND_SINK_NAMES.has(sink.name)) {
      continue;
    }

    const commandArgument = getSinkTaint(sink.id)?.arguments[0];
    if (!commandArgument?.isTainted) {
      continue;
    }

    for (const sourceId of commandArgument.sourceIds) {
      const key = `${sourceId}\u0000${sink.id}`;
      if (findingKeys.has(key)) {
        continue;
      }
      findingKeys.add(key);
      const path = commandArgument.paths.find((entry) => entry.sourceId === sourceId);

      const routeIds = getRouteIdsForFlow(sourceId, sink.id);
      candidates.push({
        type: RULE_IDS.COMMAND_INJECTION,
        severity: 'high',
        sourceId,
        sinkId: sink.id,
        nodeIds: path && [sourceId, ...path.relationships.map(({ to }) => to)],
        routeId: routeIds[0] ?? null,
        routeIds,
        evidence: `Tainted HTTP input reaches ${sink.name} through ${describeCommandOperation(path?.operations)}.`
      });
    }
  }

  return candidates;
}

const commandInjectionRule = {
  id: RULE_IDS.COMMAND_INJECTION,
  detectionMethod: 'TAINT',
  requires: ['taintResult'],
  run
};

function collectCommandInjectionCandidates(programModel, taintResult = null) {
  if (!programModel) {
    return [];
  }
  return run(createAnalysisContext({ programModel, taintResult: taintResult ?? analyzeTaint(programModel) }));
}

function evaluateCommandInjection(programModel, taintResult = null, startIndex = 1) {
  return buildFindings(programModel, collectCommandInjectionCandidates(programModel, taintResult), startIndex);
}

module.exports = { commandInjectionRule, collectCommandInjectionCandidates, evaluateCommandInjection };
