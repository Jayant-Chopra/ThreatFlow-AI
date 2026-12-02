const { buildFindings } = require('../output/findingBuilder');
const { createAnalysisContext } = require('../model/analysisContext');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { severity = 'high' } = getImplementedRuleMetadata(RULE_IDS.COMMAND_INJECTION);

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

function run({ programModel, getSinkTaint, getSinkDetails, getRouteIdsForFlow }) {
  const candidates = [];
  const findingKeys = new Set();

  for (const sink of programModel.sinks) {
    if (sink.type !== 'COMMAND_EXECUTION') {
      continue;
    }
    const signature = getSinkDetails(sink.id)?.signature;
    if (signature?.api.kind !== 'builtin' || signature.api.module !== 'child_process' ||
        !COMMAND_SINK_NAMES.has(signature.method)) {
      continue;
    }
    const taint = getSinkTaint(sink.id);
    const commandArguments = (taint?.roles ?? []).filter(({ role }) =>
      role === 'shell-command' || role === 'executable' ||
      (signature.shellMode === 'shell' && role === 'executable-arguments'));

    for (const commandArgument of commandArguments) {
      for (const sourceId of commandArgument.sourceIds) {
        const key = `${sourceId}\u0000${sink.id}`;
        if (findingKeys.has(key)) {
          continue;
        }
        findingKeys.add(key);
        const path = commandArgument.paths.find((entry) => entry.sourceId === sourceId);

        const routeIds = getRouteIdsForFlow(sourceId, sink.id, path?.relationships);
        const operation = commandArgument.role === 'executable-arguments'
          ? 'a shell-interpreted argument array' : describeCommandOperation(path?.operations);
        candidates.push({
          type: RULE_IDS.COMMAND_INJECTION,
          severity,
          sourceId,
          sinkId: sink.id,
          nodeIds: path && [sourceId, ...path.relationships.map(({ to }) => to)],
          routeId: routeIds[0] ?? null,
          routeIds,
          evidence: `Tainted HTTP input reaches ${sink.name} through ${operation}.`
        });
      }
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
