const { buildFindings } = require('../output/findingBuilder');
const { createAnalysisContext } = require('../model/analysisContext');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { severity = 'high' } = getImplementedRuleMetadata(RULE_IDS.CODE_EXECUTION);

const CODE_EXECUTION_SINK_NAMES = new Set(['eval', 'Function']);

function getExecutableArgument(sink, sinkTaint) {
  if (sink.name === 'eval') {
    return sinkTaint.arguments[0] ?? null;
  }

  return sinkTaint.arguments.at(-1) ?? null;
}

function run({ programModel, getSinkTaint, getSinkDetails, getRouteIdsForFlow }) {
  const candidates = [];
  const findingKeys = new Set();

  for (const sink of programModel.sinks) {
    if (sink.type !== 'DANGEROUS_CODE_EXECUTION') {
      continue;
    }
    const method = getSinkDetails(sink.id)?.signature?.method ?? sink.name;
    if (!CODE_EXECUTION_SINK_NAMES.has(method)) {
      continue;
    }
    const taint = getSinkTaint(sink.id);
    const executableArgument = taint?.roles
      ? taint.roles.find(({ role }) => role === 'executable-code')
      : getExecutableArgument(sink, taint ?? { arguments: [] });
    if (!executableArgument?.isTainted) {
      continue;
    }

    for (const sourceId of executableArgument.sourceIds) {
      const key = `${sourceId}\u0000${sink.id}`;
      if (findingKeys.has(key)) {
        continue;
      }
      findingKeys.add(key);
      const path = executableArgument.paths.find((entry) => entry.sourceId === sourceId);

      const routeIds = getRouteIdsForFlow(sourceId, sink.id, path?.relationships);
      candidates.push({
        type: RULE_IDS.CODE_EXECUTION,
        severity,
        sourceId,
        sinkId: sink.id,
        nodeIds: path && [sourceId, ...path.relationships.map(({ to }) => to)],
        routeId: routeIds[0] ?? null,
        routeIds,
        evidence: `Tainted HTTP input reaches ${sink.name} as executable code.`
      });
    }
  }

  return candidates;
}

const codeExecutionRule = {
  id: RULE_IDS.CODE_EXECUTION,
  detectionMethod: 'TAINT',
  requires: ['taintResult'],
  run
};

function collectCodeExecutionCandidates(programModel, taintResult = null) {
  if (!programModel) {
    return [];
  }
  return run(createAnalysisContext({ programModel, taintResult: taintResult ?? analyzeTaint(programModel) }));
}

function evaluateCodeExecution(programModel, taintResult = null, startIndex = 1) {
  return buildFindings(programModel, collectCodeExecutionCandidates(programModel, taintResult), startIndex);
}

module.exports = { codeExecutionRule, collectCodeExecutionCandidates, evaluateCodeExecution };
