const { buildFindings } = require('../output/findingBuilder');
const { createAnalysisContext } = require('../model/analysisContext');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { severity = 'high' } = getImplementedRuleMetadata(RULE_IDS.SQL_INJECTION);

const UNSAFE_SQL_OPERATIONS = new Set(['STRING_CONCATENATION', 'TEMPLATE_LITERAL']);

function describeUnsafeOperation(path) {
  if (path.operations.includes('TEMPLATE_LITERAL')) {
    return 'a template literal';
  }

  return path.operations.includes('STRING_CONCATENATION') ? 'string concatenation' : 'untrusted statement text';
}

function run({ programModel, getSinkTaint, getRouteIdsForFlow }) {
  const candidates = [];
  const findingKeys = new Set();

  for (const sink of programModel.sinks) {
    if (sink.type !== 'DATABASE') {
      continue;
    }

    const sinkTaint = getSinkTaint(sink.id);
    if (!sinkTaint || sinkTaint.isParameterized) {
      continue;
    }

    const statementRole = sinkTaint.roles?.find(({ role }) => role === 'query-text');
    const queryArgument = sinkTaint.roles ? statementRole : sinkTaint.arguments[0];
    if (!queryArgument?.isTainted) {
      continue;
    }

    for (const path of queryArgument.paths) {
      if (!statementRole && !path.operations.some((operation) => UNSAFE_SQL_OPERATIONS.has(operation))) {
        continue;
      }
      const key = `${path.sourceId}\u0000${sink.id}`;
      if (findingKeys.has(key)) {
        continue;
      }
      findingKeys.add(key);

      const routeIds = getRouteIdsForFlow(path.sourceId, sink.id, path?.relationships);
      candidates.push({
        type: RULE_IDS.SQL_INJECTION,
        severity,
        sourceId: path.sourceId,
        sinkId: sink.id,
        nodeIds: [path.sourceId, ...path.relationships.map(({ to }) => to)],
        routeId: routeIds[0] ?? null,
        routeIds,
        evidence: `Tainted HTTP input reaches a database query through ${describeUnsafeOperation(path)}.`
      });
    }
  }

  return candidates;
}

const sqlInjectionRule = {
  id: RULE_IDS.SQL_INJECTION,
  detectionMethod: 'TAINT',
  requires: ['taintResult'],
  run
};

function collectSqlInjectionCandidates(programModel, taintResult = null) {
  if (!programModel) {
    return [];
  }
  return run(createAnalysisContext({ programModel, taintResult: taintResult ?? analyzeTaint(programModel) }));
}

function evaluateSqlInjection(programModel, taintResult = null, startIndex = 1) {
  return buildFindings(programModel, collectSqlInjectionCandidates(programModel, taintResult), startIndex);
}

module.exports = { sqlInjectionRule, collectSqlInjectionCandidates, evaluateSqlInjection };
