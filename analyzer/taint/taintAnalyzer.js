const { getProgramModelContext } = require('../model/programModel');

const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');

const MAX_PATH_EDGES = 128;
const MAX_SINK_STEPS = 4096;
const MAX_SCAN_STEPS = 200000;

function compareRelationships(left, right) {
  return `${left.from}\u0000${left.to}\u0000${left.type}`.localeCompare(
    `${right.from}\u0000${right.to}\u0000${right.type}`
  );
}

function buildIncomingRelationships(programModel) {
  const incoming = new Map();

  for (const relationship of programModel.relationships) {
    if (!FLOW_RELATIONSHIP_TYPES.has(relationship.type)) {
      continue;
    }

    const relationships = incoming.get(relationship.to) ?? [];
    relationships.push(relationship);
    incoming.set(relationship.to, relationships);
  }

  for (const relationships of incoming.values()) {
    relationships.sort(compareRelationships);
  }

  return incoming;
}

function* findSourcePaths(edge, sourceIds, incomingRelationships, budget) {
  const stack = [{ edge, next: 0 }];
  const visited = new Set([edge.from, edge.to]);
  while (stack.length) {
    const frame = stack.at(-1);
    const current = frame.edge.from;
    const incoming = incomingRelationships.get(current) ?? [];
    if (sourceIds.has(current)) {
      yield stack.map((entry) => entry.edge).reverse();
    } else if (frame.next < incoming.length) {
      if (!budget.takeStep()) {
        return;
      }
      const next = incoming[frame.next++];
      if (!visited.has(next.from)) {
        if (stack.length < MAX_PATH_EDGES) {
          visited.add(next.from);
          stack.push({ edge: next, next: 0 });
        } else {
          budget.limited = true;
        }
      }
      continue;
    }
    stack.pop();
    visited.delete(current);
  }
}

function getPathOperations(path, modelContext) {
  const operations = [];

  for (const relationship of path) {
    if (relationship.type === 'VARIABLE_TO_VARIABLE' || relationship.type === 'ASSIGNMENT') {
      const values = modelContext?.variableValues.get(relationship.to) ?? [];
      const value = values.find((candidate) => (
        candidate.expression.sourceIds.includes(relationship.from) ||
        candidate.expression.variableIds.includes(relationship.from)
      ));
      if (value) {
        operations.push(value.expression.kind, ...(value.expression.operationsById?.[relationship.from] ?? []));
      }
    }
  }

  return [...new Set(operations)];
}

function createArgumentTaint(argument, argumentIndex, sinkEdges, sourceIds, incomingRelationships, modelContext, budget) {
  const pathsByKey = new Map();
  const directNodeIds = [...argument.sourceIds, ...argument.variableIds].sort();

  for (const nodeId of new Set(directNodeIds)) {
    const edge = sinkEdges.get(nodeId);
    if (!edge) {
      continue;
    }
    if (!budget.takeStep()) {
      break;
    }
    for (const path of findSourcePaths(edge, sourceIds, incomingRelationships, budget)) {
      const key = path.map((relationship) => (
        `${relationship.from}|${relationship.to}|${relationship.type}`
      )).join('>');
      pathsByKey.set(key, path);
    }
  }

  const paths = [...pathsByKey.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([, path]) => ({
      operations: [...getPathOperations(path, modelContext), argument.kind,
        ...(argument.operationsById?.[path.at(-1).from] ?? [])],
      relationships: path,
      sourceId: path[0]?.from ?? null
    }));
  const taintSourceIds = [...new Set(paths.map((path) => path.sourceId).filter(Boolean))].sort();

  return {
    argumentIndex,
    expressionKind: argument.kind,
    isTainted: taintSourceIds.length > 0,
    paths,
    sourceIds: taintSourceIds,
    ...(argument.safety?.length ? { safety: argument.safety } : {}),
    ...(argument.unknownReturn ? { unknownReturn: true } : {})
  };
}

function analyzeTaint(programModel) {
  const modelContext = getProgramModelContext(programModel);
  const sourceIds = new Set(programModel.sources.map((source) => source.id));
  const incomingRelationships = buildIncomingRelationships(programModel);
  const limitedFiles = new Set();
  const unresolvedFiles = new Set();
  let scanSteps = 0;
  const sinkResults = programModel.sinks.map((sink) => {
    let sinkSteps = 0;
    const budget = {
      limited: false,
      takeStep() {
        if (sinkSteps >= MAX_SINK_STEPS || scanSteps >= MAX_SCAN_STEPS) {
          this.limited = true;
          return false;
        }
        sinkSteps++;
        scanSteps++;
        return true;
      }
    };
    const sinkEdges = new Map((incomingRelationships.get(sink.id) ?? [])
      .filter(({ type }) => type === 'DATA_FLOW').map((edge) => [edge.from, edge]));
    const sinkDetails = modelContext?.sinkDetails.get(sink.id) ?? { arguments: [], isParameterized: false };
    const trace = (expression, index) =>
      createArgumentTaint(expression, index, sinkEdges, sourceIds, incomingRelationships, modelContext, budget);
    const roles = sinkDetails.roleInputs?.map(({ expression, queryRisk, ...role }) => ({
      ...role, ...trace(expression, role.index),
      ...(queryRisk ? { queryRisk: trace(queryRisk, role.index) } : {})
    }));
    const directRoles = new Map(roles?.filter(({ propertyPath }) => propertyPath.length === 0)
      .map((role) => [role.index, role]));
    const argumentsTaint = sinkDetails.arguments.map((argument, index) => roles
      ? (directRoles.get(index) ?? trace({ kind: argument.kind, sourceIds: [], variableIds: [] }, index))
      : trace(argument, index));
    const sourceIdsForSink = [...new Set((roles ?? argumentsTaint).flatMap(({ sourceIds, queryRisk }) =>
      [...sourceIds, ...(queryRisk?.sourceIds ?? [])]))].sort();
    const signature = sinkDetails.signature;
    const unresolvedShell = signature?.shellMode === 'unknown' &&
      ['spawn', 'spawnSync'].includes(signature.method) &&
      signature.roles.some(({ role }) => role === 'executable-arguments');
    const verifiesDestination = signature?.htmlContext === 'explicit-html' ||
      ['DATABASE', 'COMMAND_EXECUTION', 'DANGEROUS_CODE_EXECUTION', 'HTTP_REQUEST', 'DOCUMENT_DATABASE',
        'REGEX_EVALUATION', 'DESERIALIZATION'].includes(sink.type);
    if (unresolvedShell || (verifiesDestination &&
        (roles ?? argumentsTaint).some(({ unknownReturn, queryRisk }) => unknownReturn || queryRisk?.unknownReturn))) {
      unresolvedFiles.add(sink.file);
    }
    if (budget.limited) {
      limitedFiles.add(sink.file);
    }

    return {
      arguments: argumentsTaint,
      isParameterized: sinkDetails.isParameterized,
      isTainted: sourceIdsForSink.length > 0,
      sinkId: sink.id,
      sourceIds: sourceIdsForSink,
      ...(roles ? { roles } : {}),
      ...(sinkDetails.safety?.length ? { safety: sinkDetails.safety } : {})
    };
  });

  const diagnostics = [...new Set([...limitedFiles, ...unresolvedFiles])].sort().map((file) => ({
    file, code: 'RULE_INCOMPLETE', message: limitedFiles.has(file)
      ? 'Taint path analysis reached an exploration limit.'
      : 'A security-sensitive argument or invocation option could not be resolved.'
  }));
  return { sinks: sinkResults, ...(diagnostics.length ? { diagnostics } : {}) };
}

function getSinkTaint(taintResult, sinkId) {
  return taintResult.sinks.find((sink) => sink.sinkId === sinkId) ?? null;
}

module.exports = {
  analyzeTaint,
  getSinkTaint
};
