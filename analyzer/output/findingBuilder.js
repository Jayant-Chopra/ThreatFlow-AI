const { RULE_IDS, getRegisteredRuleMetadata } = require('../rules/ruleMetadata');
const { InvalidFindingCandidateError } = require('../rules/ruleErrors');
const { FLOW_RELATIONSHIP_TYPES } = require('../contracts/relationshipTypes');

function buildOutput(programModel) {
  return programModel.toOutput();
}

const FINDING_TYPES = Object.freeze({
  [RULE_IDS.SQL_INJECTION]: { severity: 'HIGH', title: 'Potential SQL Injection' },
  [RULE_IDS.COMMAND_INJECTION]: { severity: 'HIGH', title: 'Potential Command Injection' },
  [RULE_IDS.CODE_EXECUTION]: { severity: 'HIGH', title: 'Potential Dangerous Code Execution' }
});
const TYPE_ALIASES = Object.freeze({ DANGEROUS_CODE_EXECUTION: RULE_IDS.CODE_EXECUTION });
const SEVERITIES = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const CONFIDENCES = new Set(['LOW', 'MEDIUM', 'HIGH']);

function formatFindingId(index) {
  return `finding_${String(index).padStart(3, '0')}`;
}

function normalizeFindingType(type) {
  const normalizedType = Object.hasOwn(TYPE_ALIASES, type) ? TYPE_ALIASES[type] : type;
  if (!getRegisteredRuleMetadata(normalizedType)) {
    throw new InvalidFindingCandidateError('Unsupported finding type.');
  }
  return normalizedType;
}

function normalizeSeverity(severity, type) {
  const value = severity ?? FINDING_TYPES[type]?.severity;
  const normalizedSeverity = typeof value === 'string' ? value.toUpperCase() : null;
  if (!SEVERITIES.has(normalizedSeverity)) {
    throw new InvalidFindingCandidateError('Unsupported finding severity.');
  }
  return normalizedSeverity;
}

function resolveRoute(routeId, routesById) {
  if (!routeId) {
    return null;
  }

  const route = routesById.get(routeId);
  if (!route) {
    throw new InvalidFindingCandidateError('Finding references unknown route.');
  }

  return route.path === null ? null : `${route.method} ${route.path}`;
}

function isText(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function resolveRouteIds(candidate, routesById) {
  const routeIds = candidate.routeIds === undefined
    ? (candidate.routeId == null ? [] : [candidate.routeId])
    : candidate.routeIds;
  if (!Array.isArray(routeIds)) {
    throw new InvalidFindingCandidateError('Finding routeIds must be an array of route IDs.');
  }
  if (candidate.routeId != null && !routeIds.includes(candidate.routeId)) {
    throw new InvalidFindingCandidateError('Finding routeId must be included in routeIds.');
  }
  for (const id of routeIds) {
    if (!isText(id)) {
      throw new InvalidFindingCandidateError('Finding routeIds must be an array of route IDs.');
    }
    resolveRoute(id, routesById);
  }
  return [...new Set(routeIds)].sort();
}

function resolveFlow(candidate, source, sink, flowEdges, allowedNodes) {
  if (!source && !sink && candidate.sourceId == null && candidate.sinkId == null) {
    if (candidate.nodeIds != null) {
      throw new InvalidFindingCandidateError('Finding flow path requires source and sink references.');
    }
    return null;
  }
  if (!source || !sink) {
    throw new InvalidFindingCandidateError('Finding candidate sourceId and sinkId must reference Program Model entities.');
  }
  const { nodeIds } = candidate;
  if (nodeIds !== undefined && (
    !Array.isArray(nodeIds) || nodeIds.length < 2 ||
    nodeIds[0] !== source.id || nodeIds.at(-1) !== sink.id ||
    nodeIds.some((id) => !allowedNodes.has(id)) ||
    new Set(nodeIds).size !== nodeIds.length ||
    nodeIds.slice(1).some((to, index) => !flowEdges.has(JSON.stringify([nodeIds[index], to])))
  )) {
    throw new InvalidFindingCandidateError('Finding nodeIds must describe a verified ordered data-flow path.');
  }
  return { sourceId: source.id, sinkId: sink.id, nodeIds: nodeIds ? [...nodeIds] : null };
}

function buildInternalFindings(programModel, candidates, startIndex = 1, { requireVerifiedFlow = false } = {}) {
  if (!programModel) {
    return [];
  }

  const sourcesById = new Map(programModel.sources.map((source) => [source.id, source]));
  const sinksById = new Map(programModel.sinks.map((sink) => [sink.id, sink]));
  const routesById = new Map(programModel.routes.map((route) => [route.id, route]));
  const functionIds = new Set(programModel.functions.map(({ id }) => id));
  const files = new Set(programModel.files.filter(({ status }) => status === 'PARSED').map(({ path }) => path));
  const flowNodes = new Set([...sourcesById.keys(), ...sinksById.keys(), ...programModel.variables.map(({ id }) => id)]);
  const flowEdges = new Set(programModel.relationships.filter(({ type }) => FLOW_RELATIONSHIP_TYPES.has(type))
    .map(({ from, to }) => JSON.stringify([from, to])));
  const findings = [];
  const findingKeys = new Set();

  function addCandidate(candidate) {
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
      throw new InvalidFindingCandidateError('Finding candidate must be an object.');
    }
    const type = normalizeFindingType(candidate.type);
    const metadata = getRegisteredRuleMetadata(type);
    const { detectionMethod, cweIds } = metadata;
    if (candidate.detectionMethod !== undefined && candidate.detectionMethod !== detectionMethod) {
      throw new InvalidFindingCandidateError(`Finding detectionMethod must match the shared rule registry for ${type}.`);
    }
    if (detectionMethod === 'TAINT' &&
        (!isText(candidate.sourceId) || !isText(candidate.sinkId) || !isText(candidate.evidence))) {
      throw new InvalidFindingCandidateError('Finding candidate requires sourceId, sinkId, and non-empty evidence.');
    }
    if (!isText(candidate.evidence)) {
      throw new InvalidFindingCandidateError('Finding candidate requires non-empty evidence.');
    }
    const source = sourcesById.get(candidate.sourceId);
    const sink = sinksById.get(candidate.sinkId);
    const flow = resolveFlow(candidate, source, sink, flowEdges, flowNodes);
    if (flow && (detectionMethod === 'PATTERN' || detectionMethod === 'CONFIGURATION')) {
      throw new InvalidFindingCandidateError(`Standalone ${detectionMethod} findings cannot include a flow.`);
    }
    if (flow && !flow.nodeIds && (requireVerifiedFlow || metadata.implementationStatus !== 'BASELINE')) {
      throw new InvalidFindingCandidateError('Finding flow requires a verified ordered data-flow path.');
    }

    const file = sink ? sink.file : candidate.file;
    const line = sink ? sink.line : candidate.line;
    if (!files.has(file) || !Number.isInteger(line) || line < 1 ||
        (candidate.file !== undefined && candidate.file !== file) ||
        (candidate.line !== undefined && candidate.line !== line)) {
      throw new InvalidFindingCandidateError('Finding location must reference a parsed Program Model file and a positive line.');
    }
    const functionId = sink ? (sink.functionId ?? null) : (candidate.functionId ?? null);
    if (sink && candidate.functionId != null && candidate.functionId !== functionId) {
      throw new InvalidFindingCandidateError('Finding functionId must match the sink owner.');
    }
    if (functionId !== null && !functionIds.has(functionId)) {
      throw new InvalidFindingCandidateError('Finding references unknown function.');
    }
    const routeIds = resolveRouteIds(candidate, routesById);
    const confidence = candidate.confidence ?? (FINDING_TYPES[type] ? 'MEDIUM' : null);
    if (!CONFIDENCES.has(confidence)) {
      throw new InvalidFindingCandidateError('Finding confidence must be LOW, MEDIUM, or HIGH.');
    }
    const title = candidate.title ?? FINDING_TYPES[type]?.title;
    if (!isText(title)) {
      throw new InvalidFindingCandidateError('Finding candidate requires a non-empty title.');
    }
    const severity = normalizeSeverity(candidate.severity ?? metadata.severity, type);
    const { column } = candidate;
    if (column !== undefined && (!Number.isInteger(column) || column < 1)) {
      throw new InvalidFindingCandidateError('Finding column must be a positive integer when supplied.');
    }
    const key = JSON.stringify(flow ? [type, source.id, sink.id] : [type, file, line, column]);
    if (findingKeys.has(key)) {
      return;
    }
    findingKeys.add(key);

    findings.push({
      id: formatFindingId(startIndex + findings.length),
      type,
      severity,
      title: title.trim(),
      confidence,
      cweIds,
      detectionMethod,
      file,
      line,
      source: source?.expression ?? null,
      sink: sink?.name ?? null,
      route: routeIds.length === 1 ? resolveRoute(routeIds[0], routesById) : null,
      legacyRoute: candidate.routeId == null ? undefined : resolveRoute(candidate.routeId, routesById),
      routeIds,
      functionId,
      ...(column === undefined ? {} : { column }),
      flow,
      evidence: candidate.evidence.trim()
    });
  }

  for (const candidate of candidates) {
    try {
      addCandidate(candidate);
    } catch (error) {
      if (error instanceof InvalidFindingCandidateError) {
        error.file = sinksById.get(candidate?.sinkId)?.file ?? candidate?.file;
      }
      throw error;
    }
  }
  return findings;
}

function toLegacyFinding({ id, type, severity, title, file, line, source, sink, route, evidence, legacyRoute = route }) {
  return { id, type, severity, title, file, line, source, sink, route: legacyRoute, evidence };
}

function buildFindings(programModel, candidates, startIndex = 1) {
  return buildInternalFindings(programModel, candidates, startIndex).map(toLegacyFinding);
}

module.exports = {
  buildFindings,
  buildInternalFindings,
  buildOutput,
  toLegacyFinding,
  normalizeFindingType,
  normalizeSeverity
};
