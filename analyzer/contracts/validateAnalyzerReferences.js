const {
  RELATIONSHIP_ENDPOINTS,
  FLOW_RELATIONSHIP_TYPES,
  FUNCTION_OWNERSHIP_TYPES
} = require('./relationshipTypes');
const { getRegisteredRuleMetadata } = require('../rules/ruleMetadata');

// Run after JSON Schema validation so collections and fields have known shapes.
function validateAnalyzerReferences(output) {
  const errors = [];
  const entities = new Map();
  const files = new Set();
  const failedFiles = new Set();
  const diagnosedFiles = new Set();
  const ownership = new Map();
  const routeHandlers = new Map();
  const edges = new Set();
  const flowEdges = new Set();
  const report = (instancePath, keyword, message) => errors.push({ instancePath, keyword, message });

  for (const [index, { path, status }] of output.files.entries()) {
    const location = `/files/${index}/path`;
    if (files.has(path)) {
      report(location, 'duplicateFile', 'must be unique within the scan');
    }
    if (/^[a-z]:/i.test(path) || path.includes('\\') ||
        path.split('/').some((segment) => ['', '.', '..'].includes(segment))) {
      report(location, 'relativeFile', 'must be a normalized project-relative path');
    }
    files.add(path);
    if (status === 'FAILED') {
      failedFiles.add(path);
    }
  }

  const collections = ['routes', 'functions', 'sources', 'sinks', 'variables', 'findings'];
  for (const collection of collections) {
    for (const [index, entity] of output[collection].entries()) {
      const location = `/${collection}/${index}`;
      if (entities.has(entity.id)) {
        report(`${location}/id`, 'duplicateId', 'must be unique across scan entities');
      } else {
        entities.set(entity.id, { collection, entity });
      }
      if (!files.has(entity.file) || failedFiles.has(entity.file)) {
        report(`${location}/file`, 'fileReference', 'must reference a parsed file in this scan');
      }
    }
  }

  for (const [index, { from, to, type }] of output.relationships.entries()) {
    const location = `/relationships/${index}`;
    const [fromCollections, toCollection] = RELATIONSHIP_ENDPOINTS[type];
    if (!fromCollections.includes(entities.get(from)?.collection)) {
      report(`${location}/from`, 'relationshipReference', 'must reference a compatible starting entity');
    }
    if (entities.get(to)?.collection !== toCollection) {
      report(`${location}/to`, 'relationshipReference', 'must reference a compatible ending entity');
    }
    const key = JSON.stringify([from, to, type]);
    if (from === to || edges.has(key)) {
      report(location, 'relationshipReference', 'must be a unique relationship between distinct entities');
    }
    edges.add(key);

    if (FLOW_RELATIONSHIP_TYPES.has(type)) {
      flowEdges.add(JSON.stringify([from, to]));
    } else if (type === 'ROUTE_TO_FUNCTION') {
      if (routeHandlers.has(from)) {
        report(location, 'routeOwnership', 'must resolve a route to at most one handler');
      }
      routeHandlers.set(from, to);
    } else {
      if (ownership.has(to) || entities.get(to)?.entity.functionId !== from) {
        report(location, 'functionOwnership', 'must match the entity functionId and be its only ownership edge');
      }
      ownership.set(to, from);
    }
  }

  for (const collection of Object.keys(FUNCTION_OWNERSHIP_TYPES)) {
    for (const [index, { id, functionId }] of output[collection].entries()) {
      if (functionId !== null &&
          (entities.get(functionId)?.collection !== 'functions' || ownership.get(id) !== functionId)) {
        report(`/${collection}/${index}/functionId`, 'functionOwnership',
          'must reference a function with a matching ownership edge');
      }
    }
  }

  const enabledRules = new Set(output.coverage.enabledRuleIds);
  if (enabledRules.size !== output.coverage.enabledRuleIds.length) {
    report('/coverage/enabledRuleIds', 'scanCoverage', 'must contain unique rule IDs');
  }
  for (const [index, finding] of output.findings.entries()) {
    const { flow, routeIds } = finding;
    const location = `/findings/${index}`;
    const metadata = getRegisteredRuleMetadata(finding.type);
    if (!enabledRules.has(finding.type)) {
      report(`${location}/type`, 'scanCoverage', 'must reference an enabled rule');
    }
    if (finding.detectionMethod !== metadata?.detectionMethod) {
      report(`${location}/detectionMethod`, 'ruleMetadata', 'must match the shared rule registry');
    }
    if (!metadata || finding.cweIds.length !== metadata.cweIds.length ||
        new Set(finding.cweIds).size !== finding.cweIds.length ||
        finding.cweIds.some((id) => !metadata.cweIds.includes(id))) {
      report(`${location}/cweIds`, 'ruleMetadata', 'must match the shared rule registry');
    }
    if (new Set(routeIds).size !== routeIds.length || routeIds.some((id) => entities.get(id)?.collection !== 'routes')) {
      report(`${location}/routeIds`, 'routeReference', 'must contain unique IDs of routes in this scan');
    }
    const route = routeIds.length === 1 ? entities.get(routeIds[0])?.entity : undefined;
    const display = route?.path ? `${route.method} ${route.path}` : null;
    if (finding.route !== display) {
      report(`${location}/route`, 'routeDisplay', 'must match the single known route path or be null');
    }
    if (flow === null) {
      continue;
    }
    if (finding.detectionMethod === 'PATTERN' || finding.detectionMethod === 'CONFIGURATION') {
      report(`${location}/flow`, 'flowReference', 'must be null for a standalone pattern or configuration finding');
    }

    const { sourceId, sinkId, nodeIds } = flow;
    const source = entities.get(sourceId);
    const sink = entities.get(sinkId);
    if (source?.collection !== 'sources' || sink?.collection !== 'sinks') {
      report(`${location}/flow`, 'flowReference', 'must reference an existing source and sink');
    }
    if (source?.collection === 'sources' && finding.source !== null && finding.source !== source.entity.expression) {
      report(`${location}/source`, 'flowDisplay', 'must match the referenced source or be null');
    }
    if (sink?.collection === 'sinks') {
      if (finding.sink !== null && finding.sink !== sink.entity.name) {
        report(`${location}/sink`, 'flowDisplay', 'must match the referenced sink or be null');
      }
      if (finding.detectionMethod === 'TAINT' && (finding.file !== sink.entity.file || finding.line !== sink.entity.line)) {
        report(location, 'flowLocation', 'must use the referenced sink file and line for a taint finding');
      }
    }
    if (nodeIds.length < 2 || nodeIds[0] !== sourceId || nodeIds.at(-1) !== sinkId ||
        nodeIds.slice(1).some((id, offset) => !flowEdges.has(JSON.stringify([nodeIds[offset], id])))) {
      report(`${location}/flow/nodeIds`, 'flowReference', 'must follow data-flow edges from source to sink in order');
    }
    const sourceOwner = source?.entity.functionId;
    if (routeIds.some((id) => !sourceOwner || routeHandlers.get(id) !== sourceOwner)) {
      report(`${location}/routeIds`, 'routeOwnership', 'must link to the function owning the flow source');
    }
  }

  for (const [index, diagnostic] of output.diagnostics.entries()) {
    if (!files.has(diagnostic.file)) {
      report(`/diagnostics/${index}/file`, 'fileReference', 'must reference a file in this scan');
    }
    diagnosedFiles.add(diagnostic.file);
  }
  if ([...failedFiles].some((file) => !diagnosedFiles.has(file))) {
    report('/diagnostics', 'scanCoverage', 'must explain every failed file');
  }
  if ((failedFiles.size > 0 && output.coverage.status !== 'PARTIAL') ||
      (output.coverage.status === 'PARTIAL' && output.diagnostics.length === 0)) {
    report('/coverage/status', 'scanCoverage', 'must report partial analysis with diagnostics for known failures');
  }
  const expectedCounts = {
    filesAnalyzed: output.files.length - failedFiles.size,
    routesFound: output.routes.length,
    functionsFound: output.functions.length,
    sourcesFound: output.sources.length,
    sinksFound: output.sinks.length,
    variablesFound: output.variables.length,
    relationshipsFound: output.relationships.length,
    findingsFound: output.findings.length
  };
  for (const [field, count] of Object.entries(expectedCounts)) {
    if (output.summary[field] !== count) {
      report(`/summary/${field}`, 'summaryCount', 'must match the scan results');
    }
  }
  return errors;
}

module.exports = { validateAnalyzerReferences };
