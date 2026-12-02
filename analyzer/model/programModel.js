const { analyzeLocalFlow } = require('./localFlow');
const { commonSafety, safetyFact } = require('./safetyFacts');
const { resolveLocalCall } = require('./localCalls');
const { buildModuleProvenance } = require('./moduleProvenance');
const { findExpressRequests, isExpressReceiver } = require('./expressRequests');
const { collectCookieConfiguration } = require('./cookieConfiguration');
const { collectJwtVerification } = require('./jwtVerification');
const { collectErrorExposure } = require('./errorExposure');
const { collectRandomnessUsage } = require('./randomnessUsage');
const { collectTlsConfiguration } = require('./tlsVerification');
const { collectUploadConfiguration } = require('./uploadConfiguration');
const { FUNCTION_OWNERSHIP_TYPES } = require('../contracts/relationshipTypes');
const { serializeAnalyzerOutput } = require('../output/serializeAnalyzerOutput');
const { collectCredentialEvidence, createEvidenceRedactor } = require('../output/safeEvidence');

const { extractRoutes, getRouteContext } = require('../extractors/routeExtractor');
const { extractFunctions, getFunctionContext } = require('../extractors/functionExtractor');
const { extractSources, getSourceContext } = require('../extractors/sourceExtractor');
const { extractSinks, getSinkContext } = require('../extractors/sinkExtractor');
const { getRoleExpression, hasSqlParameterBinding } = require('../extractors/sinkSignatures');
const { extractVariables, formatVariableId, getVariableContext } = require('../extractors/variableExtractor');

const COLLECTION_NAMES = [
  'files',
  'routes',
  'functions',
  'sources',
  'sinks',
  'variables',
  'relationships',
  'findings',
  'diagnostics'
];
const modelContexts = new WeakMap();

class ProgramModel {
  constructor(project) {
    this.project = project;
    for (const collectionName of COLLECTION_NAMES) {
      this[collectionName] = [];
    }
  }

  toOutput(enabledRuleIds = []) {
    return serializeAnalyzerOutput(this, enabledRuleIds, getProgramModelContext(this)?.redactEvidence);
  }
}

function getProgramModelContext(programModel) {
  return modelContexts.get(programModel) ?? null;
}

function expressionKey(node) {
  return `${node.type}:${node.start}:${node.end}`;
}

function getExpressionDetails(programModel, file, node) {
  return node ? getProgramModelContext(programModel)?.expressionsByFile.get(file)?.get(expressionKey(node)) ?? null : null;
}

function getCallDetails(programModel, file, node) {
  return node ? getProgramModelContext(programModel)?.callsByFile.get(file)?.get(expressionKey(node)) ?? null : null;
}

function mergeDescriptors(a, b) {
  if (!a) {
    return b;
  }
  const operationsById = { ...a.operationsById };
  for (const [id, operations] of Object.entries(b.operationsById ?? {})) {
    operationsById[id] = [...new Set([...(operationsById[id] ?? []), ...operations])];
  }
  const safety = commonSafety([a, b]);
  return {
    kind: b.kind,
    sourceIds: [...new Set([...a.sourceIds, ...b.sourceIds])],
    variableIds: [...new Set([...a.variableIds, ...b.variableIds])],
    ...(Object.keys(operationsById).length ? { operationsById } : {}),
    ...(safety.length ? { safety } : {}),
    ...(a.unknownReturn || b.unknownReturn ? { unknownReturn: true } : {})
  };
}

function buildProgramModel(parsedFiles, project = { name: 'unknown', path: '' }) {
  const programModel = new ProgramModel(project);
  const modelContext = {
    parsedFiles: parsedFiles.filter((file) => file?.ast).map(({ file, ast }) => ({ file, ast })),
    entityFunctionIds: new Map(),
    routeIdsByFunctionId: new Map(),
    sinkDetails: new Map(),
    sourceDetails: new Map(),
    variableValues: new Map(),
    bindingDetails: new Map(),
    expressionsByFile: new Map(),
    callsByFile: new Map()
  };
  const sourceIdsByNode = new Map();
  const destructuredSourcesByNode = new Map();
  const sinkByNode = new Map();
  const variableIdsByBinding = new Map();
  const functionIdsByBinding = new Map();
  const functionIdsByNode = new Map();
  const functionNodesById = new Map();

  for (const parsedFile of parsedFiles) {
    if (parsedFile?.file) {
      programModel.files.push({
        path: parsedFile.file,
        language: 'JavaScript',
        status: parsedFile.ast ? 'PARSED' : 'FAILED'
      });
      if (parsedFile.error) {
        programModel.diagnostics.push({
          file: parsedFile.file,
          code: parsedFile.error.type,
          message: parsedFile.error.message
        });
      }
    }

    const functions = extractFunctions(parsedFile, programModel.functions.length + 1);
    const variables = extractVariables(parsedFile, programModel.variables.length + 1);

    programModel.functions.push(...functions);
    programModel.variables.push(...variables);

    for (const functionRecord of functions) {
      const functionContext = getFunctionContext(functionRecord);
      if (functionContext?.binding) {
        functionIdsByBinding.set(functionContext.binding, functionRecord.id);
      }
      if (functionContext?.node) {
        functionIdsByNode.set(functionContext.node, functionRecord.id);
        functionNodesById.set(functionRecord.id, functionContext.node);
      }
    }

    for (const variable of variables) {
      const variableContext = getVariableContext(variable);
      if (variableContext?.binding) {
        variableIdsByBinding.set(variableContext.binding, variable.id);
        const location = (variableContext.declarationNodes[0] ?? variableContext.assignmentNodes[0])?.loc?.start;
        modelContext.bindingDetails.set(variable.id, {
          bindingId: variable.id,
          kind: variableContext.binding.kind,
          file: variable.file,
          line: variable.line,
          column: location ? location.column + 1 : null
        });
      }
    }

  }

  const getApiProvenance = buildModuleProvenance(parsedFiles, functionIdsByBinding, functionIdsByNode);
  modelContext.getApiProvenance = getApiProvenance;
  modelContext.sinkProvenance = new Map();
  const routesByNode = new Map();
  for (const parsedFile of parsedFiles) {
    const routes = extractRoutes(parsedFile, programModel.routes.length + 1, (receiver) =>
      isExpressReceiver(receiver, (node) => getApiProvenance(parsedFile.file, node)));
    programModel.routes.push(...routes);
    for (const route of routes) {
      routesByNode.set(getRouteContext(route).node, route);
    }
  }
  const requests = findExpressRequests(parsedFiles, getApiProvenance, routesByNode, functionNodesById, functionIdsByBinding);
  const getFunctionId = (node) => functionIdsByNode.get(node);
  const credentials = collectCredentialEvidence(parsedFiles, getApiProvenance, getFunctionId);
  const cookies = collectCookieConfiguration(parsedFiles, requests, getApiProvenance, getFunctionId);
  const jwt = collectJwtVerification(parsedFiles, requests, getApiProvenance, getFunctionId);
  const errors = collectErrorExposure(parsedFiles, requests, getApiProvenance, getFunctionId);
  const tls = collectTlsConfiguration(parsedFiles, getApiProvenance, getFunctionId);
  modelContext.redactEvidence = createEvidenceRedactor(new Set([
    ...credentials.values, ...cookies.sensitiveValues, ...jwt.sensitiveValues, ...errors.sensitiveValues, ...tls.sensitiveValues
  ]));
  modelContext.credentialSites = credentials.sites.map((site) => ({
    ...site, evidence: modelContext.redactEvidence(site.evidence)
  }));
  modelContext.cookieConfigurationSites = cookies.sites;
  modelContext.jwtVerificationSites = jwt.sites;
  modelContext.errorExposureSites = errors.sites;
  modelContext.tlsConfigurationSites = tls.sites;
  modelContext.uploadConfigurationSites = collectUploadConfiguration(parsedFiles, routesByNode, getApiProvenance);
  modelContext.randomnessSites = collectRandomnessUsage(parsedFiles, requests, programModel.routes,
    getApiProvenance, functionIdsByBinding, functionIdsByNode);
  for (const parsedFile of parsedFiles) {
    const getOrigin = (node) => getApiProvenance(parsedFile.file, node);
    const regexIssues = new Set();
    const sinks = extractSinks(parsedFile, programModel.sinks.length + 1, {
      getOrigin, requests, onRegexIssue: (issue) => regexIssues.add(issue)
    });
    for (const issue of regexIssues) {
      programModel.diagnostics.push({
        file: parsedFile.file, code: 'RULE_INCOMPLETE', message: issue === 'limit'
          ? 'Regular expression structure analysis reached a size or nesting limit.'
          : 'Regular expression structure analysis encountered a malformed static pattern.'
      });
    }
    programModel.sinks.push(...sinks);
    for (const sink of sinks) {
      const { node, functionNode, signature } = getSinkContext(sink);
      sinkByNode.set(node, sink);
      modelContext.sinkProvenance.set(sink.id, signature?.api ?? getOrigin(node));
      sink.functionId = functionIdsByNode.get(functionNode) ?? null;
      if (sink.functionId) {
        modelContext.entityFunctionIds.set(sink.id, sink.functionId);
      }
    }
    const sources = extractSources(parsedFile, programModel.sources.length + 1, requests);
    programModel.sources.push(...sources);
    for (const source of sources) {
      const { node, functionNode, targetBinding, declarator, details } = getSourceContext(source);
      if (declarator) {
        const assignments = destructuredSourcesByNode.get(declarator) ?? [];
        assignments.push({ sourceId: source.id, variableId: variableIdsByBinding.get(targetBinding) });
        destructuredSourcesByNode.set(declarator, assignments);
      } else {
        sourceIdsByNode.set(node, source.id);
      }
      modelContext.sourceDetails.set(source.id, details);
      source.functionId = functionIdsByNode.get(functionNode) ?? null;
      if (source.functionId) {
        modelContext.entityFunctionIds.set(source.id, source.functionId);
      }
    }
  }

  const entityIds = new Set([
    ...programModel.routes,
    ...programModel.functions,
    ...programModel.variables,
    ...programModel.sources,
    ...programModel.sinks
  ].map((entity) => entity.id));
  const relationshipKeys = new Set();

  function addRelationship(from, to, type) {
    if (!from || !to || from === to || !entityIds.has(from) || !entityIds.has(to)) {
      return;
    }

    const key = `${from}\u0000${to}\u0000${type}`;
    if (!relationshipKeys.has(key)) {
      relationshipKeys.add(key);
      programModel.relationships.push({ from, to, type });
    }
  }

  function connectExpressionToVariable(expression, variableId, kind) {
    for (const sourceId of expression.sourceIds) {
      addRelationship(sourceId, variableId, 'ASSIGNMENT');
    }
    for (const referencedVariableId of expression.variableIds) {
      addRelationship(referencedVariableId, variableId, 'VARIABLE_TO_VARIABLE');
    }

    const values = modelContext.variableValues.get(variableId) ?? [];
    values.push({ kind, expression });
    modelContext.variableValues.set(variableId, values);
  }

  function connectExpressionToSink(expression, sinkId) {
    for (const sourceId of expression.sourceIds) {
      addRelationship(sourceId, sinkId, 'DATA_FLOW');
    }
    for (const variableId of expression.variableIds) {
      addRelationship(variableId, sinkId, 'DATA_FLOW');
    }
  }

  const limitedFiles = new Set();
  for (const parsedFile of parsedFiles) {
    if (parsedFile?.ast) {
      modelContext.expressionsByFile.set(parsedFile.file, new Map());
      modelContext.callsByFile.set(parsedFile.file, new Map());
    }
  }
  analyzeLocalFlow(parsedFiles, {
    getApiProvenance,
    sourceIdsByNode,
    destructuredSourcesByNode,
    variableIdsByBinding,
    functionIdsByNode,
    resolveCall(nodePath, file) {
      return resolveLocalCall(nodePath, file, getApiProvenance, functionIdsByBinding, functionIdsByNode);
    },
    addVariable(name, file, node, bindingId, kind, callSite) {
      const id = formatVariableId(programModel.variables.length + 1);
      const { line, column } = node.loc.start;
      programModel.variables.push({ id, name, file, line });
      entityIds.add(id);
      modelContext.bindingDetails.set(id, {
        bindingId: bindingId ?? id, kind, file, line, column: column + 1, ...(callSite ? { callSite } : {})
      });
      return id;
    },
    connectVariable: connectExpressionToVariable,
    onExpression(file, node, descriptor) {
      const expressions = modelContext.expressionsByFile.get(file);
      const key = expressionKey(node);
      expressions.set(key, {
        file,
        line: node.loc?.start.line ?? null,
        column: node.loc ? node.loc.start.column + 1 : null,
        ...mergeDescriptors(expressions.get(key), descriptor)
      });
    },
    onCall(file, node, record) {
      const calls = modelContext.callsByFile.get(file);
      const key = expressionKey(node);
      const records = calls.get(key) ?? [];
      records.push(record);
      calls.set(key, records);
    },
    onLimit(file) {
      if (!limitedFiles.has(file)) {
        limitedFiles.add(file);
        programModel.diagnostics.push({
          file, code: 'CALL_ANALYSIS_LIMIT', message: 'Local call analysis reached a recursion or expansion limit.'
        });
      }
    },
    inspectSink(nodePath, args, describeInput, { isObject, describeProperty, describeQueryRisk, describeRecordFields }) {
      const sink = sinkByNode.get(nodePath.node);
      if (!sink) {
        return;
      }
      const incoming = args.map(describeInput);
      const previous = modelContext.sinkDetails.get(sink.id);
      const argumentsDetails = incoming.map((expression, index) =>
        mergeDescriptors(previous?.arguments[index], expression));
      const signature = getSinkContext(sink).signature;
      const declaredRoles = signature?.type === 'HTTP_REQUEST'
        ? [...signature.roles.filter(({ role, index }) => role !== 'destination' || !isObject(index)),
          ...signature.configRoles.filter(({ index }) => !args[index]?.isObjectExpression() && isObject(index))]
        : signature?.roles;
      const roleInputs = declaredRoles?.filter(({ relevant }) => relevant).flatMap((role) => {
        const input = getRoleExpression(args, role);
        const projected = !input && signature.type === 'HTTP_REQUEST' && role.propertyPath.length === 1
          ? describeProperty(role.index, role.propertyPath[0]) : null;
        if (!input && !projected) {
          return [];
        }
        const earlier = previous?.roleInputs?.find((entry) => entry.index === role.index &&
          entry.role === role.role && JSON.stringify(entry.propertyPath) === JSON.stringify(role.propertyPath));
        if (role.role === 'record-fields') {
          return [{ ...role, expression: mergeDescriptors(earlier?.expression, describeRecordFields(role.index)) }];
        }
        const expression = role.propertyPath.length === 0
          ? (signature.type === 'HTTP_REQUEST'
            ? mergeDescriptors(earlier?.expression, incoming[role.index]) : argumentsDetails[role.index])
          : mergeDescriptors(earlier?.expression, projected ?? describeInput(input));
        const queryRisk = role.role === 'query-filter'
          ? mergeDescriptors(earlier?.queryRisk, describeQueryRisk(role.index)) : null;
        return [{ ...role, expression, ...(queryRisk ? { queryRisk } : {}) }];
      });
      if (signature?.type === 'HTTP_REQUEST') {
        for (const role of previous?.roleInputs ?? []) {
          if (!roleInputs.some((entry) => entry.index === role.index && entry.role === role.role &&
              JSON.stringify(entry.propertyPath) === JSON.stringify(role.propertyPath))) {
            roleInputs.push(role);
          }
        }
      }
      const isParameterized = sink.type === 'DATABASE' && hasSqlParameterBinding(args, signature?.api.module);
      const safety = [];
      if (signature && isParameterized) {
        safety.push(safetyFact('parameter-binding', 'sql-bound-values', 'static-template-and-separate-values'));
      }
      if (signature?.shellMode === 'direct' && args[1]?.isArrayExpression()) {
        safety.push(safetyFact('safe-api-use', 'process-argument-array', 'no-shell-interpretation'));
      }
      modelContext.sinkDetails.set(sink.id, {
        arguments: argumentsDetails,
        isParameterized,
        ...(safety.length ? { safety } : {}),
        ...(signature ? { signature, roleInputs } : {})
      });
      for (const argument of roleInputs
        ? roleInputs.flatMap(({ expression, queryRisk }) => queryRisk ? [expression, queryRisk] : [expression])
        : argumentsDetails) {
        connectExpressionToSink(argument, sink.id);
      }
    }
  });

  for (const route of programModel.routes) {
    const routeContext = getRouteContext(route);
    const handlerBinding = routeContext?.handlerBinding;
    const functionId = (handlerBinding?.constant ? functionIdsByBinding.get(handlerBinding) : undefined)
      ?? getApiProvenance(route.file, routeContext?.handlerNode)?.functionId
      ?? functionIdsByNode.get(routeContext?.handlerNode);
    addRelationship(route.id, functionId, 'ROUTE_TO_FUNCTION');

    if (functionId) {
      const routeIds = modelContext.routeIdsByFunctionId.get(functionId) ?? [];
      routeIds.push(route.id);
      modelContext.routeIdsByFunctionId.set(functionId, routeIds);
    }
  }

  for (const [collection, edgeType] of Object.entries(FUNCTION_OWNERSHIP_TYPES)) {
    for (const entity of programModel[collection]) {
      addRelationship(entity.functionId, entity.id, edgeType);
    }
  }

  modelContexts.set(programModel, modelContext);
  return programModel;
}

function resolveRouteIdsForFlow(programModel, sourceId, sinkId, relationships = []) {
  const modelContext = getProgramModelContext(programModel);
  const sinkFunctionId = modelContext?.entityFunctionIds.get(sinkId);
  const sourceFunctionId = modelContext?.entityFunctionIds.get(sourceId);
  const routes = modelContext?.routeIdsByFunctionId.get(sourceFunctionId) ?? [];
  if (!sinkFunctionId || routes.length === 0) {
    return [];
  }
  if (sinkFunctionId === sourceFunctionId) {
    return [...routes];
  }
  const calls = relationships.map(({ to }) => modelContext.bindingDetails.get(to)?.callSite).filter(Boolean);
  return calls.some(({ callerFunctionId }) => callerFunctionId === sourceFunctionId) &&
    calls.some(({ calleeFunctionId }) => calleeFunctionId === sinkFunctionId) ? [...routes] : [];
}

function resolveRouteIdForFlow(programModel, sourceId, sinkId) {
  return resolveRouteIdsForFlow(programModel, sourceId, sinkId)[0] ?? null;
}

module.exports = {
  ProgramModel,
  buildProgramModel,
  getProgramModelContext,
  getExpressionDetails,
  getCallDetails,
  resolveRouteIdForFlow,
  resolveRouteIdsForFlow
};
