const { getCallDetails, getExpressionDetails, getProgramModelContext, resolveRouteIdsForFlow } = require('./programModel');
const { createEvidenceRedactor } = require('../output/safeEvidence');

const contexts = new WeakSet();
const entityCollections = ['routes', 'functions', 'variables', 'sources', 'sinks'];

function freezeTree(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) {
      freezeTree(child);
    }
  }
  return value;
}

function snapshot(value) {
  return freezeTree(structuredClone(value));
}

function createAnalysisContext(inputs) {
  if (contexts.has(inputs)) {
    return inputs;
  }
  const { programModel, parsedFiles = null, taintResult = null } = inputs ?? {};
  if (!Array.isArray(programModel?.files)) {
    throw new TypeError('Analysis context requires a Program Model.');
  }
  if (parsedFiles !== null && !Array.isArray(parsedFiles)) {
    throw new TypeError('Analysis context requires parsedFiles to be an array or null.');
  }
  if (taintResult !== null && !Array.isArray(taintResult?.sinks)) {
    throw new TypeError('Analysis context requires taintResult.sinks to be an array.');
  }

  const model = snapshot({
    project: { name: programModel.project.name },
    files: programModel.files,
    routes: programModel.routes,
    functions: programModel.functions,
    variables: programModel.variables,
    sources: programModel.sources,
    sinks: programModel.sinks,
    relationships: programModel.relationships,
    diagnostics: programModel.diagnostics
  });
  const parsed = parsedFiles === null ? null : snapshot(
    parsedFiles.filter(({ ast, error }) => ast && !error).map(({ file, ast }) => ({ file, ast }))
  );
  const taint = taintResult === null ? null : snapshot(taintResult);
  const modelContext = getProgramModelContext(programModel);
  const sinkDetails = new Map();
  const sourceDetails = new Map();
  const variableValues = new Map();
  for (const [id, details] of modelContext?.sinkDetails ?? []) {
    sinkDetails.set(id, snapshot(details));
  }
  for (const [id, details] of modelContext?.sourceDetails ?? []) {
    sourceDetails.set(id, snapshot(details));
  }
  for (const [id, values] of modelContext?.variableValues ?? []) {
    variableValues.set(id, snapshot(values));
  }
  const entities = new Map(entityCollections.flatMap((name) =>
    model[name].map((entity) => [entity.id, entity])));
  const files = new Map(model.files.map((file) => [file.path, file]));
  const asts = new Map((parsed ?? []).map((file) => [file.file, file]));
  const sinks = new Map((taint?.sinks ?? []).map((sink) => [sink.sinkId, sink]));
  const context = Object.freeze({
    programModel: model,
    discoveredFiles: model.files,
    parsedFiles: parsed,
    taintResult: taint,
    diagnostics: model.diagnostics,
    coverage: Object.freeze({
      status: model.diagnostics.length || taint?.diagnostics?.length ||
        model.files.some(({ status }) => status === 'FAILED') ? 'PARTIAL' : 'COMPLETE'
    }),
    getFile: (path) => files.get(path) ?? null,
    getParsedFile: (path) => asts.get(path) ?? null,
    redactEvidence: modelContext?.redactEvidence ?? createEvidenceRedactor(),
    credentialSites: snapshot(modelContext?.credentialSites ?? []),
    cookieConfigurationSites: snapshot(modelContext?.cookieConfigurationSites ?? []),
    jwtVerificationSites: snapshot(modelContext?.jwtVerificationSites ?? []),
    errorExposureSites: snapshot(modelContext?.errorExposureSites ?? []),
    tlsConfigurationSites: snapshot(modelContext?.tlsConfigurationSites ?? []),
    uploadConfigurationSites: snapshot(modelContext?.uploadConfigurationSites ?? []),
    randomnessSites: snapshot(modelContext?.randomnessSites ?? []),
    getEntity: (id) => entities.get(id) ?? null,
    getSinkTaint: (id) => sinks.get(id) ?? null,
    getSinkDetails: (id) => sinkDetails.get(id) ?? null,
    getSourceDetails: (id) => sourceDetails.get(id) ?? null,
    getApiProvenance: (file, node) => modelContext?.getApiProvenance(file, node) ?? null,
    hasApiModuleCall: (kind, module, file) => modelContext?.getApiProvenance.hasModuleCall(kind, module, file) ?? false,
    getSinkProvenance: (id) => sinkDetails.get(id)?.signature?.api ?? modelContext?.sinkProvenance.get(id) ?? null,
    getVariableValues: (id) => variableValues.get(id) ?? null,
    getBindingDetails: (id) => snapshot(modelContext?.bindingDetails.get(id) ?? null),
    getExpressionDetails: (file, node) => snapshot(getExpressionDetails(programModel, file, node)),
    getCallDetails: (file, node) => snapshot(getCallDetails(programModel, file, node)),
    getRouteIdsForFlow: (sourceId, sinkId, relationships) =>
      Object.freeze(resolveRouteIdsForFlow(programModel, sourceId, sinkId, relationships))
  });
  contexts.add(context);
  return context;
}

module.exports = { createAnalysisContext, freezeTree };
