/**
 * @file index.js
 * @description Public entry point of @threatflow/graph-engine (schema 2.0).
 *
 * analyzeAttackGraph(analyzerOutput) takes the JSON produced by the ThreatFlow
 * analyzer (schema 2.0) and strictly outputs the graph.schema.json 2.0 contract:
 * schemaVersion, nodes, edges, attackPaths, standaloneFindingIds,
 * unresolvedFindingIds, riskSummary, chokepoints.
 *
 * @author Ravish Gupta <ravishgupta071@gmail.com>
 */

'use strict';

const { buildGraphModel, validateSchema } = require('./graphBuilder');
const { extractAttackPaths } = require('./pathAnalyzer');
const { scoreAllPaths } = require('./riskScorer');
const { analyzeChokepoints } = require('./chokepointEngine');
const { applyColumnLayout } = require('./layoutEngine');

const OUTPUT_SCHEMA_VERSION = '2.0';

/**
 * Main function consumed by the backend.
 * @param {Object} analyzerOutput analyzer JSON (schema 2.0)
 * @returns {Object} strictly conforms to schemas/graph.schema.json (2.0)
 */
function analyzeAttackGraph(analyzerOutput) {
  const model = buildGraphModel(analyzerOutput);
  const { paths, unresolvedFindingIds, standaloneFindingIds } = extractAttackPaths(model);
  const { sortedPaths, summary: riskSummary } = scoreAllPaths(paths, model.findings);
  const chokepoints = analyzeChokepoints(sortedPaths, model.entityMap);
  const nodes = applyColumnLayout(model.nodes);

  return {
    schemaVersion: OUTPUT_SCHEMA_VERSION,
    nodes,
    edges: model.edges,
    attackPaths: sortedPaths,
    standaloneFindingIds,
    unresolvedFindingIds,
    riskSummary,
    chokepoints
  };
}

/**
 * Builds finding-linked attack path context and risk summary for AI input assembly (ai-input.schema.json).
 * Non-mutating helper for backend consumers; does not alter analyzeAttackGraph() output.
 * @param {Object} graphOutput output returned by analyzeAttackGraph()
 * @param {string} findingId
 * @returns {{ findingId: string, attackPaths: Array<Object>, riskSummary: Object }}
 */
function buildAiPathContext(graphOutput, findingId) {
  const attackPaths = Array.isArray(graphOutput?.attackPaths)
    ? graphOutput.attackPaths.filter((p) => p.findingId === findingId)
    : [];

  return {
    findingId,
    attackPaths,
    riskSummary: graphOutput?.riskSummary ?? null
  };
}

module.exports = {
  OUTPUT_SCHEMA_VERSION,
  analyzeAttackGraph,
  buildAiPathContext,
  validateSchema
};
