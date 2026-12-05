/**
 * @file pathAnalyzer.js
 * @description Builds attack paths from analyzer 2.0 findings strictly using
 * entity IDs, finding.flow.nodeIds, and validated structural relationships.
 *
 * Contract rules followed:
 * - No file/line proximity guessing for routes or handlers.
 * - Standalone findings (flow: null for PATTERN / CONFIGURATION / non-taint)
 *   are reported in `standaloneFindingIds` and never get invented paths.
 * - Findings whose expected flow or references cannot be validated are
 *   reported in `unresolvedFindingIds`.
 * - Every finding appears in exactly one of: attackPaths, standaloneFindingIds,
 *   or unresolvedFindingIds.
 * - Every attackPath has ordered `nodeIds` ending at `findingId` and ordered
 *   `edgeIds` connecting every adjacent pair `(nodeIds[i], nodeIds[i+1])`.
 *
 * @author Ravish Gupta <ravishgupta071@gmail.com>
 */

'use strict';

const { DATA_FLOW_TYPES } = require('./graphBuilder');

const STANDALONE_METHODS = new Set(['PATTERN', 'CONFIGURATION', 'ADVANCED']);
const VALID_SEVERITIES = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);

function byId(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Validates `finding.flow` and resolves the exact data-flow `edgeIds` for `flow.nodeIds`.
 * Returns null if the flow structure, entity references, or data-flow edge adjacency is invalid.
 * @param {Object} finding
 * @param {Map<string, Object>} entityMap
 * @param {Map<string, string>} edgeIndex
 * @param {Object} adjacency
 * @returns {{ flowNodeIds: string[], flowEdgeIds: string[], sinkToFindingEdgeId: string } | null}
 */
function validateFlowChain(finding, entityMap, edgeIndex, adjacency) {
  const flow = finding.flow;
  if (!flow || typeof flow !== 'object') return null;

  const { sourceId, sinkId, nodeIds } = flow;
  if (typeof sourceId !== 'string' || typeof sinkId !== 'string' || !Array.isArray(nodeIds) || nodeIds.length < 2) {
    return null;
  }

  const sourceEntity = entityMap.get(sourceId);
  const sinkEntity = entityMap.get(sinkId);
  if (!sourceEntity || sourceEntity.entityCategory !== 'SOURCE') return null;
  if (!sinkEntity || sinkEntity.entityCategory !== 'SINK') return null;
  if (nodeIds[0] !== sourceId || nodeIds[nodeIds.length - 1] !== sinkId) return null;

  const seen = new Set();
  for (const id of nodeIds) {
    if (typeof id !== 'string' || !entityMap.has(id) || seen.has(id)) return null;
    seen.add(id);
  }

  const flowEdgeIds = [];
  for (let i = 0; i < nodeIds.length - 1; i += 1) {
    const from = nodeIds[i];
    const to = nodeIds[i + 1];
    const matching = (adjacency.forward.get(from) || []).find(
      (edge) => edge.id === to && DATA_FLOW_TYPES.has(edge.type)
    );
    if (!matching) return null;
    flowEdgeIds.push(matching.edgeId);
  }

  const sinkToFindingEdgeId = edgeIndex.get(`${sinkId}|${finding.id}|SINK_TO_FINDING`);
  if (!sinkToFindingEdgeId) return null;

  return {
    flowNodeIds: nodeIds,
    flowEdgeIds,
    sinkToFindingEdgeId
  };
}

/**
 * Finds validated structural chains from a routeId to sourceId:
 * routeId --(ROUTE_TO_FUNCTION)--> funcId --(FUNCTION_TO_SOURCE)--> sourceId.
 * Returns null if no grounded relationship chain exists.
 * @param {string} routeId
 * @param {string} sourceId
 * @param {Object} adjacency
 * @param {Map<string, Object>} entityMap
 * @returns {{ funcId: string, routeToFuncEdgeId: string, funcToSourceEdgeId: string } | null}
 */
function findValidatedRouteLink(routeId, sourceId, adjacency, entityMap) {
  const routeEntity = entityMap.get(routeId);
  if (!routeEntity || routeEntity.entityCategory !== 'ROUTE') return null;

  const routeEdges = (adjacency.forward.get(routeId) || [])
    .filter((edge) => edge.type === 'ROUTE_TO_FUNCTION')
    .sort((a, b) => byId(a.id, b.id));

  for (const r2f of routeEdges) {
    const funcEntity = entityMap.get(r2f.id);
    if (!funcEntity || funcEntity.entityCategory !== 'FUNCTION') continue;

    const f2s = (adjacency.forward.get(r2f.id) || []).find(
      (edge) => edge.id === sourceId && edge.type === 'FUNCTION_TO_SOURCE'
    );
    if (f2s) {
      return {
        funcId: r2f.id,
        routeToFuncEdgeId: r2f.edgeId,
        funcToSourceEdgeId: f2s.edgeId
      };
    }
  }

  return null;
}

/**
 * Classifies every finding and builds schema 2.0 attack paths.
 * @param {Object} graphModel from buildGraphModel
 * @returns {{ paths: Array<Object>, unresolvedFindingIds: Array<string>, standaloneFindingIds: Array<string> }}
 */
function extractAttackPaths(graphModel) {
  const { entityMap, adjacency, edgeIndex, findings } = graphModel;
  const paths = [];
  const unresolvedFindingIds = [];
  const standaloneFindingIds = [];

  for (const finding of findings) {
    // 1. Standalone vs missing-flow findings
    if (finding.flow === null || finding.flow === undefined) {
      const isTaint = finding.detectionMethod === 'TAINT';
      const hasFlowExpectation = isTaint || (finding.flow === null && Boolean(finding.source && finding.sink));
      if (!hasFlowExpectation && (STANDALONE_METHODS.has(finding.detectionMethod) || (!finding.source && !finding.sink))) {
        standaloneFindingIds.push(finding.id);
      } else {
        unresolvedFindingIds.push(finding.id);
      }
      continue;
    }

    // 2. Validate explicit flow.nodeIds, severity, and edge adjacency
    if (!VALID_SEVERITIES.has(finding.severity)) {
      unresolvedFindingIds.push(finding.id);
      continue;
    }

    const validatedFlow = validateFlowChain(finding, entityMap, edgeIndex, adjacency);
    if (!validatedFlow) {
      unresolvedFindingIds.push(finding.id);
      continue;
    }

    const { flowNodeIds, flowEdgeIds, sinkToFindingEdgeId } = validatedFlow;
    const flowNodeSet = new Set(flowNodeIds);
    const sourceId = flowNodeIds[0];

    // 3. Resolve routes grounded in analyzer relationships
    const rawRouteIds = Array.isArray(finding.routeIds) ? finding.routeIds : [];
    const uniqueRouteIds = [...new Set(rawRouteIds)];

    // If finding references a routeId that does not even exist in routes, do not fabricate
    const hasDanglingRoute = uniqueRouteIds.some((rid) => {
      const ent = entityMap.get(rid);
      return !ent || ent.entityCategory !== 'ROUTE';
    });
    if (hasDanglingRoute) {
      unresolvedFindingIds.push(finding.id);
      continue;
    }

    const validatedRoutePaths = [];
    for (const routeId of uniqueRouteIds) {
      const routeLink = findValidatedRouteLink(routeId, sourceId, adjacency, entityMap);
      if (routeLink && !flowNodeSet.has(routeId) && !flowNodeSet.has(routeLink.funcId)) {
        validatedRoutePaths.push({
          routeId,
          nodeIds: [routeId, routeLink.funcId, ...flowNodeIds, finding.id],
          edgeIds: [routeLink.routeToFuncEdgeId, routeLink.funcToSourceEdgeId, ...flowEdgeIds, sinkToFindingEdgeId]
        });
      }
    }

    if (validatedRoutePaths.length > 0) {
      for (const vp of validatedRoutePaths) {
        paths.push({
          id: `path_${String(paths.length + 1).padStart(3, '0')}`,
          findingId: finding.id,
          routeId: vp.routeId,
          nodeIds: vp.nodeIds,
          edgeIds: vp.edgeIds,
          severity: finding.severity
        });
      }
    } else {
      // Unknown route (routeIds: []) or unlinked route: source-to-sink-to-finding path with routeId: null
      paths.push({
        id: `path_${String(paths.length + 1).padStart(3, '0')}`,
        findingId: finding.id,
        routeId: null,
        nodeIds: [...flowNodeIds, finding.id],
        edgeIds: [...flowEdgeIds, sinkToFindingEdgeId],
        severity: finding.severity
      });
    }
  }

  return { paths, unresolvedFindingIds, standaloneFindingIds };
}

module.exports = {
  validateFlowChain,
  findValidatedRouteLink,
  extractAttackPaths
};
