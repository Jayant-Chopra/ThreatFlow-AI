/**
 * @file chokepointEngine.js
 * @description Identifies shared internal chokepoint nodes across attack paths (schema 2.0).
 *
 * Contract rules followed:
 * - Only shared internal nodes present in at least two distinct attack paths.
 * - Excludes route entry nodes (`ROUTE`) and finding endpoint nodes (`FINDING`).
 * - Counts unique attack path IDs (`pathCount === attackPathIds.length`).
 *
 * @author Ravish Gupta <ravishgupta071@gmail.com>
 */

'use strict';

const INTERNAL_CATEGORIES = new Set(['FUNCTION', 'SOURCE', 'VARIABLE', 'SINK']);

/**
 * Computes coverage of internal nodes across attack paths.
 * @param {Array<Object>} attackPaths
 * @param {Map<string, Object>} entityMap
 * @returns {Map<string, Set<string>>} nodeId -> Set of unique attackPath IDs
 */
function computeNodeCoverage(attackPaths, entityMap) {
  const coverage = new Map();

  for (const path of attackPaths) {
    for (const nodeId of path.nodeIds) {
      const entity = entityMap.get(nodeId);
      if (!entity || !INTERNAL_CATEGORIES.has(entity.entityCategory)) continue;

      if (!coverage.has(nodeId)) coverage.set(nodeId, new Set());
      coverage.get(nodeId).add(path.id);
    }
  }

  return coverage;
}

/**
 * Returns chokepoints as a deterministic array (schema 2.0):
 * nodes shared by >= 2 distinct attack paths, sorted by pathCount desc then nodeId asc.
 * @param {Array<Object>} attackPaths
 * @param {Map<string, Object>} entityMap
 * @returns {Array<{ nodeId: string, attackPathIds: string[], pathCount: number }>}
 */
function analyzeChokepoints(attackPaths = [], entityMap) {
  const coverage = computeNodeCoverage(attackPaths, entityMap);
  const chokepoints = [];

  for (const [nodeId, pathIdSet] of coverage.entries()) {
    if (pathIdSet.size < 2) continue;
    const attackPathIds = [...pathIdSet].sort();
    chokepoints.push({
      nodeId,
      attackPathIds,
      pathCount: attackPathIds.length
    });
  }

  chokepoints.sort((a, b) => b.pathCount - a.pathCount || (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
  return chokepoints;
}

module.exports = {
  INTERNAL_CATEGORIES,
  computeNodeCoverage,
  analyzeChokepoints
};
