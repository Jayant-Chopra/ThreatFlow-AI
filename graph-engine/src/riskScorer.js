/**
 * @file riskScorer.js
 * @description Deterministic severity ranking and riskSummary for schema 2.0.
 *
 * Contract rules followed:
 * - Count each finding once by severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
 * - Count attack paths separately (`attackPathCount`).
 * - `overallSeverity` is the maximum finding severity (`null` for zero findings).
 * - No invented probabilities or numerical risk scores.
 *
 * @author Ravish Gupta <ravishgupta071@gmail.com>
 */

'use strict';

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const SEVERITY_RANK = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1
};

/**
 * Sorts attack paths deterministically by severity (CRITICAL -> LOW), then by path ID.
 * @param {Array<Object>} attackPaths
 * @param {Array<Object>} allFindings
 * @returns {{ sortedPaths: Array<Object>, summary: Object }}
 */
function scoreAllPaths(attackPaths = [], allFindings = []) {
  const sortedPaths = [...attackPaths].sort((a, b) => {
    const rankDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (rankDiff !== 0) return rankDiff;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });

  const severityCounts = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  for (const finding of allFindings) {
    if (finding && finding.severity in severityCounts) {
      severityCounts[finding.severity] += 1;
    }
  }

  const overallSeverity = allFindings.length > 0
    ? (SEVERITY_ORDER.find((level) => severityCounts[level] > 0) || null)
    : null;

  return {
    sortedPaths,
    summary: {
      severityCounts,
      overallSeverity,
      findingCount: allFindings.length,
      attackPathCount: sortedPaths.length
    }
  };
}

module.exports = {
  SEVERITY_ORDER,
  SEVERITY_RANK,
  scoreAllPaths
};
