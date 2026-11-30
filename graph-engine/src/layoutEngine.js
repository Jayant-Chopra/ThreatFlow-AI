/**
 * @file layoutEngine.js
 * @description Simple column layout for React Flow (schema 2.0).
 *
 * One column per entity category (Route | Function | Source | Variable | Sink | Finding).
 * Inside a column, nodes are ordered by ID for determinism.
 * It does not minimize edge crossings; the frontend may replace it with a
 * graph layout library (e.g. dagre) without changing anything else.
 *
 * @author Ravish Gupta <ravishgupta071@gmail.com>
 */

'use strict';

const COLUMN_ORDER = ['ROUTE', 'FUNCTION', 'SOURCE', 'VARIABLE', 'SINK', 'FINDING'];
const COLUMN_WIDTH = 280;
const LEFT_PADDING = 50;
const TOP_PADDING = 80;
const ROW_HEIGHT = 110;

/** Schema 2.0: node.type maps to a column category. */
const TYPE_TO_CATEGORY = {
  route: 'ROUTE',
  function: 'FUNCTION',
  source: 'SOURCE',
  variable: 'VARIABLE',
  sink: 'SINK',
  finding: 'FINDING'
};

function compareNodes(a, b) {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Returns new nodes with `position` set. Input order of the array is kept.
 * @param {Array<Object>} nodes
 * @returns {Array<Object>}
 */
function applyColumnLayout(nodes = []) {
  const positions = new Map();

  COLUMN_ORDER.forEach((category, columnIndex) => {
    nodes
      .filter((node) => TYPE_TO_CATEGORY[node.type] === category)
      .sort(compareNodes)
      .forEach((node, rowIndex) => {
        positions.set(node.id, {
          x: LEFT_PADDING + columnIndex * COLUMN_WIDTH,
          y: TOP_PADDING + rowIndex * ROW_HEIGHT
        });
      });
  });

  return nodes.map((node) => ({ ...node, position: positions.get(node.id) || { x: 0, y: 0 } }));
}

module.exports = {
  COLUMN_ORDER,
  COLUMN_WIDTH,
  ROW_HEIGHT,
  TYPE_TO_CATEGORY,
  applyColumnLayout
};
